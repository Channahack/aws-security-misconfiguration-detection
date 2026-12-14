"""Read-only configuration collection.

The collector never lists every IAM user or every S3 bucket. The caller
passes the authorised names. Object bodies, secrets and write APIs are not
on the collector allowlist. An expired credential stops the service. Any
other API error is stored on the resource or the section and is never
turned into a compliant configuration.
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any
from urllib.parse import unquote

from src.aws_security.schemas import (
    COLLECTOR_OPERATIONS,
    error_record,
    parse_time,
    section,
)

NOT_FOUND_CODES = frozenset(
    {
        "NoSuchEntity",
        "NoSuchBucket",
        "NoSuchPublicAccessBlockConfiguration",
        "NoSuchBucketPolicy",
        "ServerSideEncryptionConfigurationNotFoundError",
        "TrailNotFoundException",
        "InvalidInstanceID.NotFound",
        "InvalidGroup.NotFound",
        "InvalidVolume.NotFound",
    }
)
EXPIRED_CODES = frozenset({"ExpiredToken", "ExpiredTokenException", "RequestExpired"})
DENIED_CODES = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AllAccessDisabled", "NotAuthorized"}
)
THROTTLE_CODES = frozenset(
    {"Throttling", "ThrottlingException", "TooManyRequestsException", "RequestLimitExceeded", "SlowDown"}
)
REJECTED_CODES = frozenset({"InvalidClientTokenId", "UnrecognizedClientException", "AuthFailure", "SignatureDoesNotMatch"})
MAX_PAGES = 100
ACCOUNT_BLOCK_FLAGS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


class ReadOnlyViolation(RuntimeError):
    """Raised before a client call that is not on the collector allowlist."""


class ExpiredCredentials(RuntimeError):
    def __init__(self, record: dict[str, Any]):
        super().__init__(record.get("message") or "expired credentials")
        self.record = record


def classify_error_code(code: str) -> str:
    if code in EXPIRED_CODES:
        return "expired_credentials"
    if code in DENIED_CODES:
        return "access_denied"
    if code in THROTTLE_CODES:
        return "throttling"
    if code in REJECTED_CODES:
        return "rejected_credentials"
    if code in NOT_FOUND_CODES:
        return "not_found"
    return "api_error"


def classify_client_error(error: BaseException) -> str:
    name = error.__class__.__name__
    if name in {"NoCredentialsError", "PartialCredentialsError"}:
        return "missing_credentials"
    if name == "EndpointConnectionError":
        return "connection_error"
    response = getattr(error, "response", None)
    if isinstance(response, Mapping):
        return classify_error_code(str(response.get("Error", {}).get("Code", "")))
    return "api_error"


def invoke(client: Any, operation: str, **kwargs: Any) -> dict[str, Any]:
    if operation not in COLLECTOR_OPERATIONS:
        raise ReadOnlyViolation(
            f"Blocked operation {operation}. The collector allowlist is read-only and does not include this call."
        )
    return getattr(client, operation)(**kwargs)


def _caught(error: BaseException, operation: str, resource: str | None) -> dict[str, Any]:
    response = getattr(error, "response", None)
    code = "Unknown"
    message = str(error)
    if isinstance(response, Mapping):
        info = response.get("Error", {})
        code = str(info.get("Code") or "Unknown")
        message = str(info.get("Message") or message)
    operation_name = getattr(error, "operation_name", None) or operation
    return error_record(
        code=code,
        error_class=classify_client_error(error),
        operation=str(operation_name),
        message=message,
        resource=resource,
    )


def _call(client: Any, operation: str, resource: str | None = None, **kwargs: Any):
    try:
        return invoke(client, operation, **kwargs), None
    except ReadOnlyViolation:
        raise
    except Exception as error:  # noqa: BLE001 - AWS and stub errors are classified, not swallowed as success
        record = _caught(error, operation, resource)
        if record["class"] == "expired_credentials":
            raise ExpiredCredentials(record) from error
        return None, record


def _incomplete_page(operation: str, resource: str | None, message: str) -> dict[str, Any]:
    return error_record(
        code="IncompletePagination",
        error_class="api_error",
        operation=operation,
        message=message,
        resource=resource,
    )


def _marker_pages(client: Any, operation: str, result_key: str, resource: str, **kwargs: Any):
    items: list[Any] = []
    marker = None
    seen: set[str] = set()
    for _page in range(MAX_PAGES):
        call_kwargs = dict(kwargs)
        if marker:
            call_kwargs["Marker"] = marker
        response, error = _call(client, operation, resource, **call_kwargs)
        if error:
            return items, error
        items.extend(response.get(result_key) or [])
        if not response.get("IsTruncated"):
            return items, None
        marker = response.get("Marker")
        if not marker:
            return items, _incomplete_page(
                operation,
                resource,
                "A truncated page did not include a continuation marker. The inventory was not treated as complete.",
            )
        if marker in seen:
            return items, _incomplete_page(
                operation,
                resource,
                "Pagination repeated a continuation marker. The inventory was not treated as complete.",
            )
        seen.add(marker)
    return items, _incomplete_page(
        operation,
        resource,
        "Pagination exceeded the page limit. The inventory was not treated as complete.",
    )


def _token_pages(client: Any, operation: str, result_key: str, resource: str | None, **kwargs: Any):
    items: list[Any] = []
    token = None
    seen: set[str] = set()
    for _page in range(MAX_PAGES):
        call_kwargs = dict(kwargs)
        if token:
            call_kwargs["NextToken"] = token
        response, error = _call(client, operation, resource, **call_kwargs)
        if error:
            return items, error
        items.extend(response.get(result_key) or [])
        truncated = response.get("IsTruncated")
        token = response.get("NextToken")
        if truncated is True and not token:
            return items, _incomplete_page(
                operation,
                resource,
                "A truncated page did not include a continuation token. The inventory was not treated as complete.",
            )
        if not token:
            return items, None
        if token in seen:
            return items, _incomplete_page(
                operation,
                resource,
                "Pagination repeated a continuation token. The inventory was not treated as complete.",
            )
        seen.add(token)
    return items, _incomplete_page(
        operation,
        resource,
        "Pagination exceeded the page limit. The inventory was not treated as complete.",
    )


def _iso(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        return parse_time(value).isoformat()
    return str(value)


def _document(value: Any) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if isinstance(value, Mapping):
        return dict(value), None
    if not isinstance(value, str):
        return None, error_record(
            code="UninterpretablePolicy",
            error_class="uninterpretable",
            operation="policy_document",
            message="Policy document was not a JSON object.",
        )
    text = value
    if text.startswith("%7B") or "%22" in text:
        text = unquote(text)
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        return None, error_record(
            code="UninterpretablePolicy",
            error_class="uninterpretable",
            operation="policy_document",
            message="Policy document was not valid JSON.",
        )
    if not isinstance(parsed, Mapping):
        return None, error_record(
            code="UninterpretablePolicy",
            error_class="uninterpretable",
            operation="policy_document",
            message="Policy document JSON was not an object.",
        )
    return dict(parsed), None


def collect_iam(client: Any, user_names: Sequence[str] | None) -> dict[str, Any]:
    """Collect named users only. ``None`` means IAM collection is not authorised."""
    if user_names is None:
        return section("none", scope_description="IAM collection was not authorised. ListUsers is not called.")
    resources: list[dict[str, Any]] = []
    try:
        for name in user_names:
            resources.append(_iam_user(client, name))
    except ExpiredCredentials as stopped:
        return section(
            "named",
            resources,
            errors=[stopped.record],
            scope_description="IAM collection stopped because credentials expired.",
        )
    return section(
        "named",
        resources,
        scope_description="Detailed IAM collection was limited to the named users. ListUsers was not called.",
    )


def _iam_user(client: Any, user_name: str) -> dict[str, Any]:
    response, error = _call(client, "get_user", user_name, UserName=user_name)
    record: dict[str, Any] = {
        "user_name": user_name,
        "user_id": None,
        "arn": None,
        "console_access": None,
        "console_error": None,
        "mfa_devices": None,
        "mfa_error": None,
        "access_keys": None,
        "access_keys_error": None,
        "policies": [],
        "policies_error": None,
        "identity_error": None,
    }
    if error:
        if error["class"] == "not_found":
            record["identity_error"] = error
            record["policies"] = None
            return record
        record["identity_error"] = error
        record["policies"] = None
        return record
    user = response.get("User") or {}
    record["user_id"] = user.get("UserId")
    record["arn"] = user.get("Arn")
    record["create_date"] = _iso(user.get("CreateDate"))

    login, login_error = _call(client, "get_login_profile", user_name, UserName=user_name)
    if login_error and login_error["code"] == "NoSuchEntity":
        record["console_access"] = False
    elif login_error:
        record["console_error"] = login_error
    else:
        record["console_access"] = True
        record["password_last_used"] = _iso(user.get("PasswordLastUsed"))

    devices, device_error = _marker_pages(client, "list_mfa_devices", "MFADevices", user_name, UserName=user_name)
    if device_error:
        record["mfa_error"] = device_error
    else:
        record["mfa_devices"] = [
            {"serial_number": item.get("SerialNumber"), "enable_date": _iso(item.get("EnableDate"))}
            for item in devices
        ]

    keys, key_error = _marker_pages(client, "list_access_keys", "AccessKeyMetadata", user_name, UserName=user_name)
    if key_error:
        record["access_keys_error"] = key_error
    else:
        record["access_keys"] = [
            {
                "access_key_id": item.get("AccessKeyId"),
                "status": item.get("Status"),
                "create_date": _iso(item.get("CreateDate")),
            }
            for item in keys
        ]

    policies, policy_error = _iam_policies(client, user_name)
    record["policies"] = policies
    record["policies_error"] = policy_error
    return record


def _iam_policies(client: Any, user_name: str) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    collected: list[dict[str, Any]] = []
    attached, error = _marker_pages(
        client, "list_attached_user_policies", "AttachedPolicies", user_name, UserName=user_name
    )
    if error:
        return collected, error
    for item in attached:
        collected.append(
            _managed_policy(client, item.get("PolicyName"), item.get("PolicyArn"), "user_managed", None, user_name)
        )
    names, error = _marker_pages(client, "list_user_policies", "PolicyNames", user_name, UserName=user_name)
    if error:
        return collected, error
    for policy_name in names:
        response, inline_error = _call(
            client,
            "get_user_policy",
            user_name,
            UserName=user_name,
            PolicyName=policy_name,
        )
        document, document_error = (None, inline_error)
        if inline_error is None:
            document, document_error = _document((response or {}).get("PolicyDocument"))
        collected.append(
            {
                "policy_name": policy_name,
                "policy_arn": None,
                "source": "user_inline",
                "group_name": None,
                "document": document,
                "document_error": document_error,
            }
        )
    groups, error = _marker_pages(client, "list_groups_for_user", "Groups", user_name, UserName=user_name)
    if error:
        return collected, error
    for group in groups:
        group_name = group.get("GroupName")
        group_attached, group_error = _marker_pages(
            client,
            "list_attached_group_policies",
            "AttachedPolicies",
            group_name,
            GroupName=group_name,
        )
        if group_error:
            return collected, group_error
        for item in group_attached:
            collected.append(
                _managed_policy(
                    client,
                    item.get("PolicyName"),
                    item.get("PolicyArn"),
                    "group_managed",
                    group_name,
                    user_name,
                )
            )
        inline_names, inline_list_error = _marker_pages(
            client,
            "list_group_policies",
            "PolicyNames",
            group_name,
            GroupName=group_name,
        )
        if inline_list_error:
            return collected, inline_list_error
        for policy_name in inline_names:
            response, inline_error = _call(
                client,
                "get_group_policy",
                group_name,
                GroupName=group_name,
                PolicyName=policy_name,
            )
            document, document_error = (None, inline_error)
            if inline_error is None:
                document, document_error = _document((response or {}).get("PolicyDocument"))
            collected.append(
                {
                    "policy_name": policy_name,
                    "policy_arn": None,
                    "source": "group_inline",
                    "group_name": group_name,
                    "document": document,
                    "document_error": document_error,
                }
            )
    return collected, None


def _managed_policy(client, policy_name, policy_arn, source, group_name, resource) -> dict[str, Any]:
    entry = {
        "policy_name": policy_name,
        "policy_arn": policy_arn,
        "source": source,
        "group_name": group_name,
        "document": None,
        "document_error": None,
    }
    described, error = _call(client, "get_policy", resource, PolicyArn=policy_arn)
    if error:
        entry["document_error"] = error
        return entry
    version_id = (described.get("Policy") or {}).get("DefaultVersionId")
    version, version_error = _call(
        client,
        "get_policy_version",
        resource,
        PolicyArn=policy_arn,
        VersionId=version_id,
    )
    if version_error:
        entry["document_error"] = version_error
        return entry
    document, document_error = _document(((version or {}).get("PolicyVersion") or {}).get("Document"))
    entry["document"] = document
    entry["document_error"] = document_error
    return entry


def collect_s3(client: Any, bucket_names: Sequence[str] | None) -> dict[str, Any]:
    if bucket_names is None:
        return section("none", scope_description="S3 collection was not authorised. ListBuckets is not called.")
    resources = []
    try:
        for name in bucket_names:
            resources.append(_bucket(client, name))
    except ExpiredCredentials as stopped:
        return section(
            "named",
            resources,
            errors=[stopped.record],
            scope_description="S3 collection stopped because credentials expired.",
        )
    return section(
        "named",
        resources,
        scope_description="Detailed S3 collection was limited to the named buckets. Object bodies were not read.",
    )


def _bucket(client: Any, name: str) -> dict[str, Any]:
    record: dict[str, Any] = {
        "name": name,
        "region": "unresolved",
        "public_access_block": None,
        "public_access_block_absent": False,
        "public_access_block_collected": False,
        "public_access_block_error": None,
        "policy_is_public": None,
        "policy_absent": False,
        "policy_collected": False,
        "policy_error": None,
        "policy_document": None,
        "acl_grants": None,
        "acl_collected": False,
        "acl_error": None,
        "encryption_algorithm": None,
        "encryption_absent": False,
        "encryption_collected": False,
        "encryption_error": None,
        "versioning": None,
        "versioning_collected": False,
        "versioning_error": None,
        "identity_error": None,
    }
    located, error = _call(client, "get_bucket_location", name, Bucket=name)
    if error and error["class"] == "not_found":
        record["identity_error"] = error
        return record
    if error:
        record["identity_error"] = error
        return record
    record["region"] = _bucket_region((located or {}).get("LocationConstraint"))

    block, block_error = _call(client, "get_public_access_block", name, Bucket=name)
    if block_error and block_error["code"] == "NoSuchPublicAccessBlockConfiguration":
        record["public_access_block_absent"] = True
        record["public_access_block_collected"] = True
    elif block_error:
        record["public_access_block_error"] = block_error
    else:
        record["public_access_block"] = dict((block or {}).get("PublicAccessBlockConfiguration") or {})
        record["public_access_block_collected"] = True

    status, status_error = _call(client, "get_bucket_policy_status", name, Bucket=name)
    policy, policy_error = _call(client, "get_bucket_policy", name, Bucket=name)
    if status_error and status_error["code"] == "NoSuchBucketPolicy":
        record["policy_absent"] = True
        record["policy_collected"] = True
        record["policy_is_public"] = False
    elif status_error:
        record["policy_error"] = status_error
    else:
        record["policy_collected"] = True
        record["policy_is_public"] = bool((status or {}).get("PolicyStatus", {}).get("IsPublic"))
    if policy_error and policy_error["code"] == "NoSuchBucketPolicy":
        record["policy_document"] = None
    elif policy_error:
        record["policy_document_error"] = policy_error
    elif policy is not None:
        document, document_error = _document(policy.get("Policy"))
        record["policy_document"] = document
        record["policy_document_error"] = document_error

    acl, acl_error = _call(client, "get_bucket_acl", name, Bucket=name)
    if acl_error:
        record["acl_error"] = acl_error
    else:
        record["acl_collected"] = True
        record["acl_grants"] = [_grant(item) for item in (acl or {}).get("Grants") or []]

    encryption, encryption_error = _call(client, "get_bucket_encryption", name, Bucket=name)
    if encryption_error and encryption_error["code"] == "ServerSideEncryptionConfigurationNotFoundError":
        record["encryption_absent"] = True
        record["encryption_collected"] = True
    elif encryption_error:
        record["encryption_error"] = encryption_error
    else:
        rules = ((encryption or {}).get("ServerSideEncryptionConfiguration") or {}).get("Rules") or []
        algorithm = None
        if rules:
            algorithm = (
                (rules[0].get("ApplyServerSideEncryptionByDefault") or {}).get("SSEAlgorithm")
            )
        record["encryption_algorithm"] = algorithm
        record["encryption_collected"] = True

    versioning, versioning_error = _call(client, "get_bucket_versioning", name, Bucket=name)
    if versioning_error:
        record["versioning_error"] = versioning_error
    else:
        record["versioning_collected"] = True
        record["versioning"] = (versioning or {}).get("Status") or "Disabled"
    return record


def _bucket_region(constraint: str | None) -> str:
    if constraint in (None, ""):
        return "us-east-1"
    if constraint == "EU":
        return "eu-west-1"
    return str(constraint)


def _grant(item: Mapping[str, Any]) -> dict[str, Any]:
    grantee = item.get("Grantee") or {}
    return {"grantee_uri": grantee.get("URI"), "permission": item.get("Permission"), "grantee_type": grantee.get("Type")}


def collect_ec2(client: Any, instance_ids: Sequence[str] | None, *, region: str) -> dict[str, Any]:
    if instance_ids is None:
        return section("none", scope_description="EC2 collection was not authorised.")
    if len(instance_ids) == 0:
        return section("named", scope_description="No EC2 instance ids were authorised.")
    try:
        reservations, error = _token_pages(
            client,
            "describe_instances",
            "Reservations",
            None,
            InstanceIds=list(instance_ids),
        )
        if error:
            missing = [
                {
                    "instance_id": instance_id,
                    "region": region,
                    "identity_error": error,
                    "metadata_collected": False,
                    "network_collected": False,
                    "volumes": None,
                }
                for instance_id in instance_ids
            ]
            return section("named", missing, errors=[error] if error["class"] != "not_found" else [], scope_description="EC2 describe failed.")
        instances = [instance for reservation in reservations for instance in reservation.get("Instances") or []]
        volume_ids = []
        for instance in instances:
            for mapping in instance.get("BlockDeviceMappings") or []:
                volume_id = (mapping.get("Ebs") or {}).get("VolumeId")
                if volume_id and volume_id not in volume_ids:
                    volume_ids.append(volume_id)
        volumes: dict[str, Mapping[str, Any]] = {}
        if volume_ids:
            described, volume_error = _token_pages(
                client,
                "describe_volumes",
                "Volumes",
                None,
                VolumeIds=volume_ids,
            )
            if volume_error:
                for instance in instances:
                    instance["_volume_error"] = volume_error
            else:
                volumes = {item.get("VolumeId"): item for item in described}
        resources = [_instance(instance, region, volumes) for instance in instances]
        seen = {item.get("InstanceId") for item in instances}
        for instance_id in instance_ids:
            if instance_id not in seen:
                resources.append(
                    {
                        "instance_id": instance_id,
                        "region": region,
                        "identity_error": error_record(
                            code="InvalidInstanceID.NotFound",
                            error_class="not_found",
                            operation="DescribeInstances",
                            message="The authorised instance was not returned.",
                            resource=instance_id,
                        ),
                        "metadata_collected": False,
                        "network_collected": False,
                        "volumes": None,
                    }
                )
        return section("named", resources, scope_description="EC2 collection was limited to the named instances.")
    except ExpiredCredentials as stopped:
        return section(
            "named",
            errors=[stopped.record],
            scope_description="EC2 collection stopped because credentials expired.",
        )


def _instance(instance: Mapping[str, Any], region: str, volumes: Mapping[str, Mapping[str, Any]]) -> dict[str, Any]:
    options = instance.get("MetadataOptions")
    ipv6 = []
    for interface in instance.get("NetworkInterfaces") or []:
        for address in interface.get("Ipv6Addresses") or []:
            if address.get("Ipv6Address"):
                ipv6.append(address.get("Ipv6Address"))
    volume_rows = []
    volume_error = instance.get("_volume_error")
    for mapping in instance.get("BlockDeviceMappings") or []:
        ebs = mapping.get("Ebs") or {}
        volume_id = ebs.get("VolumeId")
        if not volume_id:
            continue
        described = volumes.get(volume_id)
        row = {
            "volume_id": volume_id,
            "encrypted": None,
            "encryption_collected": False,
            "encryption_error": volume_error,
            "size_gib": None,
            "volume_type": None,
            "kms_key_id": None,
            "delete_on_termination": ebs.get("DeleteOnTermination"),
        }
        if volume_error:
            volume_rows.append(row)
        elif described is None or not isinstance(described.get("Encrypted"), bool):
            row["encrypted"] = None if described is None else described.get("Encrypted")
            volume_rows.append(row)
        else:
            row["encrypted"] = described.get("Encrypted")
            row["encryption_collected"] = True
            row["encryption_error"] = None
            row["size_gib"] = described.get("Size")
            row["volume_type"] = described.get("VolumeType")
            row["kms_key_id"] = described.get("KmsKeyId")
            volume_rows.append(row)
    name = None
    for tag in instance.get("Tags") or []:
        if tag.get("Key") == "Name":
            name = tag.get("Value")
    return {
        "instance_id": instance.get("InstanceId"),
        "name": name,
        "region": region,
        "state": (instance.get("State") or {}).get("Name"),
        "vpc_id": instance.get("VpcId"),
        "subnet_id": instance.get("SubnetId"),
        "image_id": instance.get("ImageId"),
        "instance_type": instance.get("InstanceType"),
        "security_group_ids": [
            item.get("GroupId") for item in instance.get("SecurityGroups") or [] if item.get("GroupId")
        ],
        "key_name": instance.get("KeyName"),
        "iam_instance_profile_present": instance.get("IamInstanceProfile") is not None,
        "monitoring_state": (instance.get("Monitoring") or {}).get("State"),
        "metadata_http_tokens": None if options is None else options.get("HttpTokens"),
        "metadata_http_endpoint": None if options is None else options.get("HttpEndpoint"),
        "metadata_hop_limit": None if options is None else options.get("HttpPutResponseHopLimit"),
        "metadata_collected": options is not None,
        "metadata_error": None,
        "public_ipv4": instance.get("PublicIpAddress"),
        "ipv6_addresses": ipv6,
        "network_collected": True,
        "network_error": None,
        "volumes": volume_rows,
        "volumes_error": None,
        "identity_error": None,
    }


def collect_network(client: Any, security_group_ids: Sequence[str] | None, *, region: str) -> dict[str, Any]:
    if security_group_ids is None:
        return section("none", scope_description="Security-group collection was not authorised.")
    if len(security_group_ids) == 0:
        return section("named", scope_description="No security groups were authorised.")
    try:
        groups, error = _token_pages(
            client,
            "describe_security_groups",
            "SecurityGroups",
            None,
            GroupIds=list(security_group_ids),
        )
        if error:
            missing = [
                {
                    "group_id": group_id,
                    "region": region,
                    "identity_error": error,
                    "inbound_rules": [],
                    "outbound_rule_count": 0,
                }
                for group_id in security_group_ids
            ]
            section_errors = [] if error["class"] == "not_found" else [error]
            return section("named", missing, errors=section_errors, scope_description="Security-group describe failed.")
        vpc_ids = sorted({item.get("VpcId") for item in groups if item.get("VpcId")})
        vpc_map: dict[str, Any] = {}
        vpc_error = None
        if vpc_ids:
            vpcs, vpc_error = _token_pages(client, "describe_vpcs", "Vpcs", None, VpcIds=vpc_ids)
            if vpc_error is None:
                vpc_map = {item.get("VpcId"): item for item in vpcs}
        resources = [_security_group(item, region, vpc_map, vpc_error) for item in groups]
        return section("named", resources, scope_description="Security-group collection was limited to the named groups.")
    except ExpiredCredentials as stopped:
        return section("named", errors=[stopped.record], scope_description="Network collection stopped because credentials expired.")


def _security_group(group: Mapping[str, Any], region: str, vpc_map: Mapping[str, Any], vpc_error) -> dict[str, Any]:
    vpc = vpc_map.get(group.get("VpcId")) or {}
    return {
        "group_id": group.get("GroupId"),
        "group_name": group.get("GroupName"),
        "region": region,
        "vpc_id": group.get("VpcId"),
        "vpc_cidr": vpc.get("CidrBlock"),
        "vpc_error": vpc_error,
        "description": group.get("Description"),
        "inbound_rules": [_permission(item) for item in group.get("IpPermissions") or []],
        "outbound_rule_count": len(group.get("IpPermissionsEgress") or []),
        "identity_error": None,
    }


def _permission(permission: Mapping[str, Any]) -> dict[str, Any]:
    unresolved = False
    ipv4 = []
    for item in permission.get("IpRanges") or []:
        cidr = item.get("CidrIp")
        if cidr:
            ipv4.append(cidr)
        else:
            unresolved = True
    ipv6 = []
    for item in permission.get("Ipv6Ranges") or []:
        cidr = item.get("CidrIpv6")
        if cidr:
            ipv6.append(cidr)
        else:
            unresolved = True
    return {
        "ip_protocol": permission.get("IpProtocol"),
        "from_port": permission.get("FromPort"),
        "to_port": permission.get("ToPort"),
        "ipv4_cidrs": ipv4,
        "ipv6_cidrs": ipv6,
        "prefix_list_ids": [item.get("PrefixListId") for item in permission.get("PrefixListIds") or [] if item.get("PrefixListId")],
        "source_security_group_ids": [
            item.get("GroupId") for item in permission.get("UserIdGroupPairs") or [] if item.get("GroupId")
        ],
        "interpretable": permission.get("IpProtocol") is not None and not unresolved,
        "unresolved_cidr": unresolved,
    }


def collect_interfaces_for_security_group(client: Any, group_id: str) -> dict[str, Any]:
    """Read network interfaces attached to one security group.

    The call is filtered by ``group-id``. Interface bodies are not returned.
    An error or an incomplete page means isolation was not verified.
    """
    _interfaces, error = _token_pages(
        client,
        "describe_network_interfaces",
        "NetworkInterfaces",
        group_id,
        Filters=[{"Name": "group-id", "Values": [group_id]}],
    )
    if error:
        return {
            "verified": False,
            "interface_count": None,
            "error": {"code": error.get("code"), "class": error.get("class"), "operation": error.get("operation")},
            "reason": "isolation_unverified",
        }
    count = len(_interfaces)
    if count:
        return {"verified": False, "interface_count": count, "error": None, "reason": "network_interface_attached"}
    return {"verified": True, "interface_count": 0, "error": None, "reason": ""}


def collect_interface_attachments(client: Any, group_id: str) -> dict[str, Any]:
    """Return the instance ids attached to one security group.

    The call is filtered by ``group-id``. Interface bodies are not returned.
    A collection error leaves the instance list empty and is not evidence that
    no interface is attached.
    """
    interfaces, error = _token_pages(
        client,
        "describe_network_interfaces",
        "NetworkInterfaces",
        group_id,
        Filters=[{"Name": "group-id", "Values": [group_id]}],
    )
    if error:
        return {
            "collected": False,
            "interface_count": None,
            "instance_ids": [],
            "error": {"code": error.get("code"), "class": error.get("class"), "operation": error.get("operation")},
            "reason": "interface_collection_failed",
        }
    instance_ids = []
    for item in interfaces:
        instance_ids.append((item.get("Attachment") or {}).get("InstanceId"))
    return {
        "collected": True,
        "interface_count": len(interfaces),
        "instance_ids": instance_ids,
        "error": None,
        "reason": "",
    }


def collect_account_public_access_block(client: Any, account_id: str) -> dict[str, Any]:
    """Read account Block Public Access through S3 Control.

    ``account_id`` must be supplied by the caller after the session identity
    has been checked. This function does not contain an account id.
    The boto3 method is ``get_public_access_block`` on an ``s3control`` client.
    The IAM action is ``s3:GetAccountPublicAccessBlock``.
    """
    if not isinstance(account_id, str) or len(account_id) != 12 or not account_id.isdigit():
        raise ValueError("account_id must be the 12-digit account id supplied by the caller.")
    response, error = _call(client, "get_public_access_block", None, AccountId=account_id)
    if error and error["code"] == "NoSuchPublicAccessBlockConfiguration":
        return {"collected": True, "absent": True, "configuration": None, "error": None}
    if error:
        return {"collected": False, "absent": False, "configuration": None, "error": error}
    configuration = (response or {}).get("PublicAccessBlockConfiguration") or {}
    return {
        "collected": True,
        "absent": False,
        "configuration": {flag: configuration.get(flag) for flag in ACCOUNT_BLOCK_FLAGS},
        "error": None,
    }


def collect_cloudtrail(
    client: Any,
    *,
    scope_mode: str,
    trail_names: Sequence[str] | None = None,
    authorised_home_regions: frozenset[str] | None = None,
) -> dict[str, Any]:
    if scope_mode == "none":
        return section("none", scope_description="CloudTrail collection was not authorised.")
    try:
        if scope_mode == "named":
            resources = [
            _one_trail(client, name, authorised_home_regions) for name in (trail_names or [])
        ]
            return section(
                "named",
                resources,
                account_level_complete=False,
                scope_description="Only named trails were read. Absence of a trail cannot be concluded from this subset.",
            )
        if scope_mode != "account":
            raise ValueError(f"Unsupported CloudTrail scope: {scope_mode}")
        listed, list_error, pages = _list_account_trails(client)
        if list_error:
            resources = [_inventory_record(client, item, None, authorised_home_regions) for item in _dedupe_trail_infos(listed)[0]]
            return section(
                "account",
                resources,
                account_level_complete=False,
                errors=[list_error],
                scope_description=(
                    "ListTrails did not finish. The pages already read were kept and were not treated as the account inventory. "
                    "DescribeTrails was not called and was not used as a substitute account list."
                ),
            )
        inventory, identity_gap = _dedupe_trail_infos(listed)
        described, describe_problem = _describe_regional_trails(client)
        resources, disagreement = _reconcile_account_trails(
            client,
            inventory,
            described,
            authorised_home_regions,
        )
        # Completeness follows the account inventory, not DescribeTrails. A finished ListTrails
        # pagination with stable trail ARNs is complete even when a trail has no readable
        # configuration. A DescribeTrails record that ListTrails did not list, or an identifier
        # that cannot be deduplicated, leaves the inventory incomplete.
        complete = bool(pages) and not identity_gap and not disagreement
        if describe_problem is not None and describe_problem.get("code") == "IncompletePagination":
            complete = False
        result = section(
            "account",
            resources,
            account_level_complete=complete,
            scope_description=_account_scope_description(complete, describe_problem, disagreement),
        )
        result["inventory_page_count"] = pages
        if describe_problem is not None:
            result["configuration_error"] = describe_problem
        return result
    except ExpiredCredentials as stopped:
        return section(
            scope_mode if scope_mode in {"named", "account"} else "account",
            errors=[stopped.record],
            account_level_complete=False,
            scope_description="CloudTrail collection stopped because credentials expired.",
        )


def _account_scope_description(complete: bool, describe_problem: dict[str, Any] | None, disagreement: bool) -> str:
    if disagreement:
        return (
            "ListTrails and DescribeTrails did not name the same trails. "
            "The account inventory was not treated as complete. Log objects were not read."
        )
    if not complete:
        return (
            "The account trail inventory was not complete. "
            "An empty regional DescribeTrails response was not treated as account-wide absence. Log objects were not read."
        )
    if describe_problem is not None:
        return (
            "ListTrails finished. Regional trail configuration was not readable and was not treated as disabled logging "
            "or disabled validation. Log objects were not read."
        )
    return (
        "ListTrails finished for the account. DescribeTrails supplied configuration for trails associated with the "
        "calling region, including shadow trails. Log objects were not read. Event history was not read."
    )


def _list_account_trails(client: Any) -> tuple[list[Mapping[str, Any]], dict[str, Any] | None, int]:
    """Read every ListTrails page. A repeated or missing token leaves the inventory incomplete."""
    items: list[Mapping[str, Any]] = []
    token: str | None = None
    seen: set[str] = set()
    pages = 0
    for _page in range(MAX_PAGES):
        kwargs: dict[str, Any] = {}
        if token:
            kwargs["NextToken"] = token
        response, error = _call(client, "list_trails", None, **kwargs)
        if error:
            return items, error, pages
        pages += 1
        if not isinstance(response, Mapping):
            return items, _incomplete_page(
                "list_trails",
                None,
                "ListTrails returned a malformed response. The inventory was not treated as complete.",
            ), pages
        page = response.get("Trails", [])
        if not isinstance(page, list) or any(not isinstance(entry, Mapping) for entry in page):
            return items, _incomplete_page(
                "list_trails",
                None,
                "ListTrails returned a malformed trail list. The inventory was not treated as complete.",
            ), pages
        items.extend(page)
        next_token = response.get("NextToken")
        if next_token in (None, ""):
            return items, None, pages
        if not isinstance(next_token, str):
            return items, _incomplete_page(
                "list_trails",
                None,
                "ListTrails returned a malformed pagination token. The inventory was not treated as complete.",
            ), pages
        if next_token in seen:
            return items, _incomplete_page(
                "list_trails",
                None,
                "Pagination repeated a continuation token. The inventory was not treated as complete.",
            ), pages
        seen.add(next_token)
        token = next_token
    return items, _incomplete_page(
        "list_trails",
        None,
        "Pagination exceeded the page limit. The inventory was not treated as complete.",
    ), pages


def _trail_identifier(entry: Mapping[str, Any]) -> str | None:
    arn = entry.get("TrailARN")
    if isinstance(arn, str) and arn.strip():
        return arn.strip()
    return None


def _dedupe_trail_infos(items: Sequence[Mapping[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Keep the first record for each trail ARN. A missing ARN or a conflicting duplicate is an identity gap."""
    kept: list[dict[str, Any]] = []
    index: dict[str, dict[str, Any]] = {}
    gap = False
    for entry in items:
        arn = _trail_identifier(entry)
        if arn is None:
            gap = True
            kept.append(dict(entry))
            continue
        previous = index.get(arn)
        if previous is None:
            copied = dict(entry)
            index[arn] = copied
            kept.append(copied)
            continue
        for field in ("Name", "HomeRegion"):
            current = entry.get(field)
            prior = previous.get(field)
            if current and prior and current != prior:
                gap = True
            if not prior and current:
                previous[field] = current
    return kept, gap


def _describe_regional_trails(client: Any) -> tuple[list[Mapping[str, Any]], dict[str, Any] | None]:
    response, error = _call(client, "describe_trails", None, includeShadowTrails=True)
    if error:
        return [], error
    if not isinstance(response, Mapping):
        return [], _incomplete_page(
            "describe_trails",
            None,
            "DescribeTrails returned a malformed response. It was not used as an account inventory.",
        )
    trails = response.get("trailList", [])
    if not isinstance(trails, list) or any(not isinstance(item, Mapping) for item in trails):
        return [], _incomplete_page(
            "describe_trails",
            None,
            "DescribeTrails returned a malformed trail list. It was not used as an account inventory.",
        )
    return list(trails), None


def _match_described(entry: Mapping[str, Any], described: Sequence[Mapping[str, Any]], used: set[int]) -> Mapping[str, Any] | None:
    arn = _trail_identifier(entry)
    if arn:
        for trail in described:
            if id(trail) in used:
                continue
            if _trail_identifier(trail) == arn:
                return trail
    name = entry.get("Name")
    if not isinstance(name, str) or not name:
        return None
    candidates = [
        trail
        for trail in described
        if id(trail) not in used and trail.get("Name") == name and _trail_identifier(trail) in (None, arn)
    ]
    if len(candidates) == 1:
        return candidates[0]
    return None


def _reconcile_account_trails(
    client: Any,
    inventory: Sequence[Mapping[str, Any]],
    described: Sequence[Mapping[str, Any]],
    authorised_home_regions: frozenset[str] | None,
) -> tuple[list[dict[str, Any]], bool]:
    resources: list[dict[str, Any]] = []
    used: set[int] = set()
    disagreement = False
    for entry in inventory:
        match = _match_described(entry, described, used)
        if match is not None:
            used.add(id(match))
            list_home = entry.get("HomeRegion")
            described_home = match.get("HomeRegion")
            if list_home and described_home and list_home != described_home:
                disagreement = True
        resources.append(_inventory_record(client, entry, match, authorised_home_regions))
    for trail in described:
        if id(trail) in used:
            continue
        disagreement = True
        resources.append(_inventory_record(client, trail, trail, authorised_home_regions))
    return resources, disagreement


def _inventory_record(
    client: Any,
    inventory: Mapping[str, Any],
    described: Mapping[str, Any] | None,
    authorised_home_regions: frozenset[str] | None,
) -> dict[str, Any]:
    described = described or {}
    home = inventory.get("HomeRegion") or described.get("HomeRegion")
    name = inventory.get("Name") or described.get("Name")
    merged: dict[str, Any] = {"Name": name, "HomeRegion": home, "TrailARN": _trail_identifier(inventory) or _trail_identifier(described)}
    if described:
        for key in (
            "IsMultiRegionTrail",
            "LogFileValidationEnabled",
            "S3BucketName",
            "IncludeGlobalServiceEvents",
            "IsOrganizationTrail",
        ):
            if key in described:
                merged[key] = described.get(key)
    record = _trail_record(client, merged, authorised_home_regions)
    record["trail_arn"] = merged.get("TrailARN")
    record["configuration_read"] = bool(described)
    if not described:
        record["configuration_unavailable"] = True
    return record


def _one_trail(
    client: Any,
    name: str,
    authorised_home_regions: frozenset[str] | None = None,
) -> dict[str, Any]:
    described, error = _call(client, "get_trail", name, Name=name)
    if error:
        return {
            "name": name,
            "identity_error": error,
            "home_region": None,
            "is_multi_region": None,
            "log_file_validation_enabled": None,
            "is_logging": None,
        }
    return _trail_record(client, (described or {}).get("Trail") or {"Name": name}, authorised_home_regions)


def _trail_record(
    client: Any,
    trail: Mapping[str, Any],
    authorised_home_regions: frozenset[str] | None = None,
) -> dict[str, Any]:
    name = trail.get("Name")
    home_region = trail.get("HomeRegion")
    record = {
        "name": name,
        "home_region": home_region,
        "is_multi_region": trail.get("IsMultiRegionTrail"),
        "log_file_validation_enabled": trail.get("LogFileValidationEnabled"),
        "s3_bucket_name": trail.get("S3BucketName"),
        "include_global_service_events": trail.get("IncludeGlobalServiceEvents"),
        "is_organization_trail": trail.get("IsOrganizationTrail"),
        "is_logging": None,
        "status_error": None,
        "status_skipped": None,
        "identity_error": None,
    }
    if not isinstance(name, str) or not name:
        record["status_skipped"] = "trail_name_not_reported"
        return record
    if authorised_home_regions is not None and home_region not in authorised_home_regions:
        record["status_skipped"] = (
            "home_region_not_reported" if home_region in (None, "") else "home_region_outside_authorised_regions"
        )
        return record
    status, error = _call(client, "get_trail_status", name, Name=name)
    if error:
        record["status_error"] = error
    else:
        record["is_logging"] = (status or {}).get("IsLogging")
    return record
