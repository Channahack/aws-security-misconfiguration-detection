"""Collector behaviour with botocore Stubber and local fakes. No live AWS calls."""

from datetime import datetime, timezone

import boto3
from botocore.stub import Stubber

from src.aws_security.collector import (
    ReadOnlyViolation,
    _marker_pages,
    classify_error_code,
    collect_account_public_access_block,
    collect_cloudtrail,
    collect_ec2,
    collect_iam,
    collect_network,
    collect_s3,
    invoke,
)
from src.aws_security.schemas import COLLECTOR_OPERATIONS, FORBIDDEN_OPERATIONS

WHEN = datetime(2024, 1, 1, tzinfo=timezone.utc)


def _client(service):
    return boto3.client(
        service,
        region_name="eu-west-2",
        aws_access_key_id="TESTKEYONLY",
        aws_secret_access_key="TESTSECRETONLY",
    )


def test_allowlist_excludes_writes_objects_secrets_and_account_enumeration():
    assert COLLECTOR_OPERATIONS.isdisjoint(FORBIDDEN_OPERATIONS)
    assert "get_object" not in COLLECTOR_OPERATIONS
    assert "list_users" not in COLLECTOR_OPERATIONS
    assert "list_buckets" not in COLLECTOR_OPERATIONS
    assert "list_trails" in COLLECTOR_OPERATIONS

    class Boom:
        def delete_bucket(self, **_kwargs):
            raise AssertionError("write call was issued")

    try:
        invoke(Boom(), "delete_bucket", Bucket="nope")
    except ReadOnlyViolation as error:
        assert "delete_bucket" in str(error)
    else:
        raise AssertionError("write operation was allowed")


def test_error_classification():
    assert classify_error_code("ExpiredToken") == "expired_credentials"
    assert classify_error_code("AccessDenied") == "access_denied"
    assert classify_error_code("SlowDown") == "throttling"
    assert classify_error_code("NoSuchPublicAccessBlockConfiguration") == "not_found"
    assert classify_error_code("ServerSideEncryptionConfigurationNotFoundError") == "not_found"
    assert classify_error_code("SomethingElse") == "api_error"


def test_iam_paginates_access_keys_and_does_not_list_users():
    client = _client("iam")
    stubber = Stubber(client)
    stubber.add_response(
        "get_user",
        {
            "User": {
                "UserName": "alice",
                "UserId": "AIDAEXAMPLE123456",
                "Arn": "arn:aws:iam::123456789012:user/alice",
                "Path": "/",
                "CreateDate": WHEN,
            }
        },
    )
    stubber.add_client_error("get_login_profile", service_error_code="NoSuchEntity", service_message="none", http_status_code=404)
    stubber.add_response("list_mfa_devices", {"MFADevices": [], "IsTruncated": False})
    stubber.add_response(
        "list_access_keys",
        {
            "AccessKeyMetadata": [
                {"UserName": "alice", "AccessKeyId": "AKIAEXAMPLE1111111", "Status": "Active", "CreateDate": WHEN}
            ],
            "IsTruncated": True,
            "Marker": "page-2",
        },
    )
    stubber.add_response(
        "list_access_keys",
        {
            "AccessKeyMetadata": [
                {"UserName": "alice", "AccessKeyId": "AKIAEXAMPLE2222222", "Status": "Inactive", "CreateDate": WHEN}
            ],
            "IsTruncated": False,
        },
    )
    stubber.add_response("list_attached_user_policies", {"AttachedPolicies": [], "IsTruncated": False})
    stubber.add_response("list_user_policies", {"PolicyNames": [], "IsTruncated": False})
    stubber.add_response("list_groups_for_user", {"Groups": [], "IsTruncated": False})
    stubber.activate()
    try:
        collected = collect_iam(client, ["alice"])
    finally:
        stubber.deactivate()
    user = collected["resources"][0]
    assert user["console_access"] is False
    assert [item["access_key_id"] for item in user["access_keys"]] == ["AKIAEXAMPLE1111111", "AKIAEXAMPLE2222222"]
    assert collected["scope_mode"] == "named"
    assert "ListUsers" in collected["scope_description"]


def test_iam_access_denied_stops_that_user_without_further_calls():
    client = _client("iam")
    stubber = Stubber(client)
    stubber.add_client_error("get_user", service_error_code="AccessDenied", service_message="no", http_status_code=403)
    stubber.activate()
    try:
        collected = collect_iam(client, ["alice"])
    finally:
        stubber.deactivate()
    assert collected["resources"][0]["identity_error"]["class"] == "access_denied"
    assert collected["errors"] == []


def test_expired_credentials_stop_the_service_collection():
    client = _client("iam")
    stubber = Stubber(client)
    stubber.add_client_error("get_user", service_error_code="ExpiredToken", service_message="expired", http_status_code=403)
    stubber.activate()
    try:
        collected = collect_iam(client, ["alice", "bob"])
    finally:
        stubber.deactivate()
    assert collected["errors"][0]["class"] == "expired_credentials"
    assert collected["resources"] == []


def test_unauthorised_names_do_not_call_the_client():
    class AnyCall:
        def __getattr__(self, name):
            raise AssertionError(name)

    assert collect_iam(AnyCall(), None)["scope_mode"] == "none"
    assert collect_s3(AnyCall(), None)["scope_mode"] == "none"
    assert collect_ec2(AnyCall(), None, region="eu-west-2")["scope_mode"] == "none"
    assert collect_iam(AnyCall(), [])["resources"] == []


def test_s3_maps_missing_controls_without_reading_objects():
    client = _client("s3")
    stubber = Stubber(client)
    stubber.add_response("get_bucket_location", {"LocationConstraint": "eu-west-2"})
    stubber.add_client_error(
        "get_public_access_block",
        service_error_code="NoSuchPublicAccessBlockConfiguration",
        service_message="none",
        http_status_code=404,
    )
    stubber.add_client_error(
        "get_bucket_policy_status",
        service_error_code="NoSuchBucketPolicy",
        service_message="none",
        http_status_code=404,
    )
    stubber.add_client_error(
        "get_bucket_policy",
        service_error_code="NoSuchBucketPolicy",
        service_message="none",
        http_status_code=404,
    )
    stubber.add_response(
        "get_bucket_acl",
        {
            "Owner": {"ID": "owner"},
            "Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": "owner"}, "Permission": "FULL_CONTROL"}],
        },
    )
    stubber.add_client_error(
        "get_bucket_encryption",
        service_error_code="ServerSideEncryptionConfigurationNotFoundError",
        service_message="none",
        http_status_code=404,
    )
    stubber.add_response("get_bucket_versioning", {})
    stubber.activate()
    try:
        collected = collect_s3(client, ["research-bucket"])
    finally:
        stubber.deactivate()
    bucket = collected["resources"][0]
    assert bucket["region"] == "eu-west-2"
    assert bucket["public_access_block_absent"] is True
    assert bucket["policy_absent"] is True
    assert bucket["policy_is_public"] is False
    assert bucket["encryption_absent"] is True
    assert bucket["encryption_error"] is None
    assert bucket["versioning"] == "Disabled"
    assert bucket["acl_collected"] is True


def test_s3_throttling_does_not_hide_later_encryption_evidence():
    client = _client("s3")
    stubber = Stubber(client)
    stubber.add_response("get_bucket_location", {"LocationConstraint": "eu-west-2"})
    stubber.add_response(
        "get_public_access_block",
        {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        },
    )
    stubber.add_response("get_bucket_policy_status", {"PolicyStatus": {"IsPublic": False}})
    stubber.add_response("get_bucket_policy", {"Policy": '{"Version":"2012-10-17","Statement":[]}'})
    stubber.add_client_error("get_bucket_acl", service_error_code="SlowDown", service_message="slow", http_status_code=503)
    stubber.add_response(
        "get_bucket_encryption",
        {
            "ServerSideEncryptionConfiguration": {
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            }
        },
    )
    stubber.add_response("get_bucket_versioning", {"Status": "Enabled"})
    stubber.activate()
    try:
        collected = collect_s3(client, ["research-bucket"])
    finally:
        stubber.deactivate()
    bucket = collected["resources"][0]
    assert bucket["acl_error"]["class"] == "throttling"
    assert bucket["encryption_algorithm"] == "AES256"
    assert bucket["versioning"] == "Enabled"


def test_ec2_paginates_and_uses_describe_volumes_for_encryption():
    client = _client("ec2")
    stubber = Stubber(client)
    instance = {
        "InstanceId": "i-abc",
        "ImageId": "ami-1",
        "InstanceType": "t3.micro",
        "VpcId": "vpc-1",
        "PrivateIpAddress": "10.0.0.5",
        "State": {"Name": "running"},
        "MetadataOptions": {"HttpTokens": "optional", "HttpEndpoint": "enabled", "HttpPutResponseHopLimit": 2},
        "BlockDeviceMappings": [
            {"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": "vol-1", "Status": "attached", "DeleteOnTermination": True}}
        ],
        "NetworkInterfaces": [],
    }
    stubber.add_response("describe_instances", {"Reservations": [{"Instances": []}], "NextToken": "next"})
    stubber.add_response("describe_instances", {"Reservations": [{"Instances": [instance]}]})
    stubber.add_response(
        "describe_volumes",
        {"Volumes": [{"VolumeId": "vol-1", "Encrypted": False, "Size": 8, "VolumeType": "gp3"}]},
    )
    stubber.activate()
    try:
        collected = collect_ec2(client, ["i-abc"], region="eu-west-2")
    finally:
        stubber.deactivate()
    resource = collected["resources"][0]
    assert resource["metadata_http_tokens"] == "optional"
    assert resource["volumes"][0]["encrypted"] is False
    assert resource["volumes"][0]["encryption_collected"] is True
    assert resource["volumes"][0]["size_gib"] == 8
    assert resource["volumes"][0]["volume_type"] == "gp3"
    assert resource["volumes"][0]["delete_on_termination"] is True


def test_security_group_keeps_outbound_out_of_inbound_rules():
    client = _client("ec2")
    stubber = Stubber(client)
    stubber.add_response(
        "describe_security_groups",
        {
            "SecurityGroups": [
                {
                    "GroupId": "sg-1",
                    "GroupName": "web",
                    "VpcId": "vpc-1",
                    "Description": "web",
                    "IpPermissions": [
                        {
                            "IpProtocol": "tcp",
                            "FromPort": 443,
                            "ToPort": 443,
                            "IpRanges": [{"CidrIp": "10.0.0.0/8"}],
                            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                            "UserIdGroupPairs": [],
                            "PrefixListIds": [],
                        }
                    ],
                    "IpPermissionsEgress": [
                        {"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [], "UserIdGroupPairs": [], "PrefixListIds": []}
                    ],
                }
            ]
        },
    )
    stubber.add_response("describe_vpcs", {"Vpcs": [{"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16"}]})
    stubber.activate()
    try:
        collected = collect_network(client, ["sg-1"], region="eu-west-2")
    finally:
        stubber.deactivate()
    group = collected["resources"][0]
    assert group["outbound_rule_count"] == 1
    assert group["vpc_cidr"] == "10.0.0.0/16"
    inbound_cidrs = group["inbound_rules"][0]["ipv4_cidrs"]
    assert inbound_cidrs == ["10.0.0.0/8"]
    assert group["inbound_rules"][0]["ipv6_cidrs"] == ["::/0"]
    assert "0.0.0.0/0" not in inbound_cidrs


def test_cloudtrail_account_mode_reads_status_and_named_mode_does_not_list_trails():
    client = _client("cloudtrail")
    stubber = Stubber(client)
    stubber.add_response(
        "list_trails",
        {
            "Trails": [
                {
                    "Name": "research-trail",
                    "TrailARN": "arn:aws:cloudtrail:eu-west-2:123456789012:trail/research-trail",
                    "HomeRegion": "eu-west-2",
                }
            ]
        },
    )
    stubber.add_response(
        "describe_trails",
        {
            "trailList": [
                {
                    "Name": "research-trail",
                    "TrailARN": "arn:aws:cloudtrail:eu-west-2:123456789012:trail/research-trail",
                    "HomeRegion": "eu-west-2",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": False,
                    "S3BucketName": "log-bucket",
                    "IncludeGlobalServiceEvents": True,
                    "IsOrganizationTrail": False,
                }
            ]
        },
    )
    stubber.add_response("get_trail_status", {"IsLogging": True})
    stubber.activate()
    try:
        collected = collect_cloudtrail(client, scope_mode="account")
    finally:
        stubber.deactivate()
    trail = collected["resources"][0]
    assert collected["account_level_complete"] is True
    assert trail["is_logging"] is True
    assert trail["log_file_validation_enabled"] is False
    assert trail["s3_bucket_name"] == "log-bucket"

    named = _client("cloudtrail")
    named_stub = Stubber(named)
    named_stub.add_response(
        "get_trail",
        {
            "Trail": {
                "Name": "one-trail",
                "TrailARN": "arn:aws:cloudtrail:eu-west-2:123456789012:trail/one-trail",
                "HomeRegion": "eu-west-2",
                "IsMultiRegionTrail": False,
                "LogFileValidationEnabled": True,
                "S3BucketName": "log-bucket",
            }
        },
    )
    named_stub.add_response("get_trail_status", {"IsLogging": False})
    named_stub.activate()
    try:
        named_collection = collect_cloudtrail(named, scope_mode="named", trail_names=["one-trail"])
    finally:
        named_stub.deactivate()
    assert named_collection["account_level_complete"] is False
    assert named_collection["resources"][0]["is_logging"] is False


def test_truncated_marker_page_without_a_token_is_not_complete():
    class Client:
        def list_access_keys(self, **_kwargs):
            return {"AccessKeyMetadata": ["kept"], "IsTruncated": True}

    _items, error = _marker_pages(Client(), "list_access_keys", "AccessKeyMetadata", "alice", UserName="alice")
    assert error["class"] == "api_error"
    assert error["code"] == "IncompletePagination"


def test_login_profile_access_denied_is_not_no_console():
    from botocore.exceptions import ClientError

    class Client:
        def get_user(self, **_kwargs):
            return {
                "User": {
                    "UserName": "alice",
                    "UserId": "AIDAEXAMPLE123456",
                    "Arn": "arn:aws:iam::123456789012:user/alice",
                    "CreateDate": WHEN,
                }
            }

        def get_login_profile(self, **_kwargs):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied"}}, "GetLoginProfile")

        def list_mfa_devices(self, **_kwargs):
            return {"MFADevices": [], "IsTruncated": False}

        def list_access_keys(self, **_kwargs):
            return {"AccessKeyMetadata": [], "IsTruncated": False}

        def list_attached_user_policies(self, **_kwargs):
            return {"AttachedPolicies": [], "IsTruncated": False}

        def list_user_policies(self, **_kwargs):
            return {"PolicyNames": [], "IsTruncated": False}

        def list_groups_for_user(self, **_kwargs):
            return {"Groups": [], "IsTruncated": False}

    user = collect_iam(Client(), ["alice"])["resources"][0]
    assert user["console_access"] is None
    assert user["console_error"]["class"] == "access_denied"
    assert user["console_error"]["code"] == "AccessDenied"


def test_account_public_access_block_uses_the_supplied_account_id():
    client = _client("s3control")
    stubber = Stubber(client)
    stubber.add_response(
        "get_public_access_block",
        {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        },
        expected_params={"AccountId": "123456789012"},
    )
    stubber.activate()
    try:
        collected = collect_account_public_access_block(client, "123456789012")
    finally:
        stubber.deactivate()
    assert collected["collected"] is True
    assert collected["absent"] is False
    assert collected["configuration"]["BlockPublicPolicy"] is True

    missing = _client("s3control")
    missing_stub = Stubber(missing)
    missing_stub.add_client_error(
        "get_public_access_block",
        service_error_code="NoSuchPublicAccessBlockConfiguration",
        service_message="none",
        http_status_code=404,
        expected_params={"AccountId": "210987654321"},
    )
    missing_stub.activate()
    try:
        absent = collect_account_public_access_block(missing, "210987654321")
    finally:
        missing_stub.deactivate()
    assert absent["absent"] is True
    assert absent["error"] is None
    try:
        collect_account_public_access_block(client, "123")
    except ValueError:
        refused = True
    else:
        refused = False
    assert refused is True


def test_cloudtrail_status_is_not_called_outside_the_authorised_home_region():
    class Client:
        def list_trails(self, **_kwargs):
            return {
                "Trails": [
                    {
                        "Name": "other-region",
                        "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/other-region",
                        "HomeRegion": "us-east-1",
                    }
                ]
            }

        def describe_trails(self, **_kwargs):
            return {
                "trailList": [
                    {
                        "Name": "other-region",
                        "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/other-region",
                        "HomeRegion": "us-east-1",
                        "IsMultiRegionTrail": True,
                        "LogFileValidationEnabled": True,
                    }
                ]
            }

        def get_trail_status(self, **_kwargs):
            raise AssertionError("GetTrailStatus was called outside eu-west-2")

    collected = collect_cloudtrail(
        Client(),
        scope_mode="account",
        authorised_home_regions=frozenset({"eu-west-2"}),
    )
    trail = collected["resources"][0]
    assert trail["is_logging"] is None
    assert trail["status_skipped"] == "home_region_outside_authorised_regions"
    assert trail["status_error"] is None
