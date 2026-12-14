"""Write labelled synthetic fixtures and a separate expected-outcome file.

The expected rows are authored here. They are not produced by calling the
detector. Re-running this script only rewrites the JSON files.
"""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

OUT = Path(__file__).resolve().parent
LABEL = "SYNTHETIC FIXTURES — not live AWS evidence"
ORACLE_LABEL = "Expected outcomes for synthetic fixtures. These rows are not detector output and are not live AWS evidence."

BPA_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}
BPA_OFF = {key: False for key in BPA_ON}
ACCOUNT_BPA_ABSENT = {"collected": True, "absent": True, "configuration": None, "error": None}
ACCOUNT_BPA_BLOCKING = {
    "collected": True,
    "absent": False,
    "configuration": dict(BPA_ON),
    "error": None,
}
ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTH_USERS = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"
AS_OF_DT = datetime(2026, 6, 1, tzinfo=timezone.utc)
AS_OF = AS_OF_DT.isoformat()
EXACT_90 = (AS_OF_DT - timedelta(days=90)).isoformat()
OVER_90 = (AS_OF_DT - timedelta(days=90, seconds=1)).isoformat()
AGE_11 = (AS_OF_DT - timedelta(days=11)).isoformat()
AGE_10 = (AS_OF_DT - timedelta(days=10)).isoformat()


def iam_user(name="alice", **overrides):
    record = {
        "user_name": name,
        "console_access": True,
        "console_error": None,
        "mfa_devices": [{"serial_number": "arn:aws:iam::123456789012:mfa/alice"}],
        "mfa_error": None,
        "access_keys": [],
        "access_keys_error": None,
        "policies": [],
        "policies_error": None,
        "identity_error": None,
    }
    record.update(overrides)
    return record


def policy(name, document, arn=None, source="user_inline", group_name=None, document_error=None):
    return {
        "policy_name": name,
        "policy_arn": arn,
        "source": source,
        "group_name": group_name,
        "document": document,
        "document_error": document_error,
    }


def allow(action, resource="*", effect="Allow", condition=None, not_action=False):
    statement = {"Effect": effect, "Resource": resource}
    if not_action:
        statement["NotAction"] = action
    else:
        statement["Action"] = action
    if condition:
        statement["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [statement]}


def key(key_id, created, status="Active"):
    return {"access_key_id": key_id, "status": status, "create_date": created}


def bucket(name="research-bucket", **overrides):
    record = {
        "name": name,
        "region": "eu-west-2",
        "public_access_block": BPA_ON,
        "public_access_block_absent": False,
        "public_access_block_collected": True,
        "public_access_block_error": None,
        "policy_is_public": False,
        "policy_absent": False,
        "policy_collected": True,
        "policy_error": None,
        "policy_document": None,
        "acl_grants": [{"grantee_uri": None, "permission": "FULL_CONTROL"}],
        "acl_collected": True,
        "acl_error": None,
        "encryption_algorithm": "AES256",
        "encryption_absent": False,
        "encryption_collected": True,
        "encryption_error": None,
        "versioning": "Enabled",
        "versioning_collected": True,
        "versioning_error": None,
        "identity_error": None,
    }
    record.update(overrides)
    return record


def instance(instance_id="i-research", **overrides):
    record = {
        "instance_id": instance_id,
        "region": "eu-west-2",
        "metadata_http_tokens": "required",
        "metadata_http_endpoint": "enabled",
        "metadata_hop_limit": 1,
        "metadata_collected": True,
        "metadata_error": None,
        "public_ipv4": None,
        "ipv6_addresses": [],
        "network_collected": True,
        "network_error": None,
        "volumes": [
            {"volume_id": "vol-research", "encrypted": True, "encryption_collected": True, "encryption_error": None}
        ],
        "volumes_error": None,
        "identity_error": None,
    }
    record.update(overrides)
    return record


def rule(protocol, start, end, ipv4=None, ipv6=None, prefix=None, groups=None, interpretable=True):
    return {
        "ip_protocol": protocol,
        "from_port": start,
        "to_port": end,
        "ipv4_cidrs": ipv4 or [],
        "ipv6_cidrs": ipv6 or [],
        "prefix_list_ids": prefix or [],
        "source_security_group_ids": groups or [],
        "interpretable": interpretable,
        "unresolved_cidr": not interpretable,
    }


def security_group(rules, group_id="sg-research", outbound=0, **overrides):
    record = {
        "group_id": group_id,
        "group_name": "research",
        "region": "eu-west-2",
        "vpc_id": "vpc-research",
        "vpc_cidr": "10.0.0.0/16",
        "vpc_error": None,
        "inbound_rules": rules,
        "outbound_rule_count": outbound,
        "identity_error": None,
    }
    record.update(overrides)
    return record


def trail(name="research-trail", **overrides):
    record = {
        "name": name,
        "home_region": "eu-west-2",
        "is_multi_region": True,
        "log_file_validation_enabled": True,
        "is_logging": True,
        "status_error": None,
        "identity_error": None,
    }
    record.update(overrides)
    return record


def named(resources, errors=None, description="Synthetic named scope.", **extra):
    payload = {
        "scope_mode": "named",
        "account_level_complete": False,
        "resources": resources,
        "errors": errors or [],
        "scope_description": description,
    }
    payload.update(extra)
    return payload


def account_section(resources, *, complete=True, errors=None):
    return {
        "scope_mode": "account",
        "account_level_complete": complete,
        "resources": resources,
        "errors": errors or [],
        "scope_description": "Synthetic account-complete CloudTrail scope.",
    }


def none_section():
    return {
        "scope_mode": "none",
        "account_level_complete": False,
        "resources": [],
        "errors": [],
        "scope_description": "Not authorised.",
    }


def error(code, error_class, operation, resource="alice"):
    return {"code": code, "class": error_class, "operation": operation, "message": "synthetic error", "resource": resource}


def row(rule_id, resource, status, finding_class, exposure, permission):
    return {
        "rule_id": rule_id,
        "resource_identifier": resource,
        "assessment_status": status,
        "finding_class": finding_class,
        "exposure_indicator": exposure,
        "permission_indicator": permission,
    }


def iam_rows(name, one, two, three, key_id=None):
    third_resource = f"{name}/{key_id}" if key_id else name
    return [row("IAM-001", name, *one), row("IAM-002", name, *two), row("IAM-003", third_resource, *three)]


PASS = ("PASS", "none", "none", "none")
NA = ("NOT_APPLICABLE", "none", "none", "not_applicable")
UNKNOWN = ("UNKNOWN", "none", "unknown", "unknown")
ERROR = ("ERROR", "none", "unknown", "unknown")
FAIL_MFA = ("FAIL", "misconfiguration", "none", "console_without_mfa")
FAIL_ADMIN = ("FAIL", "permission_indicator", "none", "explicit_broad_admin_indicator")
FAIL_KEY = ("FAIL", "misconfiguration", "none", "stale_active_access_key")


def case(case_id, evaluator, section=None, account=None, expect=None, **config):
    payload = {"case_id": case_id, "evaluator": evaluator, "config": {"as_of": AS_OF, "evidence_source": "synthetic_fixture"}}
    payload["config"].update(config)
    if account is not None:
        payload["account"] = account
    else:
        payload["section"] = section
    payload["expect"] = expect
    return payload


def build():
    fresh = "2026-05-01T00:00:00+00:00"
    cases = [
        case(
            "iam_console_without_mfa",
            "iam",
            named([iam_user(console_access=True, mfa_devices=[])]),
            expect=iam_rows("alice", FAIL_MFA, PASS, NA),
        ),
        case(
            "iam_console_with_mfa",
            "iam",
            named([iam_user()]),
            expect=iam_rows("alice", PASS, PASS, NA),
        ),
        case(
            "iam_no_console",
            "iam",
            named([iam_user(console_access=False, mfa_devices=[])]),
            expect=iam_rows("alice", NA, PASS, NA),
        ),
        case(
            "iam_login_profile_access_denied",
            "iam",
            named(
                [
                    iam_user(
                        console_access=None,
                        console_error=error("AccessDenied", "access_denied", "GetLoginProfile"),
                    )
                ]
            ),
            expect=iam_rows("alice", ERROR, PASS, NA),
        ),
        case(
            "iam_administrator_access",
            "iam",
            named(
                [
                    iam_user(
                        policies=[
                            policy(
                                "AdministratorAccess",
                                None,
                                arn="arn:aws:iam::aws:policy/AdministratorAccess",
                                source="group_managed",
                                group_name="admins",
                            )
                        ]
                    )
                ]
            ),
            expect=iam_rows("alice", PASS, FAIL_ADMIN, NA),
        ),
        case(
            "iam_inline_action_star",
            "iam",
            named([iam_user(policies=[policy("wide", allow("*"))])]),
            expect=iam_rows("alice", PASS, FAIL_ADMIN, NA),
        ),
        case(
            "iam_inline_iam_star",
            "iam",
            named([iam_user(policies=[policy("iam-admin", allow("iam:*"))])]),
            expect=iam_rows("alice", PASS, FAIL_ADMIN, NA),
        ),
        case(
            "iam_service_wildcard_not_admin",
            "iam",
            named(
                [
                    iam_user(
                        policies=[
                            policy(
                                "PowerUserAccess",
                                allow("s3:*"),
                                arn="arn:aws:iam::aws:policy/PowerUserAccess",
                                source="user_managed",
                            )
                        ]
                    )
                ]
            ),
            expect=iam_rows("alice", PASS, PASS, NA),
        ),
        case(
            "iam_deny_star",
            "iam",
            named([iam_user(policies=[policy("deny", allow("*", effect="Deny"))])]),
            expect=iam_rows("alice", PASS, PASS, NA),
        ),
        case(
            "iam_notaction_not_indicator",
            "iam",
            named([iam_user(policies=[policy("not", allow("iam:CreateUser", not_action=True))])]),
            expect=iam_rows("alice", PASS, PASS, NA),
        ),
        case(
            "iam_star_with_unevaluated_condition",
            "iam",
            named(
                [
                    iam_user(
                        policies=[
                            policy("conditional", allow("*", condition={"Bool": {"aws:MultiFactorAuthPresent": "true"}}))
                        ]
                    )
                ]
            ),
            expect=iam_rows("alice", PASS, FAIL_ADMIN, NA),
        ),
        case(
            "iam_policy_access_denied",
            "iam",
            named([iam_user(policies=None, policies_error=error("AccessDenied", "access_denied", "ListAttachedUserPolicies"))]),
            expect=iam_rows("alice", PASS, ERROR, NA),
        ),
        case(
            "iam_uninterpretable_policy",
            "iam",
            named([iam_user(policies=[policy("broken", "not-json")])]),
            expect=iam_rows("alice", PASS, UNKNOWN, NA),
        ),
        case(
            "iam_key_age_exact_boundary",
            "iam",
            named([iam_user(access_keys=[key("AKIAEXACT", EXACT_90)])]),
            expect=[
                row("IAM-001", "alice", *PASS),
                row("IAM-002", "alice", *PASS),
                row("IAM-003", "alice/AKIAEXACT", *PASS),
            ],
        ),
        case(
            "iam_key_age_just_over_boundary",
            "iam",
            named([iam_user(access_keys=[key("AKIAOVER", OVER_90)])]),
            expect=[
                row("IAM-001", "alice", *PASS),
                row("IAM-002", "alice", *PASS),
                row("IAM-003", "alice/AKIAOVER", *FAIL_KEY),
            ],
        ),
        case(
            "iam_inactive_old_key",
            "iam",
            named([iam_user(access_keys=[key("AKIAOLD", "2020-01-01T00:00:00+00:00", status="Inactive")])]),
            expect=[
                row("IAM-001", "alice", *PASS),
                row("IAM-002", "alice", *PASS),
                row("IAM-003", "alice/AKIAOLD", *NA),
            ],
        ),
        case(
            "iam_key_missing_create_date",
            "iam",
            named([iam_user(access_keys=[{"access_key_id": "AKIADATE", "status": "Active", "create_date": None}])]),
            expect=[
                row("IAM-001", "alice", *PASS),
                row("IAM-002", "alice", *PASS),
                row("IAM-003", "alice/AKIADATE", *UNKNOWN),
            ],
        ),
        case(
            "iam_custom_age_threshold",
            "iam",
            named([iam_user(access_keys=[key("AKIA11", AGE_11), key("AKIA10", AGE_10)])]),
            expect=[
                row("IAM-001", "alice", *PASS),
                row("IAM-002", "alice", *PASS),
                row("IAM-003", "alice/AKIA10", *PASS),
                row("IAM-003", "alice/AKIA11", *FAIL_KEY),
            ],
            access_key_max_age_days=10,
        ),
        case(
            "iam_user_access_denied",
            "iam",
            named([{"user_name": "alice", "identity_error": error("AccessDenied", "access_denied", "GetUser")}]),
            expect=iam_rows("alice", ERROR, ERROR, ERROR),
        ),
        case(
            "iam_expired_section",
            "iam",
            named([], errors=[error("ExpiredToken", "expired_credentials", "GetUser")]),
            expect=[row(rule, "authorised-scope", *ERROR) for rule in ("IAM-001", "IAM-002", "IAM-003")],
        ),
        case(
            "iam_empty_scope",
            "iam",
            named([]),
            expect=[row(rule, "authorised-scope", *NA) for rule in ("IAM-001", "IAM-002", "IAM-003")],
        ),
        case(
            "iam_scope_not_authorised",
            "iam",
            none_section(),
            expect=[row(rule, "authorised-scope", *UNKNOWN) for rule in ("IAM-001", "IAM-002", "IAM-003")],
        ),
        case(
            "s3_compliant",
            "s3",
            named([bucket()]),
            expect=[row("S3-001", "research-bucket", *PASS), row("S3-002", "research-bucket", *PASS), row("S3-003", "research-bucket", *PASS)],
        ),
        case(
            "s3_default_encryption_absent",
            "s3",
            named([bucket(encryption_algorithm=None, encryption_absent=True)]),
            expect=[row("S3-001", "research-bucket", *PASS), row("S3-002", "research-bucket", *PASS), row("S3-003", "research-bucket", *PASS)],
        ),
        case(
            "s3_explicit_kms",
            "s3",
            named([bucket(encryption_algorithm="aws:kms")]),
            expect=[row("S3-001", "research-bucket", *PASS), row("S3-002", "research-bucket", *PASS), row("S3-003", "research-bucket", *PASS)],
        ),
        case(
            "s3_require_kms_not_met",
            "s3",
            named([bucket()]),
            expect=[
                row("S3-001", "research-bucket", *PASS),
                row("S3-002", "research-bucket", "FAIL", "control_gap", "none", "none"),
                row("S3-003", "research-bucket", *PASS),
            ],
            s3_require_kms=True,
        ),
        case(
            "s3_bogus_algorithm",
            "s3",
            named([bucket(encryption_algorithm="NONE")]),
            expect=[
                row("S3-001", "research-bucket", *PASS),
                row("S3-002", "research-bucket", "FAIL", "misconfiguration", "none", "none"),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_encryption_access_denied",
            "s3",
            named([bucket(encryption_error=error("AccessDenied", "access_denied", "GetBucketEncryption", "research-bucket"), encryption_collected=False)]),
            expect=[
                row("S3-001", "research-bucket", *PASS),
                row("S3-002", "research-bucket", *ERROR),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_encryption_not_collected",
            "s3",
            named([bucket(encryption_algorithm=None, encryption_collected=False, encryption_absent=False)]),
            expect=[
                row("S3-001", "research-bucket", *PASS),
                row("S3-002", "research-bucket", *UNKNOWN),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_public_policy",
            "s3",
            named(
                [bucket(policy_is_public=True, public_access_block=BPA_OFF)],
                account_public_access_block=ACCOUNT_BPA_ABSENT,
            ),
            expect=[
                row("S3-001", "research-bucket", "FAIL", "misconfiguration", "public_bucket", "none"),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_public_policy_account_bpa_unknown",
            "s3",
            named([bucket(policy_is_public=True, public_access_block=BPA_OFF)]),
            expect=[
                row("S3-001", "research-bucket", "FAIL", "control_gap", "bucket_configuration_weakness", "none"),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_public_policy_blocked_by_account_bpa",
            "s3",
            named(
                [bucket(policy_is_public=True, public_access_block=BPA_OFF)],
                account_public_access_block=ACCOUNT_BPA_BLOCKING,
            ),
            expect=[
                row("S3-001", "research-bucket", "FAIL", "control_gap", "public_policy_latent", "none"),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_public_policy_account_bpa_error",
            "s3",
            named(
                [bucket(policy_is_public=True, public_access_block=BPA_OFF)],
                account_public_access_block={
                    "collected": False,
                    "absent": False,
                    "configuration": None,
                    "error": error("AccessDenied", "access_denied", "GetAccountPublicAccessBlock", "account"),
                },
            ),
            expect=[
                row("S3-001", "research-bucket", "FAIL", "control_gap", "bucket_configuration_weakness", "none"),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_public_acl_all_users",
            "s3",
            named(
                [
                    bucket(
                        acl_grants=[{"grantee_uri": ALL_USERS, "permission": "READ"}],
                        public_access_block={**BPA_ON, "BlockPublicAcls": False, "IgnorePublicAcls": False},
                    )
                ],
                account_public_access_block=ACCOUNT_BPA_ABSENT,
            ),
            expect=[
                row("S3-001", "research-bucket", "FAIL", "misconfiguration", "public_bucket", "none"),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_public_acl_authenticated_users",
            "s3",
            named(
                [
                    bucket(
                        acl_grants=[{"grantee_uri": AUTH_USERS, "permission": "READ"}],
                        public_access_block={**BPA_ON, "BlockPublicAcls": False, "IgnorePublicAcls": False},
                    )
                ],
                account_public_access_block=ACCOUNT_BPA_ABSENT,
            ),
            expect=[
                row("S3-001", "research-bucket", "FAIL", "misconfiguration", "public_bucket", "none"),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_log_delivery_acl_not_public",
            "s3",
            named(
                [
                    bucket(
                        acl_grants=[
                            {"grantee_uri": "http://acs.amazonaws.com/groups/s3/LogDelivery", "permission": "WRITE"}
                        ]
                    )
                ]
            ),
            expect=[row("S3-001", "research-bucket", *PASS), row("S3-002", "research-bucket", *PASS), row("S3-003", "research-bucket", *PASS)],
        ),
        case(
            "s3_latent_public_policy",
            "s3",
            named([bucket(policy_is_public=True)]),
            expect=[
                row("S3-001", "research-bucket", "FAIL", "control_gap", "public_policy_latent", "none"),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_bpa_incomplete",
            "s3",
            named([bucket(public_access_block={**BPA_ON, "RestrictPublicBuckets": False})]),
            expect=[
                row("S3-001", "research-bucket", "FAIL", "control_gap", "not_confirmed", "none"),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_bpa_absent",
            "s3",
            named([bucket(public_access_block=None, public_access_block_absent=True)]),
            expect=[
                row("S3-001", "research-bucket", "FAIL", "control_gap", "not_confirmed", "none"),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_acl_not_collected",
            "s3",
            named([bucket(acl_collected=False, acl_grants=None)]),
            expect=[
                row("S3-001", "research-bucket", *UNKNOWN),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
            ],
        ),
        case(
            "s3_versioning_disabled",
            "s3",
            named([bucket(versioning="Disabled")]),
            expect=[
                row("S3-001", "research-bucket", *PASS),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", "FAIL", "control_gap", "none", "none"),
            ],
        ),
        case(
            "s3_versioning_suspended",
            "s3",
            named([bucket(versioning="Suspended")]),
            expect=[
                row("S3-001", "research-bucket", *PASS),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", "FAIL", "control_gap", "none", "none"),
            ],
        ),
        case(
            "s3_versioning_throttled",
            "s3",
            named([bucket(versioning_error=error("SlowDown", "throttling", "GetBucketVersioning", "research-bucket"), versioning_collected=False)]),
            expect=[
                row("S3-001", "research-bucket", *PASS),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *ERROR),
            ],
        ),
        case(
            "s3_missing_configuration",
            "s3",
            named(
                [
                    bucket(
                        public_access_block=None,
                        public_access_block_collected=False,
                        public_access_block_absent=False,
                        policy_collected=False,
                        policy_is_public=None,
                        acl_collected=False,
                        acl_grants=None,
                        encryption_collected=False,
                        encryption_algorithm=None,
                        versioning_collected=False,
                        versioning=None,
                    )
                ]
            ),
            expect=[row(rule, "research-bucket", *UNKNOWN) for rule in ("S3-001", "S3-002", "S3-003")],
        ),
        case(
            "s3_empty_scope",
            "s3",
            named([]),
            expect=[row(rule, "authorised-scope", *NA) for rule in ("S3-001", "S3-002", "S3-003")],
        ),
        case(
            "s3_scope_not_authorised",
            "s3",
            none_section(),
            expect=[row(rule, "authorised-scope", *UNKNOWN) for rule in ("S3-001", "S3-002", "S3-003")],
        ),
        case(
            "ec2_compliant_private",
            "ec2",
            named([instance()]),
            expect=[
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "vol-research", *PASS),
                row("EC2-003", "i-research", *PASS),
            ],
        ),
        case(
            "ec2_imds_optional",
            "ec2",
            named([instance(metadata_http_tokens="optional")]),
            expect=[
                row("EC2-001", "i-research", "FAIL", "misconfiguration", "none", "none"),
                row("EC2-002", "vol-research", *PASS),
                row("EC2-003", "i-research", *PASS),
            ],
        ),
        case(
            "ec2_metadata_endpoint_disabled",
            "ec2",
            named([instance(metadata_http_endpoint="disabled", metadata_http_tokens="optional")]),
            expect=[
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "vol-research", *PASS),
                row("EC2-003", "i-research", *PASS),
            ],
        ),
        case(
            "ec2_hop_limit_not_a_failure",
            "ec2",
            named([instance(metadata_hop_limit=2)]),
            expect=[
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "vol-research", *PASS),
                row("EC2-003", "i-research", *PASS),
            ],
        ),
        case(
            "ec2_tokens_required_mixed_case",
            "ec2",
            named([instance(metadata_http_tokens="Required")]),
            expect=[
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "vol-research", *PASS),
                row("EC2-003", "i-research", *PASS),
            ],
        ),
        case(
            "ec2_metadata_not_collected",
            "ec2",
            named([instance(metadata_collected=False, metadata_http_tokens=None, metadata_http_endpoint=None)]),
            expect=[
                row("EC2-001", "i-research", *UNKNOWN),
                row("EC2-002", "vol-research", *PASS),
                row("EC2-003", "i-research", *PASS),
            ],
        ),
        case(
            "ec2_unencrypted_volume",
            "ec2",
            named(
                [
                    instance(
                        volumes=[
                            {"volume_id": "vol-research", "encrypted": False, "encryption_collected": True, "encryption_error": None}
                        ]
                    )
                ]
            ),
            expect=[
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "vol-research", "FAIL", "misconfiguration", "none", "none"),
                row("EC2-003", "i-research", *PASS),
            ],
        ),
        case(
            "ec2_volume_encryption_missing",
            "ec2",
            named(
                [
                    instance(
                        volumes=[
                            {"volume_id": "vol-research", "encrypted": None, "encryption_collected": False, "encryption_error": None}
                        ]
                    )
                ]
            ),
            expect=[
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "vol-research", *UNKNOWN),
                row("EC2-003", "i-research", *PASS),
            ],
        ),
        case(
            "ec2_no_ebs_volumes",
            "ec2",
            named([instance(volumes=[])]),
            expect=[
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "i-research", *NA),
                row("EC2-003", "i-research", *PASS),
            ],
        ),
        case(
            "ec2_public_ipv4",
            "ec2",
            named([instance(public_ipv4="203.0.113.10")]),
            expect=[
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "vol-research", *PASS),
                row("EC2-003", "i-research", "FAIL", "contextual_indicator", "contextual_public_ip", "none"),
            ],
        ),
        case(
            "ec2_public_ipv6",
            "ec2",
            named([instance(ipv6_addresses=["2001:db8::1"])]),
            expect=[
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "vol-research", *PASS),
                row("EC2-003", "i-research", "FAIL", "contextual_indicator", "contextual_public_ipv6", "none"),
            ],
        ),
        case(
            "ec2_unique_local_ipv6",
            "ec2",
            named([instance(ipv6_addresses=["fd00::1", "fe80::1"])]),
            expect=[
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "vol-research", *PASS),
                row("EC2-003", "i-research", *PASS),
            ],
        ),
        case(
            "ec2_instance_access_denied",
            "ec2",
            named([{"instance_id": "i-research", "region": "eu-west-2", "identity_error": error("UnauthorizedOperation", "access_denied", "DescribeInstances", "i-research")}]),
            expect=[row(rule, "i-research", *ERROR) for rule in ("EC2-001", "EC2-002", "EC2-003")],
        ),
        case(
            "ec2_empty_scope",
            "ec2",
            named([]),
            expect=[row(rule, "authorised-scope", *NA) for rule in ("EC2-001", "EC2-002", "EC2-003")],
        ),
        case(
            "network_restricted_ssh",
            "network",
            named([security_group([rule("tcp", 22, 22, ["10.0.0.0/8"])])]),
            expect=[row("VPC-001", "sg-research", *PASS), row("VPC-002", "sg-research", *PASS), row("VPC-003", "sg-research", *PASS)],
        ),
        case(
            "network_ssh_ipv4_world",
            "network",
            named([security_group([rule("tcp", 22, 22, ["0.0.0.0/0"])])]),
            expect=[
                row("VPC-001", "sg-research", "FAIL", "misconfiguration", "internet_ssh", "none"),
                row("VPC-002", "sg-research", *PASS),
                row("VPC-003", "sg-research", *PASS),
            ],
        ),
        case(
            "network_ssh_ipv6_world",
            "network",
            named([security_group([rule("tcp", 22, 22, ipv6=["::/0"])])]),
            expect=[
                row("VPC-001", "sg-research", "FAIL", "misconfiguration", "internet_ssh", "none"),
                row("VPC-002", "sg-research", *PASS),
                row("VPC-003", "sg-research", *PASS),
            ],
        ),
        case(
            "network_rdp_ipv4_world",
            "network",
            named([security_group([rule("tcp", 3389, 3389, ["0.0.0.0/0"])])]),
            expect=[
                row("VPC-001", "sg-research", *PASS),
                row("VPC-002", "sg-research", "FAIL", "misconfiguration", "internet_rdp", "none"),
                row("VPC-003", "sg-research", *PASS),
            ],
        ),
        case(
            "network_all_protocols_world",
            "network",
            named([security_group([rule("-1", None, None, ["0.0.0.0/0"])])]),
            expect=[
                row("VPC-001", "sg-research", "FAIL", "misconfiguration", "internet_ssh", "none"),
                row("VPC-002", "sg-research", "FAIL", "misconfiguration", "internet_rdp", "none"),
                row("VPC-003", "sg-research", "FAIL", "misconfiguration", "internet_all_ports", "none"),
            ],
        ),
        case(
            "network_tcp_all_ports_world",
            "network",
            named([security_group([rule("tcp", 0, 65535, ["0.0.0.0/0"])])]),
            expect=[
                row("VPC-001", "sg-research", "FAIL", "misconfiguration", "internet_ssh", "none"),
                row("VPC-002", "sg-research", "FAIL", "misconfiguration", "internet_rdp", "none"),
                row("VPC-003", "sg-research", "FAIL", "misconfiguration", "internet_all_ports", "none"),
            ],
        ),
        case(
            "network_wide_range_not_all_ports",
            "network",
            named([security_group([rule("tcp", 22, 3389, ["0.0.0.0/0"])])]),
            expect=[
                row("VPC-001", "sg-research", "FAIL", "misconfiguration", "internet_ssh", "none"),
                row("VPC-002", "sg-research", "FAIL", "misconfiguration", "internet_rdp", "none"),
                row("VPC-003", "sg-research", *PASS),
            ],
        ),
        case(
            "network_udp_22_not_ssh",
            "network",
            named([security_group([rule("udp", 22, 22, ["0.0.0.0/0"])])]),
            expect=[row("VPC-001", "sg-research", *PASS), row("VPC-002", "sg-research", *PASS), row("VPC-003", "sg-research", *PASS)],
        ),
        case(
            "network_outbound_world_ignored",
            "network",
            named([security_group([], outbound=1)]),
            expect=[row("VPC-001", "sg-research", *PASS), row("VPC-002", "sg-research", *PASS), row("VPC-003", "sg-research", *PASS)],
        ),
        case(
            "network_self_reference",
            "network",
            named([security_group([rule("tcp", 22, 22, groups=["sg-research"])])]),
            expect=[row("VPC-001", "sg-research", *PASS), row("VPC-002", "sg-research", *PASS), row("VPC-003", "sg-research", *PASS)],
        ),
        case(
            "network_prefix_list_unresolved",
            "network",
            named([security_group([rule("tcp", 22, 22, prefix=["pl-world"])])]),
            expect=[
                row("VPC-001", "sg-research", *UNKNOWN),
                row("VPC-002", "sg-research", *PASS),
                row("VPC-003", "sg-research", *PASS),
            ],
        ),
        case(
            "network_http_world_out_of_scope",
            "network",
            named([security_group([rule("tcp", 80, 80, ["0.0.0.0/0"])])]),
            expect=[row("VPC-001", "sg-research", *PASS), row("VPC-002", "sg-research", *PASS), row("VPC-003", "sg-research", *PASS)],
        ),
        case(
            "network_port_22_boundary",
            "network",
            named([security_group([rule("tcp", 22, 22, ["0.0.0.0/0"])])]),
            expect=[
                row("VPC-001", "sg-research", "FAIL", "misconfiguration", "internet_ssh", "none"),
                row("VPC-002", "sg-research", *PASS),
                row("VPC-003", "sg-research", *PASS),
            ],
        ),
        case(
            "network_port_23_not_ssh",
            "network",
            named([security_group([rule("tcp", 23, 23, ["0.0.0.0/0"])])]),
            expect=[row("VPC-001", "sg-research", *PASS), row("VPC-002", "sg-research", *PASS), row("VPC-003", "sg-research", *PASS)],
        ),
        case(
            "network_empty_scope",
            "network",
            named([]),
            expect=[row(rule, "authorised-scope", *NA) for rule in ("VPC-001", "VPC-002", "VPC-003")],
        ),
        case(
            "network_access_denied",
            "network",
            named([], errors=[error("UnauthorizedOperation", "access_denied", "DescribeSecurityGroups", "sg-research")]),
            expect=[row(rule, "authorised-scope", *ERROR) for rule in ("VPC-001", "VPC-002", "VPC-003")],
        ),
        case(
            "cloudtrail_compliant",
            "cloudtrail",
            account_section([trail()]),
            expect=[
                row("CT-001", "research-trail", *PASS),
                row("CT-002", "account", *PASS),
                row("CT-003", "research-trail", *PASS),
            ],
        ),
        case(
            "cloudtrail_absent",
            "cloudtrail",
            account_section([]),
            expect=[
                row("CT-001", "account", "FAIL", "control_gap", "none", "none"),
                row("CT-002", "account", "FAIL", "control_gap", "none", "none"),
                row("CT-003", "account", *NA),
            ],
        ),
        case(
            "cloudtrail_logging_disabled_validation_enabled",
            "cloudtrail",
            account_section([trail(is_logging=False)]),
            expect=[
                row("CT-001", "research-trail", "FAIL", "control_gap", "none", "none"),
                row("CT-002", "account", "FAIL", "control_gap", "none", "none"),
                row("CT-003", "research-trail", *PASS),
            ],
        ),
        case(
            "cloudtrail_single_region",
            "cloudtrail",
            account_section([trail(is_multi_region=False)]),
            expect=[
                row("CT-001", "research-trail", *PASS),
                row("CT-002", "account", "FAIL", "control_gap", "none", "none"),
                row("CT-003", "research-trail", *PASS),
            ],
        ),
        case(
            "cloudtrail_validation_disabled",
            "cloudtrail",
            account_section([trail(log_file_validation_enabled=False)]),
            expect=[
                row("CT-001", "research-trail", *PASS),
                row("CT-002", "account", *PASS),
                row("CT-003", "research-trail", "FAIL", "control_gap", "none", "none"),
            ],
        ),
        case(
            "cloudtrail_status_access_denied",
            "cloudtrail",
            account_section(
                [
                    trail(
                        is_logging=None,
                        status_error=error("AccessDenied", "access_denied", "GetTrailStatus", "research-trail"),
                    )
                ]
            ),
            expect=[
                row("CT-001", "research-trail", *ERROR),
                row("CT-002", "account", *UNKNOWN),
                row("CT-003", "research-trail", *PASS),
            ],
        ),
        case(
            "cloudtrail_scope_not_authorised",
            "cloudtrail",
            none_section(),
            expect=[row(rule, "authorised-scope", *UNKNOWN) for rule in ("CT-001", "CT-002", "CT-003")],
        ),
        case(
            "cloudtrail_named_empty_not_absence",
            "cloudtrail",
            named([]),
            expect=[row(rule, "authorised-scope", *UNKNOWN) for rule in ("CT-001", "CT-002", "CT-003")],
        ),
        case(
            "cloudtrail_expired_credentials",
            "cloudtrail",
            account_section([], complete=False, errors=[error("ExpiredToken", "expired_credentials", "DescribeTrails", None)]),
            expect=[row(rule, "authorised-scope", *ERROR) for rule in ("CT-001", "CT-002", "CT-003")],
        ),
    ]
    old_key = key("AKIAOLD", "2020-01-01T00:00:00+00:00")
    mixed_user = iam_user(
        console_access=True,
        mfa_devices=[],
        access_keys=[old_key],
        policies=[policy("wide", allow("*"))],
    )
    mixed_bucket = bucket(
        name="public-bucket",
        policy_is_public=True,
        public_access_block=BPA_OFF,
        encryption_algorithm=None,
        encryption_absent=True,
        versioning="Suspended",
    )
    mixed_instance = instance(
        metadata_http_tokens="optional",
        public_ipv4="203.0.113.8",
        volumes=[{"volume_id": "vol-open", "encrypted": False, "encryption_collected": True, "encryption_error": None}],
    )
    mixed = {
        "iam": named([mixed_user]),
        "s3": named([mixed_bucket], account_public_access_block=ACCOUNT_BPA_ABSENT),
        "ec2": named([mixed_instance]),
        "network": named([security_group([rule("tcp", 22, 22, ["0.0.0.0/0"])], group_id="sg-ssh")]),
        "cloudtrail": account_section([]),
    }
    cases.append(
        case(
            "account_mixed_indicators",
            "account",
            account=mixed,
            expect=[
                row("IAM-001", "alice", *FAIL_MFA),
                row("IAM-002", "alice", *FAIL_ADMIN),
                row("IAM-003", "alice/AKIAOLD", *FAIL_KEY),
                row("S3-001", "public-bucket", "FAIL", "misconfiguration", "public_bucket", "none"),
                row("S3-002", "public-bucket", *PASS),
                row("S3-003", "public-bucket", "FAIL", "control_gap", "none", "none"),
                row("EC2-001", "i-research", "FAIL", "misconfiguration", "none", "none"),
                row("EC2-002", "vol-open", "FAIL", "misconfiguration", "none", "none"),
                row("EC2-003", "i-research", "FAIL", "contextual_indicator", "contextual_public_ip", "none"),
                row("VPC-001", "sg-ssh", "FAIL", "misconfiguration", "internet_ssh", "none"),
                row("VPC-002", "sg-ssh", *PASS),
                row("VPC-003", "sg-ssh", *PASS),
                row("CT-001", "account", "FAIL", "control_gap", "none", "none"),
                row("CT-002", "account", "FAIL", "control_gap", "none", "none"),
                row("CT-003", "account", *NA),
            ],
        )
    )
    compliant = {
        "iam": named([iam_user(access_keys=[key("AKIANEW", fresh)])]),
        "s3": named([bucket()]),
        "ec2": named([instance()]),
        "network": named([security_group([rule("tcp", 22, 22, ["10.0.0.0/8"])])]),
        "cloudtrail": account_section([trail()]),
    }
    cases.append(
        case(
            "account_compliant_configuration",
            "account",
            account=compliant,
            expect=[
                row("IAM-001", "alice", *PASS),
                row("IAM-002", "alice", *PASS),
                row("IAM-003", "alice/AKIANEW", *PASS),
                row("S3-001", "research-bucket", *PASS),
                row("S3-002", "research-bucket", *PASS),
                row("S3-003", "research-bucket", *PASS),
                row("EC2-001", "i-research", *PASS),
                row("EC2-002", "vol-research", *PASS),
                row("EC2-003", "i-research", *PASS),
                row("VPC-001", "sg-research", *PASS),
                row("VPC-002", "sg-research", *PASS),
                row("VPC-003", "sg-research", *PASS),
                row("CT-001", "research-trail", *PASS),
                row("CT-002", "account", *PASS),
                row("CT-003", "research-trail", *PASS),
            ],
        )
    )
    unauthorised = {name: none_section() for name in ("iam", "s3", "ec2", "network", "cloudtrail")}
    rule_ids = (
        "IAM-001",
        "IAM-002",
        "IAM-003",
        "S3-001",
        "S3-002",
        "S3-003",
        "EC2-001",
        "EC2-002",
        "EC2-003",
        "VPC-001",
        "VPC-002",
        "VPC-003",
        "CT-001",
        "CT-002",
        "CT-003",
    )
    cases.append(
        case(
            "account_not_authorised",
            "account",
            account=unauthorised,
            expect=[row(rule_id, "authorised-scope", *UNKNOWN) for rule_id in rule_ids],
        )
    )
    return cases


def main():
    cases = build()
    oracle = {}
    stored = []
    for item in cases:
        expect = item.pop("expect")
        oracle[item["case_id"]] = expect
        stored.append(item)
    (OUT / "synthetic_cases.json").write_text(
        json.dumps({"label": LABEL, "cases": stored}, indent=2),
        encoding="utf-8",
    )
    (OUT / "expected_outcomes.json").write_text(
        json.dumps({"label": ORACLE_LABEL, "cases": oracle}, indent=2),
        encoding="utf-8",
    )
    print(f"cases={len(stored)} oracle_keys={len(oracle)}")


if __name__ == "__main__":
    main()
