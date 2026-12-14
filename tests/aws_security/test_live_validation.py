"""Live-validation gates. No test in this module contacts AWS."""

import json
from datetime import datetime, timezone
from pathlib import Path

from botocore.exceptions import ClientError

from src.aws_security.live_validation import (
    CONFIRMATION_PHRASE,
    execute_validation,
    load_scope,
    main,
    missing_actions,
    validate_scope,
)
from src.aws_security.schemas import EXPECTED_REGION

ROOT_SCOPE = (
    Path(__file__).resolve().parents[2]
    / "research_results"
    / "aws_multiservice"
    / "proposed_live_scope.json"
)
WHEN = datetime(2026, 6, 1, tzinfo=timezone.utc)


class Trap:
    def __getattr__(self, name):
        raise AssertionError(f"credentials were read: {name}")


class Session:
    def __init__(self, identity, region=EXPECTED_REGION):
        self.region_name = region
        self.identity = identity
        self.client_calls = []

    def client(self, name, **_kwargs):
        self.client_calls.append(name)
        if name != "sts":
            raise AssertionError(name)
        return self

    def get_caller_identity(self):
        return self.identity


def _approved(scope):
    scope["operator_approved"] = True
    return scope


def _identity(account="123456789012", arn=None):
    return {
        "Account": account,
        "Arn": arn or f"arn:aws:iam::{account}:user/dissertation-scanner",
        "UserId": "AIDAEXAMPLE123456",
    }


class Credentials:
    def __init__(self, access_key, token):
        self.access_key = access_key
        self.token = token
        self.secret_key = "secret-value-must-not-be-exported"


class Services:
    def __init__(self, s3=None, ec2=None):
        self.s3 = s3 or EmptyS3()
        self.ec2 = ec2 or EmptyEC2()
        self.calls = []

    def __call__(self):
        self.calls.append("factory")
        return {"iam": IAM(), "s3": self.s3, "ec2": self.ec2}


class EmptyS3:
    def list_buckets(self, **_kwargs):
        return {"Buckets": []}

    def get_object(self, **_kwargs):
        raise AssertionError("object read")


class EmptyEC2:
    def describe_instances(self, **kwargs):
        assert "InstanceIds" not in kwargs
        return {"Reservations": []}

    def describe_security_groups(self, **_kwargs):
        raise AssertionError("security groups were not approved")

    def describe_volumes(self, **_kwargs):
        raise AssertionError("volumes are outside the empty-inventory check")


class IAM:
    def get_user(self, **kwargs):
        assert kwargs["UserName"] == "dissertation-scanner"
        return {
            "User": {
                "UserName": "dissertation-scanner",
                "UserId": "AIDAEXAMPLE123456",
                "Arn": "arn:aws:iam::123456789012:user/dissertation-scanner",
                "CreateDate": WHEN,
            }
        }

    def get_login_profile(self, **_kwargs):
        raise ClientError({"Error": {"Code": "NoSuchEntity", "Message": "none"}}, "GetLoginProfile")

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

    def list_users(self, **_kwargs):
        raise AssertionError("ListUsers is outside the named scope")


def test_prepared_scope_is_not_approved_and_names_only_the_scanner_user():
    scope = load_scope(ROOT_SCOPE)
    assert scope["operator_approved"] is False
    assert scope["expected_account_id"] == ""
    assert scope["iam_user_names"] == ["dissertation-scanner"]
    assert scope["s3_bucket_names"] == []
    assert scope["ec2_instance_ids"] == []
    assert scope["default_security_group"]["approved"] is False
    assert scope["cloudtrail"]["approved"] is False
    assert validate_scope(scope) == []


def test_prepared_scope_refuses_execution_without_a_session(capsys):
    def factory(**_kwargs):
        raise AssertionError("session created")

    code = main(
        [
            "--scope",
            str(ROOT_SCOPE),
            "--execute",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            "123456789012",
        ],
        session_factory=factory,
    )
    assert code == 2
    assert "123456789012" not in capsys.readouterr().out


def test_confirmation_failure_does_not_read_credentials():
    scope = _approved(load_scope(ROOT_SCOPE))
    report = execute_validation(
        scope,
        expected_account_id="123456789012",
        confirmation="no",
        session=Session(_identity()),
        credentials=Trap(),
        client_factory=lambda: (_ for _ in ()).throw(AssertionError("clients created")),
    )
    assert report["executed"] is False
    assert report["api_calls"] == []


def test_long_lived_key_is_refused_before_sts():
    scope = _approved(load_scope(ROOT_SCOPE))
    session = Session(_identity())

    def factory():
        raise AssertionError("service clients were created")

    report = execute_validation(
        scope,
        expected_account_id="123456789012",
        confirmation=CONFIRMATION_PHRASE,
        session=session,
        credentials=Credentials("AKIAEXAMPLE1111111", None),
        client_factory=factory,
    )
    assert report["executed"] is False
    assert report["identity"]["status"] == "temporary_credentials_required"
    assert session.client_calls == []
    assert "AKIAEXAMPLE1111111" not in json.dumps(report)


def test_root_and_wrong_account_do_not_open_service_clients():
    scope = _approved(load_scope(ROOT_SCOPE))

    def factory():
        raise AssertionError("service clients were created")

    root = execute_validation(
        scope,
        expected_account_id="123456789012",
        confirmation=CONFIRMATION_PHRASE,
        session=Session(_identity(arn="arn:aws:iam::123456789012:root")),
        credentials=Credentials("ASIAEXAMPLEKEY00001", "temporary-token-value"),
        client_factory=factory,
    )
    assert root["identity"]["status"] == "unexpected_root"
    assert root["s3_inventory"]["inventory"] == "not_run"

    mismatch = execute_validation(
        scope,
        expected_account_id="123456789012",
        confirmation=CONFIRMATION_PHRASE,
        session=Session(_identity(account="210987654321")),
        credentials=Credentials("ASIAEXAMPLEKEY00001", "temporary-token-value"),
        client_factory=factory,
    )
    assert mismatch["identity"]["status"] == "identity_mismatch"
    assert mismatch["identity"]["account_matched"] is False
    assert "210987654321" not in json.dumps(mismatch)
    assert "123456789012" not in json.dumps(mismatch)
    assert "temporary-token-value" not in json.dumps(mismatch)


def test_approved_run_counts_inventory_and_redacts_identifiers(tmp_path):
    scope = _approved(load_scope(ROOT_SCOPE))

    class S3:
        def __init__(self):
            self.page = 0

        def list_buckets(self, **_kwargs):
            self.page += 1
            if self.page == 1:
                return {"Buckets": [{"Name": "hidden-bucket"}], "IsTruncated": True, "ContinuationToken": "next"}
            return {"Buckets": [{"Name": "second-hidden-bucket"}]}

        def get_object(self, **_kwargs):
            raise AssertionError("object read")

    class EC2(EmptyEC2):
        def describe_instances(self, **kwargs):
            assert "InstanceIds" not in kwargs
            return {"Reservations": [{"Instances": [{"InstanceId": "i-secretinstance"}]}]}

    services = Services(s3=S3(), ec2=EC2())
    output = tmp_path / "evidence.json"
    report = execute_validation(
        scope,
        expected_account_id="123456789012",
        confirmation=CONFIRMATION_PHRASE,
        session=Session(_identity()),
        credentials=Credentials("ASIAEXAMPLEKEY00001", "temporary-token-value"),
        client_factory=services,
        output_path=output,
    )
    text = output.read_text(encoding="utf-8")
    assert report["s3_inventory"]["inventory"] == "non_empty"
    assert report["s3_inventory"]["count"] == 2
    assert report["ec2_inventory"]["inventory"] == "non_empty"
    assert report["ec2_inventory"]["count"] == 1
    assert report["security_groups"]["inspected"] is False
    assert report["cloudtrail"]["inspected"] is False
    assert {row["assessment_status"] for row in report["iam_findings"]} >= {"NOT_APPLICABLE", "PASS"}
    for secret in (
        "123456789012",
        "hidden-bucket",
        "i-secretinstance",
        "temporary-token-value",
        "secret-value-must-not-be-exported",
        "ASIAEXAMPLEKEY00001",
        "arn:aws",
    ):
        assert secret not in text
    assert any(call["operation"] == "get_caller_identity" and call["outcome"] == "success" for call in report["api_calls"])
    assert all("elapsed_ms" in call for call in report["api_calls"])


def test_empty_inventory_is_distinct_from_an_api_error():
    scope = _approved(load_scope(ROOT_SCOPE))

    class Denied:
        def list_buckets(self, **_kwargs):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied hidden-bucket"}}, "ListBuckets")

    class Truncated:
        def list_buckets(self, **_kwargs):
            return {"Buckets": [{"Name": "partial-bucket"}], "IsTruncated": True}

    empty = execute_validation(
        scope,
        expected_account_id="123456789012",
        confirmation=CONFIRMATION_PHRASE,
        session=Session(_identity()),
        credentials=Credentials("ASIAEXAMPLEKEY00001", "temporary-token-value"),
        client_factory=Services(),
    )
    denied = execute_validation(
        scope,
        expected_account_id="123456789012",
        confirmation=CONFIRMATION_PHRASE,
        session=Session(_identity()),
        credentials=Credentials("ASIAEXAMPLEKEY00001", "temporary-token-value"),
        client_factory=Services(s3=Denied()),
    )
    partial = execute_validation(
        scope,
        expected_account_id="123456789012",
        confirmation=CONFIRMATION_PHRASE,
        session=Session(_identity()),
        credentials=Credentials("ASIAEXAMPLEKEY00001", "temporary-token-value"),
        client_factory=Services(s3=Truncated()),
    )
    assert empty["s3_inventory"]["inventory"] == "empty"
    assert empty["s3_inventory"]["count"] == 0
    assert empty["s3_inventory"]["error_class"] is None
    assert empty["ec2_inventory"]["inventory"] == "empty"
    assert denied["s3_inventory"]["inventory"] == "error"
    assert denied["s3_inventory"]["count"] is None
    assert denied["s3_inventory"]["error_class"] == "access_denied"
    assert partial["s3_inventory"]["inventory"] == "error"
    assert "partial-bucket" not in json.dumps(partial)
    assert "hidden-bucket" not in json.dumps(denied)


def test_missing_actions_come_only_from_the_supplied_document():
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["sts:GetCallerIdentity", "iam:*"], "Resource": "*"}],
    }
    missing = missing_actions(policy, ["sts:GetCallerIdentity", "iam:GetLoginProfile", "s3:ListAllMyBuckets"])
    assert missing == ["s3:ListAllMyBuckets"]
    denied = {
        "Statement": [
            {"Effect": "Allow", "NotAction": "iam:GetLoginProfile", "Resource": "*"},
            {"Effect": "Deny", "Action": "*", "Resource": "*"},
        ]
    }
    assert "iam:GetLoginProfile" in missing_actions(denied, ["iam:GetLoginProfile"])


def test_approved_security_group_failure_is_an_error_not_an_empty_result():
    scope = _approved(load_scope(ROOT_SCOPE))
    scope["default_security_group"]["approved"] = True

    class EC2(EmptyEC2):
        def describe_security_groups(self, **_kwargs):
            raise ClientError({"Error": {"Code": "AccessDenied", "Message": "denied sg-secret"}}, "DescribeSecurityGroups")

    report = execute_validation(
        scope,
        expected_account_id="123456789012",
        confirmation=CONFIRMATION_PHRASE,
        session=Session(_identity()),
        credentials=Credentials("ASIAEXAMPLEKEY00001", "temporary-token-value"),
        client_factory=Services(ec2=EC2()),
    )
    assert report["security_groups"]["inspected"] is True
    assert report["security_groups"]["error_class"] == "access_denied"
    assert report["security_groups"]["default_group_count"] is None
    assert report["ec2_inventory"]["inventory"] == "empty"
    assert "sg-secret" not in json.dumps(report)


def test_compare_policy_does_not_create_a_session(tmp_path):
    policy = tmp_path / "policy.json"
    policy.write_text(
        json.dumps({"Statement": [{"Effect": "Allow", "Action": "sts:GetCallerIdentity", "Resource": "*"}]}),
        encoding="utf-8",
    )

    def factory(**_kwargs):
        raise AssertionError("session created")

    code = main(
        ["--scope", str(ROOT_SCOPE), "--compare-policy", str(policy), "--execute"],
        session_factory=factory,
    )
    assert code == 2
