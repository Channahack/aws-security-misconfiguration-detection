"""Timing-benchmark gates. No test in this module contacts AWS."""

import json
from datetime import datetime, timezone
from pathlib import Path

from botocore.exceptions import ClientError

from src.aws_security.timing_benchmark import (
    CONFIRMATION_PHRASE,
    execute_benchmark,
    load_scope,
    main,
    validate_scope,
)

ROOT = Path(__file__).resolve().parents[2]
SCOPE = ROOT / "research_results" / "aws_multiservice" / "timing_benchmark_scope.json"
WHEN = datetime(2026, 12, 1, tzinfo=timezone.utc)
KEY_ID = "AKIAFAKEKEY00000001"
TOKEN = "session-token-value"
ACCOUNT = "123456789012"


class RaisingFactory:
    def __call__(self, **_kwargs):
        raise AssertionError("session created")


class Frozen:
    access_key = "ASIAEXAMPLE11111111"
    token = TOKEN
    secret_key = "secret-value-must-not-be-exported"


class Credentials:
    def get_frozen_credentials(self):
        return Frozen()


class IAM:
    def get_user(self, **kwargs):
        assert kwargs["UserName"] == "dissertation-scanner"
        return {
            "User": {
                "UserName": "dissertation-scanner",
                "UserId": "AIDAEXAMPLE123456",
                "Arn": f"arn:aws:iam::{ACCOUNT}:user/dissertation-scanner",
                "CreateDate": WHEN,
            }
        }

    def get_login_profile(self, **_kwargs):
        raise ClientError({"Error": {"Code": "NoSuchEntity", "Message": "none"}}, "GetLoginProfile")

    def list_mfa_devices(self, **_kwargs):
        return {"MFADevices": [], "IsTruncated": False}

    def list_access_keys(self, **_kwargs):
        return {
            "AccessKeyMetadata": [{"AccessKeyId": KEY_ID, "Status": "Active", "CreateDate": WHEN}],
            "IsTruncated": False,
        }

    def list_attached_user_policies(self, **_kwargs):
        return {"AttachedPolicies": [], "IsTruncated": False}

    def list_user_policies(self, **_kwargs):
        return {"PolicyNames": [], "IsTruncated": False}

    def list_groups_for_user(self, **_kwargs):
        return {"Groups": [], "IsTruncated": False}


class Session:
    region_name = "eu-west-2"

    def get_credentials(self):
        return Credentials()

    def client(self, name, **_kwargs):
        assert name in {"sts", "iam"}
        return self if name == "sts" else IAM()

    def get_caller_identity(self):
        return {
            "Account": ACCOUNT,
            "Arn": f"arn:aws:iam::{ACCOUNT}:user/dissertation-scanner",
            "UserId": "AIDAEXAMPLE123456",
        }


def _approved(scope):
    copied = dict(scope)
    copied["operator_approved"] = True
    return copied


def test_checked_in_scope_is_not_approved():
    scope = load_scope(SCOPE)
    assert scope["operator_approved"] is False
    assert scope["iam_user_names"] == ["dissertation-scanner"]
    assert scope["s3_bucket_names"] == []
    assert scope["ec2_instance_ids"] == []
    assert scope["security_group_ids"] == []
    assert scope["cloudtrail"]["approved"] is False
    assert validate_scope(scope) == []


def test_bedrock_user_and_wrong_region_are_rejected():
    scope = load_scope(SCOPE)
    bedrock = dict(scope)
    bedrock["iam_user_names"] = ["bedrock-user"]
    assert any("Bedrock" in item for item in validate_scope(bedrock))
    wrong_region = dict(scope)
    wrong_region["region"] = "us-east-1"
    assert any("eu-west-2" in item for item in validate_scope(wrong_region))


def test_dry_run_does_not_create_a_session(capsys):
    code = main(["--scope", str(SCOPE), "--repetitions", "3"], session_factory=RaisingFactory())
    assert code == 0
    assert "No AWS calls were made." in capsys.readouterr().out


def test_execute_without_approval_does_not_create_a_session(tmp_path):
    code = main(
        [
            "--scope",
            str(SCOPE),
            "--execute",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--repetitions",
            "2",
            "--output-dir",
            str(tmp_path),
        ],
        session_factory=RaisingFactory(),
    )
    assert code == 2
    assert list(tmp_path.iterdir()) == []


def test_too_many_repetitions_are_refused_before_a_session(tmp_path):
    code = main(
        [
            "--scope",
            str(SCOPE),
            "--execute",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--repetitions",
            "21",
            "--output-dir",
            str(tmp_path),
        ],
        session_factory=RaisingFactory(),
    )
    assert code == 2


def test_injected_session_preserves_separate_runs_and_redacts_identifiers(tmp_path):
    scope_path = tmp_path / "scope.json"
    scope = _approved(load_scope(SCOPE))
    scope_path.write_text(json.dumps(scope), encoding="utf-8")
    code = main(
        [
            "--scope",
            str(scope_path),
            "--execute",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--repetitions",
            "2",
            "--output-dir",
            str(tmp_path / "runs"),
        ],
        session_factory=lambda **_kwargs: Session(),
    )
    assert code == 0
    run_files = sorted((tmp_path / "runs").rglob("run_*.json"))
    assert [path.name for path in run_files] == ["run_001.json", "run_002.json"]
    indexes = []
    for path in run_files:
        text = path.read_text(encoding="utf-8")
        payload = json.loads(text)
        assert payload["live_aws_evidence"] is False
        assert payload["client_source"] == "injected_session"
        for field in (
            "authentication_ms",
            "configuration_collection_ms",
            "rule_evaluation_ms",
            "risk_scoring_ms",
            "end_to_end_ms",
        ):
            assert isinstance(payload[field], (int, float))
        assert payload["api_calls"]
        assert "get_caller_identity" in {item["operation"] for item in payload["api_calls"]}
        assert "does not produce end_to_end_ms" in payload["timer_definitions"]["api_elapsed_ms"]
        assert KEY_ID not in text
        assert TOKEN not in text
        assert ACCOUNT not in text
        assert "secret-value-must-not-be-exported" not in text
        indexes.append(payload["run_index"])
    assert indexes == [1, 2]
    manifest = json.loads(next((tmp_path / "runs").rglob("manifest.json")).read_text(encoding="utf-8"))
    assert manifest["repetitions_completed"] == 2
    assert manifest["live_aws_evidence"] is False


def test_wrong_confirmation_does_not_use_the_client_factory(tmp_path):
    scope = _approved(load_scope(SCOPE))

    def factory():
        raise AssertionError("clients created")

    report = execute_benchmark(
        scope,
        expected_account_id=ACCOUNT,
        confirmation="no",
        repetitions=1,
        session=Session(),
        credentials=Frozen(),
        client_factory=factory,
        output_dir=tmp_path,
    )
    assert report["executed"] is False
    assert report["runs"] == []


def test_archive_directory_is_not_an_output_location(tmp_path):
    scope_path = tmp_path / "scope.json"
    scope_path.write_text(json.dumps(_approved(load_scope(SCOPE))), encoding="utf-8")
    archive = ROOT / "research_results" / "aws_multiservice" / "archive"
    code = main(
        [
            "--scope",
            str(scope_path),
            "--execute",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--repetitions",
            "1",
            "--output-dir",
            str(archive),
        ],
        session_factory=RaisingFactory(),
    )
    assert code == 2
