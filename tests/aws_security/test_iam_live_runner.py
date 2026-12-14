"""Regression tests for the IAM live runner. These tests do not call AWS."""

from __future__ import annotations

import csv
import json
import subprocess
import sys
from pathlib import Path

from src.aws_security.iam_experiment import (
    CONFIRMATION_PHRASE,
    binary_metrics,
    compare_outcomes,
    execute_iam_read,
    main,
    validate_registered_ground_truth,
    validate_scope,
)

ROOT = Path(__file__).resolve().parents[2]
SCOPE = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "iam_experiment_scope.json"
GROUND = (
    ROOT
    / "research_results"
    / "aws_multiservice"
    / "controlled_experiments"
    / "iam_preparation"
    / "iam_live_ground_truth.json"
)
EVIDENCE = ROOT / "evidence" / "IAM"
RUNNER = ROOT / "research_results" / "aws_multiservice" / "run_iam_controlled_experiment.py"


def test_checked_in_scope_and_ground_truth_stay_closed():
    scope = json.loads(SCOPE.read_text(encoding="utf-8"))
    ground = json.loads(GROUND.read_text(encoding="utf-8"))
    assert validate_scope(scope) == []
    assert validate_registered_ground_truth(ground) == []
    assert scope["operator_approved"] is False
    assert scope["live_execution_authorised"] is False
    assert scope["authorised_user_names"] == ["dissertation-scanner"]
    assert scope["list_users_permitted"] is False
    assert ground["operator_approved"] is False
    assert ground["live_execution_authorised"] is False
    labels = {item["rule_id"]: item["status"] for item in ground["expected_assessments"]}
    assert labels == {"IAM-001": "NOT_APPLICABLE", "IAM-002": "PASS", "IAM-003": "PASS"}
    assert ground["ready_for_execution"] is True
    assert ground["readiness_is_not_authorisation"] is True
    assert "\nAKIA" not in GROUND.read_text(encoding="utf-8")
    assert "123456789012" not in GROUND.read_text(encoding="utf-8")


def test_original_evidence_hashes_are_unchanged():
    manifest = (
        ROOT
        / "research_results"
        / "aws_multiservice"
        / "controlled_experiments"
        / "iam_preparation"
        / "original_evidence_sha256.csv"
    )
    with manifest.open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert len(rows) == 11
    import hashlib

    for row in rows:
        payload = (EVIDENCE / row["file_name"]).read_bytes()
        assert hashlib.sha256(payload).hexdigest() == row["sha256"]
        assert len(payload) == int(row["bytes"])
        assert len(payload) > 0
    current = {row["file_name"]: row["sha256"] for row in rows}
    for historical_name, expected_count in (
        ("original_evidence_sha256_7_files.csv", 7),
        ("original_evidence_sha256_9_files.csv", 9),
    ):
        historical = manifest.parent / "historical" / historical_name
        with historical.open(encoding="utf-8", newline="") as handle:
            earlier = list(csv.DictReader(handle))
        assert len(earlier) == expected_count
        for row in earlier:
            assert current[row["file_name"]] == row["sha256"]


def test_final_registration_preserves_the_incomplete_ground_truth():
    import hashlib
    import re

    historical = (
        ROOT
        / "research_results"
        / "aws_multiservice"
        / "controlled_experiments"
        / "iam_preparation"
        / "historical"
        / "iam_live_ground_truth_20261210T062058Z.json"
    )
    assert hashlib.sha256(historical.read_bytes()).hexdigest() != hashlib.sha256(GROUND.read_bytes()).hexdigest()
    earlier = json.loads(historical.read_text(encoding="utf-8"))
    assert earlier["expected_assessments"][1]["status"] == ""
    assert earlier["policy_coverage"]["iam_002_registration"] == "withheld"
    ground = json.loads(GROUND.read_text(encoding="utf-8"))
    assert ground["default_policy_version"]["default_version_id"] == "v2"
    assert ground["default_policy_version"]["version_id"] == "v2"
    assert ground["default_policy_version"]["is_default_version"] is True
    assert ground["default_policy_version"]["semantic_match_with_saved_document"] is True
    assert ground["access_key"]["elapsed_seconds"] == 454926
    assert re.search(r"\b\d{12}\b", GROUND.read_text(encoding="utf-8")) is None
    redacted_dir = (
        ROOT
        / "research_results"
        / "aws_multiservice"
        / "controlled_experiments"
        / "iam_preparation"
        / "redacted_evidence"
    )
    for name in (
        "EXP_IAM_LIVE_10_GetPolicy.json",
        "EXP_IAM_LIVE_11_Default_Policy_Version.json",
    ):
        text = (redacted_dir / name).read_text(encoding="utf-8")
        assert re.search(r"\b\d{12}\b", text) is None


def test_dry_run_makes_no_session(monkeypatch):
    def refused(**kwargs):
        raise AssertionError("A dry run must not construct an AWS session")

    monkeypatch.setattr("src.aws_security.authentication.default_session_factory", refused)
    code = main(
        [
            "--scope",
            str(SCOPE),
            "--ground-truth",
            str(GROUND),
            "--experiment",
            "EXP-IAM-LIVE",
        ]
    )
    assert code == 0


def test_execute_is_refused_when_approval_flags_are_false(monkeypatch, capsys):
    def refused(**kwargs):
        raise AssertionError("A refused execution must not construct an AWS session")

    monkeypatch.setattr("src.aws_security.authentication.default_session_factory", refused)
    closed = json.loads(SCOPE.read_text(encoding="utf-8"))
    assert closed["operator_approved"] is False
    assert closed["live_execution_authorised"] is False
    code = main(
        [
            "--scope",
            str(SCOPE),
            "--ground-truth",
            str(GROUND),
            "--experiment",
            "EXP-IAM-LIVE",
            "--execute",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            "123456789012",
        ]
    )
    assert code == 2
    captured = capsys.readouterr().out
    assert "No AWS calls were made." in captured
    assert "operator_approved is not true" in captured
    assert "live_execution_authorised is not true" in captured


def test_binary_disagreement_is_preserved_and_non_binary_rows_are_excluded():
    comparison = compare_outcomes(
        [
            {"rule_id": "IAM-001", "resource_id": "dissertation-scanner", "status": "NOT_APPLICABLE", "registration": "registered"},
            {"rule_id": "IAM-002", "resource_id": "dissertation-scanner", "status": "PASS", "registration": "registered"},
            {"rule_id": "IAM-003", "resource_id": "dissertation-scanner/active-key", "status": "FAIL", "registration": "registered"},
        ],
        [
            {"rule_id": "IAM-001", "resource_id": "dissertation-scanner", "status": "NOT_APPLICABLE"},
            {"rule_id": "IAM-002", "resource_id": "dissertation-scanner", "status": "FAIL"},
            {"rule_id": "IAM-003", "resource_id": "dissertation-scanner/AKIAIOSFODNN7EXAMPLE", "status": "PASS"},
        ],
    )
    cells = {row["rule_id"]: row["cell_or_reason"] for row in comparison["rows"]}
    assert cells["IAM-002"] == "false_positive"
    assert cells["IAM-003"] == "false_negative"
    assert comparison["rows"][0]["metric_class"] == "excluded"
    assert comparison["assessment_coverage"] == {"assessments": 3, "binary": 2, "excluded": 1}
    assert "AKIA" not in json.dumps(comparison)
    empty = binary_metrics([])
    assert empty["precision"] == "undefined"
    assert empty["recall"] == "undefined"
    assert empty["f1"] == "undefined"
    assert empty["accuracy"] == "undefined"


def test_named_user_collection_records_timings_without_list_users(tmp_path):
    class NotFound(Exception):
        def __init__(self):
            super().__init__("not found")
            self.response = {"Error": {"Code": "NoSuchEntity", "Message": "not found"}}

    class FakeIam:
        def __init__(self):
            self.calls = []

        def get_user(self, **kwargs):
            self.calls.append(("get_user", kwargs.get("UserName")))
            return {"User": {"UserId": "AIDEXAMPLE", "Arn": "arn:aws:iam::123456789012:user/dissertation-scanner"}}

        def get_login_profile(self, **kwargs):
            raise NotFound()

        def list_mfa_devices(self, **kwargs):
            return {"MFADevices": [], "IsTruncated": False}

        def list_access_keys(self, **kwargs):
            return {"AccessKeyMetadata": [], "IsTruncated": False}

        def list_attached_user_policies(self, **kwargs):
            return {"AttachedPolicies": [], "IsTruncated": False}

        def list_user_policies(self, **kwargs):
            return {"PolicyNames": [], "IsTruncated": False}

        def list_groups_for_user(self, **kwargs):
            return {"Groups": [], "IsTruncated": False}

        def list_users(self, **kwargs):
            raise AssertionError("iam:ListUsers must not be called")

    class FakeSession:
        region_name = "eu-west-2"

        def __init__(self, iam):
            self.iam = iam

        def client(self, service):
            if service == "sts":
                return self
            if service == "iam":
                return self.iam
            raise AssertionError(service)

        def get_caller_identity(self):
            return {
                "Arn": "arn:aws:iam::123456789012:user/dissertation-scanner",
                "Account": "123456789012",
                "UserId": "AIDEXAMPLE",
            }

    class Credentials:
        token = "temporary-session-token"

    iam = FakeIam()
    scope = {
        "region": "eu-west-2",
        "scanner_user": "dissertation-scanner",
        "operator_approved": True,
        "live_execution_authorised": True,
        "authorised_live_case": "EXP-IAM-LIVE",
        "authorised_user_names": ["dissertation-scanner"],
        "list_users_permitted": False,
    }
    ground = {
        "derived_from_detector": False,
        "ready_for_execution": True,
        "policy_coverage": {
            "user_attached_policy_inventory": "complete",
            "inline_user_policies": "complete",
            "group_policies": "complete_none",
            "default_policy_version": "verified",
        },
        "expected_assessments": [
            {"rule_id": "IAM-001", "resource_id": "dissertation-scanner", "status": "NOT_APPLICABLE", "registration": "registered"},
            {"rule_id": "IAM-002", "resource_id": "dissertation-scanner", "status": "PASS", "registration": "registered"},
            {"rule_id": "IAM-003", "resource_id": "dissertation-scanner", "status": "NOT_APPLICABLE", "registration": "registered"},
        ],
        "evidence_provenance": [],
    }
    report = execute_iam_read(
        scope,
        expected_account_id="123456789012",
        confirmation=CONFIRMATION_PHRASE,
        ground_truth=ground,
        session=FakeSession(iam),
        credentials=Credentials(),
        output_dir=tmp_path,
    )
    assert report["executed"] is True
    assert report["valid_for_accuracy"] is True
    assert iam.calls == [("get_user", "dissertation-scanner")]
    timings = report["timings_ms"]
    for name in ("authentication", "collection", "configuration_verification", "rule_evaluation", "risk_scoring", "end_to_end"):
        assert name in timings
    operations = [item["operation"] for item in report["api_durations_ms"]]
    assert "list_users" not in operations
    assert "get_user" in operations
    saved = json.loads((tmp_path / "iam_live_result.json").read_text(encoding="utf-8"))
    assert "123456789012" not in json.dumps(saved)
    assert saved["comparison"]["confusion_matrix"]["true_negative"] == 1
    assert saved["comparison"]["assessment_coverage"]["excluded"] == 2


def test_runner_script_dry_run():
    completed = subprocess.run(
        [
            sys.executable,
            str(RUNNER),
            "--scope",
            str(SCOPE),
            "--ground-truth",
            str(GROUND),
            "--experiment",
            "EXP-IAM-LIVE",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0
    assert "Dry run only. No AWS calls were made." in completed.stdout


def test_protected_manifests_still_match():
    def matched(path: Path) -> tuple[int, int]:
        with path.open(encoding="utf-8", newline="") as handle:
            rows = list(csv.DictReader(handle))
        failures = 0
        for row in rows:
            target = ROOT / row["relative_path"]
            import hashlib

            digest = hashlib.sha256(target.read_bytes()).hexdigest()
            if digest != row["sha256"]:
                failures += 1
        return len(rows), failures

    approved = matched(ROOT / "research_results" / "dashboard_integration" / "approved_post_integration_interface_manifest.csv")
    combined = matched(ROOT / "research_results" / "combined_evaluation" / "combined_evaluation_sha256.csv")
    pre = matched(ROOT / "backups" / "iam_rule_preparation_20261210T054301Z" / "pre_experiment_sha256.csv")
    assert approved == (5, 0)
    assert combined == (43, 0)
    assert pre == (18, 0)


def test_offline_cohort_and_machine_learning_study_are_preserved():
    coverage = (
        ROOT
        / "research_results"
        / "aws_multiservice"
        / "controlled_experiments"
        / "iam_preparation"
        / "iam_assessment_coverage.csv"
    )
    text = coverage.read_text(encoding="utf-8")
    assert "58" in text and "30" in text and "28" in text
    fixtures = list(
        (
            ROOT
            / "research_results"
            / "aws_multiservice"
            / "controlled_experiments"
            / "iam_preparation"
            / "offline_fixtures"
        ).iterdir()
    )
    assert len(fixtures) == 19
    dataset = ROOT / "02_iam_dataset.csv"
    assert dataset.exists()
    assert dataset.stat().st_size > 0
