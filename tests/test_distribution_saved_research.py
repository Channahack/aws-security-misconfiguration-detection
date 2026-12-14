"""Saved-result checks that do not need backups, nested archives, or unredacted captures.

These tests also run in the full project suite. The distribution command keeps them
and deselects only the tests that open excluded development artefacts.
"""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

import joblib
import pandas as pd

from src.aws_security.cloudtrail_experiment import (
    execution_blockers,
    load_json,
    manual_cli_registration_problems,
    validate_scope,
    validate_unobserved_ground_truth,
)
from tests.aws_security.test_cloudtrail_account_inventory import _registered_cli_document
from tests.aws_security.test_cloudtrail_experiment import GROUND as CLOUDTRAIL_GROUND
from tests.aws_security.test_cloudtrail_experiment import SCOPE as CLOUDTRAIL_SCOPE

ROOT = Path(__file__).resolve().parents[1]
LIVE_SHA256 = "1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2"
AUDIT_SHA256 = "a7f7c9da4a09194c58ad7979f315893ae6e296a79257b1470ab59d5ded06ed6a"
REDACTED_CONSOLE = {
    "research_results/aws_multiservice/evidence/S3/EXP_S3_04_Secure_Configuration_Restored.png",
    "research_results/aws_multiservice/evidence/S3/EXP_S3_A_04_Empty_Bucket.png",
    "research_results/aws_multiservice/evidence/S3/EXP_S3_B_01_Versioning_Enabled.png",
    "research_results/aws_multiservice/evidence/S3/EXP_S3_C_01_Versioning_Suspended.png",
}


def _rows(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def _assert_saved_hashes(manifest: Path, root: Path, skip: set[str] | None = None) -> tuple[int, int]:
    skipped = skip or set()
    rows = _rows(manifest)
    checked = 0
    for row in rows:
        relative = row["relative_path"]
        target = root / relative
        assert target.is_file(), relative
        if relative in skipped:
            continue
        data = target.read_bytes()
        assert hashlib.sha256(data).hexdigest() == row["sha256"], relative
        assert len(data) == int(row["bytes"]), relative
        checked += 1
    return len(rows), checked


def test_saved_models_dataset_and_iam_live_result_load():
    columns = list(joblib.load(ROOT / "models" / "feature_columns.joblib"))
    assert len(columns) == 21
    for name in ("logistic_regression", "decision_tree", "random_forest", "gradient_boosting"):
        model = joblib.load(ROOT / "models" / f"{name}.joblib")
        assert hasattr(model, "predict")
    frame = pd.read_csv(ROOT / "02_iam_dataset.csv")
    assert len(frame) == 1000
    assert set(frame["label"].astype(str)) == {"0", "1"}
    live = ROOT / "research_results/aws_multiservice/controlled_experiments/iam_runs/iam_live_result.json"
    data = live.read_bytes()
    assert len(data) == 5447
    assert hashlib.sha256(data).hexdigest() == LIVE_SHA256


def test_live_execution_approval_flags_stay_false():
    controlled = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
    seen = 0
    for path in controlled.rglob("*scope*.json"):
        if "historical" in path.parts or "iam_preparation" in path.parts:
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        for flag in ("operator_approved", "live_execution_authorised"):
            if flag in document:
                assert document[flag] is False, f"{path.name} {flag}"
                seen += 1
    proposed = json.loads((ROOT / "research_results/aws_multiservice/proposed_live_scope.json").read_text(encoding="utf-8"))
    assert proposed["operator_approved"] is False
    if "live_execution_authorised" in proposed:
        assert proposed["live_execution_authorised"] is False
    assert seen >= 8


def test_cloudtrail_saved_scope_stays_closed_without_opening_the_unredacted_capture():
    scope = load_json(CLOUDTRAIL_SCOPE)
    assert validate_scope(scope) == []
    assert scope["operator_approved"] is False
    assert scope["live_execution_authorised"] is False
    assert scope["authorised_home_regions"] == ["eu-west-2"]
    document = load_json(CLOUDTRAIL_GROUND)
    assert validate_unobserved_ground_truth(document) == []
    assert document["observation_status"] == "observed"
    assert document["ground_truth_ready"] is True
    assert document["account_list_complete"] is True
    assert document["ready_for_execution"] is False
    assert [item["status"] for item in document["expected_assessments"]] == ["FAIL", "FAIL", "NOT_APPLICABLE"]
    assert [item["resource_id"] for item in document["expected_assessments"]] == ["account", "account", "account"]
    assert "123456789012" not in CLOUDTRAIL_SCOPE.read_text(encoding="utf-8")
    assert "123456789012" not in CLOUDTRAIL_GROUND.read_text(encoding="utf-8")
    assert (ROOT / "evidence/CloudTrail/EXP_CT_LIVE_01_Trail_Inventory_redacted.png").is_file()


def test_cloudtrail_registration_rejects_partial_inventory_without_private_screenshots():
    document = _registered_cli_document()
    assert manual_cli_registration_problems(document) == []
    partial = json.loads(json.dumps(document))
    partial["cli_inventory"]["pagination"] = "partial"
    assert any("pagination" in item for item in manual_cli_registration_problems(partial))
    predicted = json.loads(json.dumps(document))
    predicted["derived_from_detector"] = True
    assert any("Detector predictions" in item for item in manual_cli_registration_problems(predicted))
    late = json.loads(json.dumps(document))
    late["cli_inventory"]["collected_before_detector"] = False
    assert any("before the detector" in item for item in manual_cli_registration_problems(late))
    claimed_independent = json.loads(json.dumps(document))
    claimed_independent["cli_inventory"]["fully_independent_validation"] = True
    assert any("not fully independent" in item for item in manual_cli_registration_problems(claimed_independent))
    other_identity = json.loads(json.dumps(document))
    other_identity["cli_inventory"]["identity"] = "other-user"
    assert any("dissertation-scanner" in item for item in manual_cli_registration_problems(other_identity))
    scope = load_json(CLOUDTRAIL_SCOPE)
    scope["operator_approved"] = True
    scope["live_execution_authorised"] = True
    blocked = execution_blockers(
        scope,
        expected_account_id="123456789012",
        confirmation="I APPROVE READ-ONLY CLOUDTRAIL EXPERIMENT FOR THE AUTHORISED ACCOUNT",
        experiment_id="EXP-CT-LIVE",
        ground_truth=partial,
    )
    assert blocked
    assert load_json(CLOUDTRAIL_SCOPE)["operator_approved"] is False
    assert load_json(CLOUDTRAIL_SCOPE)["live_execution_authorised"] is False


def test_saved_combined_evaluation_files_match_their_completed_hashes():
    out = ROOT / "research_results" / "combined_evaluation_v2"
    required = [
        "COMBINED_EVALUATION_V2.md",
        "Combined_Evaluation_V2.pdf",
        "OBJECTIVE_TRACEABILITY_V2.md",
        "OBJECTIVE_TRACEABILITY_V2.csv",
        "COMBINED_LIMITATIONS_V2.md",
        "combined_evaluation_facts_v2.json",
        "combined_live_service_metrics.csv",
        "combined_offline_service_metrics.csv",
        "figures/fig_v2_methodology.png",
    ]
    for name in required:
        assert (out / name).is_file(), name
    assert "Partially achieved" in (out / "OBJECTIVE_TRACEABILITY_V2.md").read_text(encoding="utf-8")
    rows, checked = _assert_saved_hashes(out / "combined_v2_completed_hashes.csv", out)
    assert rows == checked
    assert rows >= 20
    version_one, checked_v1 = _assert_saved_hashes(
        ROOT / "research_results/combined_evaluation/combined_evaluation_sha256.csv",
        ROOT,
    )
    assert version_one == 43
    assert checked_v1 == 43
    approved, checked_interface = _assert_saved_hashes(
        ROOT / "research_results/dashboard_integration/approved_post_integration_interface_manifest.csv",
        ROOT,
    )
    assert approved == 5
    assert checked_interface == 5
    audit = (ROOT / "SUPERVISOR_READINESS_AUDIT.md").read_bytes()
    assert hashlib.sha256(audit).hexdigest() == AUDIT_SHA256


def test_saved_service_evaluations_match_where_the_distribution_keeps_the_original_bytes():
    controlled = ROOT / "research_results/aws_multiservice/controlled_experiments"
    s3_rows, s3_checked = _assert_saved_hashes(
        controlled / "s3_completed_research_hashes.csv",
        ROOT,
        REDACTED_CONSOLE,
    )
    assert s3_rows == 61
    assert s3_checked == 57
    vpc_run, vpc_run_checked = _assert_saved_hashes(controlled / "vpc_exp_a_evidence_hashes.csv", ROOT)
    assert vpc_run == 7
    assert vpc_run_checked == 7
    vpc_completed, vpc_completed_checked = _assert_saved_hashes(controlled / "vpc_completed_evaluation_hashes.csv", ROOT)
    assert vpc_completed == vpc_completed_checked
    assert vpc_completed == 65
    ec2_completed, ec2_completed_checked = _assert_saved_hashes(controlled / "ec2_completed_evaluation_hashes.csv", ROOT)
    assert ec2_completed == 31
    assert ec2_completed_checked == 31
    facts = json.loads((controlled / "ec2_final_evaluation/evaluation_facts.json").read_text(encoding="utf-8"))
    assert facts["operator_approved"] is False
    assert facts["live_execution_authorised"] is False
    assert facts["aws_calls_made_by_this_evaluation"] == 0
    assert [facts[key] for key in ("live_true_positives", "live_true_negatives", "live_false_positives", "live_false_negatives")] == [0, 3, 0, 0]
    assert facts["live_recall"] == "undefined"
    assert facts["live_precision"] == "undefined"
    assert facts["live_f1_score"] == "undefined"
    assert facts["live_false_negative_rate"] == "undefined"
    assert facts["live_end_to_end_ms"] == "1633.586"
    assert [facts[key] for key in ("offline_fixtures", "offline_assessments", "offline_binary_assessments", "offline_excluded_assessments")] == [27, 82, 58, 24]
    assert facts["risk_scores"][1] == {"rule_id": "EC2-002", "score": 30, "band": "Medium", "finding_class": "misconfiguration"}
