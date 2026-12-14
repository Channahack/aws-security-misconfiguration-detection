"""Offline IAM rule cohort. It does not call AWS and it does not authorise a live read."""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
RUNNER = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "iam_preparation" / "run_iam_offline_evaluation.py"
PRE_EXPERIMENT = ROOT / "backups" / "iam_rule_preparation_20261210T054301Z" / "pre_experiment_sha256.csv"


def _runner():
    spec = importlib.util.spec_from_file_location("iam_offline_evaluation", RUNNER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_live_flags_stay_false_and_the_runner_constructs_no_client():
    scope = json.loads((RUNNER.parent / "iam_experiment_scope.json").read_text(encoding="utf-8"))
    template = json.loads((RUNNER.parent / "iam_live_ground_truth.json").read_text(encoding="utf-8"))
    assert scope["operator_approved"] is False
    assert scope["live_execution_authorised"] is False
    assert template["operator_approved"] is False
    assert template["live_execution_authorised"] is False
    assert template["observation_status"] == "registered"
    assert template["ready_for_execution"] is True
    assert template["readiness_is_not_authorisation"] is True
    assert template["detector_executed"] is False
    assert template["expected_assessments"][1]["status"] == "PASS"
    assert template["expected_assessments"][1]["registration"] == "registered"
    source = RUNNER.read_text(encoding="utf-8")
    assert "boto3" not in source
    module = _runner()
    try:
        module.refuse_live_execution()
    except RuntimeError as exc:
        assert "No AWS client was constructed" in str(exc)
    else:
        raise AssertionError("The live path returned.")


def test_offline_cohort_matches_the_independent_specifications():
    module = _runner()
    cases = module.build_cases()
    assert len(cases) == 19
    binary = excluded = 0
    for item in cases:
        actual = {(row["rule_id"], row["resource_id"]): row for row in module.evaluate_case(item)}
        expected = {(row["rule_id"], row["resource_id"]): row for row in item["expected"]}
        assert set(actual) == set(expected)
        for key, wanted in expected.items():
            found = actual[key]
            assert found["assessment_status"] == wanted["status"]
            if wanted["priority_score"] is not None:
                assert found["priority_score"] == wanted["priority_score"]
                assert found["priority_band"] == wanted["priority_band"]
            label = module.classify(wanted["status"], found["assessment_status"], wanted["metrics"])
            if label["metrics_inclusion"] == "binary":
                binary += 1
                assert label["classification"] in {"TP", "TN"}
            else:
                excluded += 1
    assert binary == 30
    assert excluded == 28


def test_saved_metrics_keep_errors_out_of_the_matrix_and_away_from_the_ml_study():
    folder = RUNNER.parent
    coverage = next(csv.DictReader((folder / "iam_assessment_coverage.csv").open(encoding="utf-8")))
    assert coverage["assessments"] == "58"
    assert coverage["binary_included"] == "30"
    assert coverage["excluded"] == "28"
    assert coverage["false_positives"] == "0"
    assert coverage["false_negatives"] == "0"
    report = (folder / "IAM_OFFLINE_EVALUATION.md").read_text(encoding="utf-8")
    assert "not added to the 1,000-profile" in report
    assert "boto3" not in report
    source = (ROOT / "src" / "aws_security" / "iam_checks.py").read_text(encoding="utf-8")
    assert "RandomForest" not in source


def test_pre_experiment_hashes_still_match():
    rows = list(csv.DictReader(PRE_EXPERIMENT.open(encoding="utf-8")))
    assert len(rows) == 18
    for row in rows:
        data = (ROOT / row["relative_path"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == row["sha256"]
        assert len(data) == int(row["bytes"])
