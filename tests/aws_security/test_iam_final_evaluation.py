"""Checks for the derived IAM final evaluation. They do not call AWS or rerun the live read."""

from __future__ import annotations

import csv
import hashlib
import importlib.util
import json
import re
from pathlib import Path

from src.aws_security.iam_experiment import CONFIRMATION_PHRASE, main, validate_scope

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "iam_final_evaluation"
LIVE = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "iam_runs" / "iam_live_result.json"
SCOPE = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "iam_experiment_scope.json"
GROUND = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "iam_preparation" / "iam_live_ground_truth.json"
HISTORICAL = (
    ROOT
    / "research_results"
    / "aws_multiservice"
    / "controlled_experiments"
    / "iam_preparation"
    / "historical"
    / "iam_live_ground_truth_20261210T062058Z.json"
)
LIVE_SHA256 = "1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2"


def _module():
    path = OUT / "run_iam_final_evaluation.py"
    spec = importlib.util.spec_from_file_location("iam_final_evaluation", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_preserved_live_result_and_closed_scope():
    data = LIVE.read_bytes()
    assert len(data) == 5447
    assert hashlib.sha256(data).hexdigest() == LIVE_SHA256
    scope = json.loads(SCOPE.read_text(encoding="utf-8"))
    assert validate_scope(scope) == []
    assert scope["operator_approved"] is False
    assert scope["live_execution_authorised"] is False
    assert scope["authorised_user_names"] == ["dissertation-scanner"]
    assert scope["list_users_permitted"] is False
    historical = json.loads(HISTORICAL.read_text(encoding="utf-8"))
    assert historical["observation_status"] == "partially_registered"
    assert historical["expected_assessments"][1]["status"] == ""
    ground = json.loads(GROUND.read_text(encoding="utf-8"))
    assert ground["ready_for_execution"] is True
    assert ground["expected_assessments"][1]["status"] == "PASS"
    assert hashlib.sha256(HISTORICAL.read_bytes()).hexdigest() == "f5341a06fa09d3c8d3a6ffb567f8d0db5ef83810876fc460fbb1af87bd9a752f"


def test_derived_live_metrics_keep_undefined_rates_undefined():
    module = _module()
    document = json.loads(LIVE.read_text(encoding="utf-8"))
    classification = module.live_classification(document)
    timing = module.live_timings(document)
    assert classification["true_positives"] == 0
    assert classification["true_negatives"] == 2
    assert classification["false_positives"] == 0
    assert classification["false_negatives"] == 0
    assert module.Decimal(classification["accuracy"]) == 1
    assert module.Decimal(classification["specificity"]) == 1
    assert module.Decimal(classification["false_positive_rate"]) == 0
    assert classification["precision"] == "undefined"
    assert classification["recall"] == "undefined"
    assert classification["f1"] == "undefined"
    assert classification["false_negative_rate"] == "undefined"
    assert classification["coverage_percent"] == "66.6667"
    assert classification["valid_for_accuracy"] is True
    assert timing["overhead"] == module.Decimal("9.904")
    assert timing["api_total"] == module.Decimal("1791.875")
    assert len(timing["calls"]) == 9
    assert "sts" not in {item["operation"] for item in timing["calls"]}
    assert "risk_findings" not in document
    metrics = (OUT / "iam_live_classification_metrics.csv").read_text(encoding="utf-8")
    assert "precision,undefined,undefined" in metrics
    assert "recall,0," not in metrics


def test_final_outputs_figures_and_integrity_manifest():
    required = [
        "IAM_FINAL_EVALUATION.md",
        "IAM_Final_Evaluation.pdf",
        "IAM_CRITICAL_ANALYSIS.md",
        "IAM_LIMITATIONS.md",
        "IAM_REPRODUCIBILITY.md",
        "run_iam_final_evaluation.py",
        "iam_live_expected_vs_actual.csv",
        "iam_live_confusion_matrix.csv",
        "iam_live_classification_metrics.csv",
        "iam_live_assessment_coverage.csv",
        "iam_live_stage_timings.csv",
        "iam_live_api_performance.csv",
        "iam_offline_classification_metrics.csv",
        "iam_offline_per_rule_metrics.csv",
        "iam_offline_risk_findings.csv",
        "iam_offline_vs_live_summary.csv",
        "iam_evaluation_facts.json",
        "iam_original_live_evidence_sha256.csv",
        "iam_completed_evaluation_hashes.csv",
    ]
    for name in required:
        assert (OUT / name).is_file(), name
        assert (OUT / name).stat().st_size > 0
    stems = [
        "fig_iam_offline_confusion_matrix",
        "fig_iam_live_confusion_matrix",
        "fig_iam_offline_per_rule",
        "fig_iam_coverage_offline_vs_live",
        "fig_iam_live_stage_timing",
        "fig_iam_live_api_durations",
        "fig_iam_offline_risk_scores",
        "fig_iam_offline_fixture_timing",
    ]
    for stem in stems:
        assert (OUT / "figures" / f"{stem}.png").stat().st_size > 1000
        assert (OUT / "figures" / f"{stem}.svg").stat().st_size > 1000
    with (OUT / "iam_completed_evaluation_hashes.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    assert all(row["relative_path"] != "iam_completed_evaluation_hashes.csv" for row in rows)
    for row in rows:
        payload = (OUT / row["relative_path"]).read_bytes()
        assert hashlib.sha256(payload).hexdigest() == row["sha256"]
        assert len(payload) == int(row["bytes"])
    report = (OUT / "IAM_LIMITATIONS.md").read_text(encoding="utf-8")
    assert not re.search(r"\b(I|we|me|my|our)\b", report)
    source = (OUT / "run_iam_final_evaluation.py").read_text(encoding="utf-8")
    assert re.search(r"(?m)^\s*(import boto3|from boto3)", source) is None
    assert hashlib.sha256(LIVE.read_bytes()).hexdigest() == LIVE_SHA256


def test_closed_scope_refuses_live_execution(monkeypatch, capsys):
    def refused(**kwargs):
        raise AssertionError("A closed scope must not construct an AWS session")

    monkeypatch.setattr("src.aws_security.authentication.default_session_factory", refused)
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
    output = capsys.readouterr().out
    assert "No AWS calls were made." in output
    assert "operator_approved is not true" in output
