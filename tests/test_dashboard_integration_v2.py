"""Regression tests for Combined Evaluation V2 dashboard integration."""

from __future__ import annotations

import ast
from pathlib import Path

import pandas as pd
import pytest
from streamlit.testing.v1 import AppTest

from src.research_dashboard import (
    cohort_confusion,
    display_metric,
    filter_findings,
    iam_exclusion_counts,
    live_service_metrics,
    load_findings,
    research_counts,
    risk_evidence,
)

ROOT = Path(__file__).resolve().parents[1]
PAGES = [
    "views/security_overview.py",
    "views/multiservice_assessment.py",
    "views/rule_catalogue.py",
    "views/experimental_findings.py",
    "views/risk_heuristics.py",
    "views/combined_evaluation.py",
    "views/detection_time.py",
    "views/overview.py",
    "views/model_evaluation.py",
    "views/model_comparison.py",
    "views/iam_scanner.py",
    "views/risk_prioritisation.py",
    "views/policy_explorer.py",
    "views/explainable_ai.py",
    "views/methodology.py",
    "views/objective_traceability.py",
]


def test_v2_counts_and_iam_cohorts_come_from_saved_tables():
    counts = research_counts()
    assert counts["live_executions"] == 7
    assert counts["s3_repeated_executions"] == 3
    assert counts["offline_fixtures"] == 71
    assert counts["partial_objectives"] == 4
    findings = load_findings()
    assert cohort_confusion(findings, "offline_fixture", "IAM") == {"TP": 10, "TN": 20, "FP": 0, "FN": 0, "excluded": 28}
    assert cohort_confusion(findings, "live_aws", "IAM") == {"TP": 0, "TN": 2, "FP": 0, "FN": 0, "excluded": 1}
    exclusions = {row["exclusion"]: int(row["count"]) for row in iam_exclusion_counts().to_dict("records")}
    assert exclusions == {"ERROR": 10, "NOT_APPLICABLE": 9, "UNKNOWN": 9}
    live = live_service_metrics().set_index("service")
    for service in ("IAM", "VPC", "EC2"):
        assert live.loc[service, "precision"] == "undefined"
        assert live.loc[service, "recall"] == "undefined"
        assert live.loc[service, "f1"] == "undefined"
        assert display_metric(live.loc[service, "precision"]) == "Undefined"
    assert live.loc["CloudTrail", "specificity"] == "undefined"
    assert "0" != live.loc["IAM", "precision"]
    iam_live = findings[(findings["service"] == "IAM") & (findings["evidence_class"] == "live_aws")]
    assert set(iam_live["assessment_status"]) == {"NOT_APPLICABLE", "PASS"}
    assert set(iam_live["priority_score"]) == {""}
    evidence = risk_evidence()
    assert evidence.loc[evidence["item"] == "EC2-002 offline", "value"].iloc[0] == "30 Medium"
    assert evidence.loc[evidence["item"] == "IAM-001 offline FAIL", "value"].iloc[0].startswith("53")
    assert evidence.loc[evidence["item"] == "IAM live FAIL findings", "value"].iloc[0] == "none exported"


def test_filtered_download_contains_only_the_selected_iam_live_rows():
    findings = load_findings()
    selected = filter_findings(findings, service="IAM", evidence="live_aws", inclusion="binary")
    payload = selected.to_csv(index=False)
    assert list(selected["rule_id"]) == ["IAM-002", "IAM-003"]
    assert "IAM-001" not in payload
    assert "EXP-IAM-LIVE" in payload
    assert "true_negative" not in payload or "TN" in payload
    excluded = filter_findings(findings, service="IAM", evidence="live_aws", status="NOT_APPLICABLE")
    assert list(excluded["rule_id"]) == ["IAM-001"]
    assert excluded.iloc[0]["assessment_inclusion"] == "excluded"


def test_missing_v2_table_is_reported_and_the_real_file_remains(monkeypatch):
    real = ROOT / "research_results" / "combined_evaluation_v2" / "combined_live_service_metrics.csv"
    original = Path.is_file

    def hidden(self):
        if self.name == "combined_live_service_metrics.csv":
            return False
        return original(self)

    monkeypatch.setattr(Path, "is_file", hidden)
    with pytest.raises(FileNotFoundError, match="combined_live_service_metrics.csv"):
        live_service_metrics()
    assert original(real)


def test_dashboard_sources_do_not_import_boto3():
    paths = [ROOT / "src" / "research_dashboard.py", ROOT / "src" / "dashboard_ui.py", *[ROOT / page for page in PAGES]]
    for path in paths:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        modules = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                modules.extend(alias.name for alias in node.names)
            elif isinstance(node, ast.ImportFrom):
                modules.append(node.module or "")
        assert not any(name == "boto3" or name.startswith("boto3.") for name in modules)


@pytest.mark.parametrize("page", PAGES)
def test_page_loads_without_an_exception(page):
    app = AppTest.from_file(str(ROOT / page), default_timeout=120)
    app.run()
    assert not app.exception, page


def test_findings_page_exposes_the_filtered_download():
    app = AppTest.from_file(str(ROOT / "views" / "experimental_findings.py"), default_timeout=90)
    app.run()
    assert not app.exception
    next(box for box in app.selectbox if box.label == "Service").set_value("IAM")
    app.run()
    next(box for box in app.selectbox if box.label == "Evidence cohort").set_value("live_aws")
    app.run()
    next(box for box in app.selectbox if box.label == "Assessment inclusion").set_value("binary")
    app.run()
    assert any("2 saved rows" in item.value for item in app.caption)
    button = app.download_button[0]
    assert button.label == "Export filtered rows as CSV"
    assert button.proto.url.endswith(".csv")


def test_not_applicable_detail_is_not_labelled_as_unknown_or_error():
    app = AppTest.from_file(str(ROOT / "views" / "experimental_findings.py"), default_timeout=90)
    app.run()
    next(box for box in app.selectbox if box.label == "Actual status").set_value("NOT_APPLICABLE")
    app.run()
    assert not app.exception
    assert any("NOT_APPLICABLE means the rule did not apply" in item.value for item in app.error)
    assert not any("UNKNOWN and ERROR" in item.value for item in app.error)


def test_scanner_csv_upload_is_assessed():
    dataset = pd.read_csv(ROOT / "02_iam_dataset.csv").head(1)
    payload = dataset.to_csv(index=False).encode("utf-8")
    app = AppTest.from_file(str(ROOT / "views" / "iam_scanner.py"), default_timeout=120)
    app.run()
    assert not app.exception
    app.file_uploader[0].upload("held_out_sample.csv", payload).run()
    assert not app.exception
    assert any(item.label == "Rows assessed" and item.value == "1" for item in app.metric)
