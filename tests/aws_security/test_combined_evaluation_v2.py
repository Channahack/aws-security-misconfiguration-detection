"""Checks for Combined Evaluation V2. They do not call AWS or rewrite version 1."""

from __future__ import annotations

import ast
import csv
import hashlib
import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "research_results" / "combined_evaluation_v2"
V1 = ROOT / "research_results" / "combined_evaluation"
GENERATOR = OUT / "run_combined_evaluation_v2.py"
LIVE_SHA256 = "1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2"
SUPERVISOR_ZIP_SHA256 = "180eea8c9116dedaa7e32577a4631b6b032285ce7baf2dd8348cdcce1cb58189"
SUPERVISOR_AUDIT_SHA256 = "a7f7c9da4a09194c58ad7979f315893ae6e296a79257b1470ab59d5ded06ed6a"


def _module():
    spec = importlib.util.spec_from_file_location("combined_evaluation_v2", GENERATOR)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _rows(name: str) -> list[dict[str, str]]:
    with (OUT / name).open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def test_generator_does_not_import_an_aws_sdk():
    tree = ast.parse(GENERATOR.read_text(encoding="utf-8"))
    imports = [node for node in ast.walk(tree) if isinstance(node, (ast.Import, ast.ImportFrom))]
    names = []
    for node in imports:
        if isinstance(node, ast.Import):
            names.extend(alias.name for alias in node.names)
        else:
            names.append(node.module or "")
    assert not any(name == "boto3" or name.startswith("boto3.") for name in names)


def test_source_integrity_and_historical_packages():
    module = _module()
    recorded = module.verify_all()
    assert len([row for row in recorded if row["source_manifest"] == "combined_v1"]) == 43
    assert len([row for row in recorded if row["source_manifest"] == "iam_evidence"]) == 11
    live = (ROOT / "research_results/aws_multiservice/controlled_experiments/iam_runs/iam_live_result.json").read_bytes()
    assert hashlib.sha256(live).hexdigest() == LIVE_SHA256
    assert len(live) == 5447
    assert (V1 / "COMBINED_EVALUATION.md").exists() or any(V1.glob("*.md"))
    assert not (V1 / "combined_evaluation_facts_v2.json").exists()


def test_metrics_are_reconciled_and_undefined_rates_stay_undefined():
    module = _module()
    iam = module.live_metric_row("IAM", 3, 0, 2, 0, 0, "1 named user")
    cloudtrail = module.live_metric_row("CloudTrail", 3, 2, 0, 0, 0, "1 account inventory")
    assert iam["precision"] == "undefined"
    assert iam["recall"] == "undefined"
    assert iam["f1"] == "undefined"
    assert iam["false_negative_rate"] == "undefined"
    assert iam["coverage_percent"] == "66.6667"
    assert iam["accuracy"] == "1.000 (2/2)"
    assert cloudtrail["specificity"] == "undefined"
    assert cloudtrail["false_positive_rate"] == "undefined"
    assert cloudtrail["recall"] == "1.000 (2/2)"
    saved = {row["service"]: row for row in _rows("combined_live_service_metrics.csv")}
    assert saved["IAM"]["accuracy"] == iam["accuracy"]
    assert saved["IAM"]["coverage_percent"] == "66.6667"
    assert saved["S3"]["coverage_percent"] == "100.0000"
    assert saved["IAM"]["precision"] == "undefined"
    assert saved["VPC"]["recall"] == "undefined"
    assert saved["EC2"]["f1"] == "undefined"
    assert saved["CloudTrail"]["specificity"] == "undefined"
    assert "0.000" not in saved["IAM"]["precision"]
    offline = {row["service"]: row for row in _rows("combined_offline_service_metrics.csv")}
    assert offline["IAM"]["fixtures"] == "19"
    assert [offline["IAM"][key] for key in ("assessments", "binary", "excluded", "tp", "tn", "fp", "fn")] == ["58", "30", "28", "10", "20", "0", "0"]
    assert offline["S3"]["assessments"] == "not applicable"
    assert all(row["pooled"] == "no" for row in offline.values())


def test_cohorts_stay_separate_and_include_iam_rule_results():
    coverage = _rows("combined_assessment_coverage.csv")
    categories = {row["category"] for row in coverage}
    assert categories == {"machine_learning", "offline_rules", "live_rules"}
    assert all(row["pooled"] == "no" for row in coverage)
    rules = _rows("combined_per_rule_metrics.csv")
    iam_live = [row for row in rules if row["service"] == "IAM" and row["cohort"] == "live_aws"]
    iam_offline = [row for row in rules if row["service"] == "IAM" and row["cohort"] == "offline_fixtures"]
    assert {row["rule_id"] for row in iam_live} == {"IAM-001", "IAM-002", "IAM-003"}
    assert {row["rule_id"] for row in iam_offline} == {"IAM-001", "IAM-002", "IAM-003"}
    assert sum(int(row["tn"]) for row in iam_live) == 2
    timing = {row["experiment"]: row for row in _rows("combined_live_timing_metrics.csv")}
    assert timing["EXP-IAM-LIVE"]["end_to_end_ms"] == "2226.777"
    assert timing["EXP-IAM-LIVE"]["individual_sts_ms"] == "not exported"
    assert timing["EXP-S3-A"]["verification_ms"] == "not recorded"
    risk = _rows("combined_risk_evidence.csv")
    assert any(row["value"] == "none exported" for row in risk)
    assert any(row["item"] == "EC2-002 offline" and row["value"] == "30 Medium" for row in risk)
    facts = (OUT / "combined_evaluation_facts_v2.json").read_text(encoding="utf-8")
    assert '"categories_pooled": false' in facts
    assert '"statistical_significance_claimed": false' in facts
    assert "Partially achieved" in (OUT / "OBJECTIVE_TRACEABILITY_V2.md").read_text(encoding="utf-8")


def test_outputs_figures_and_second_run_are_reproducible():
    required = [
        "COMBINED_EVALUATION_V2.md",
        "Combined_Evaluation_V2.pdf",
        "OBJECTIVE_TRACEABILITY_V2.md",
        "OBJECTIVE_TRACEABILITY_V2.csv",
        "COMBINED_CRITICAL_ANALYSIS_V2.md",
        "COMBINED_LIMITATIONS_V2.md",
        "COMBINED_REPRODUCIBILITY_V2.md",
        "DASHBOARD_INTEGRATION_PLAN_V2.md",
        "CHANGES_FROM_V1.md",
        "combined_evaluation_facts_v2.json",
        "combined_live_service_metrics.csv",
        "combined_offline_service_metrics.csv",
        "combined_assessment_coverage.csv",
        "combined_per_rule_metrics.csv",
        "combined_live_timing_metrics.csv",
        "combined_risk_evidence.csv",
        "combined_research_evidence_inventory.csv",
        "combined_v2_preintegration_hashes.csv",
        "combined_v2_completed_hashes.csv",
    ]
    for name in required:
        assert (OUT / name).is_file(), name
    stems = [
        "fig_v2_methodology",
        "fig_v2_ml_comparison",
        "fig_v2_ml_confusion",
        "fig_v2_offline_counts",
        "fig_v2_live_counts",
        "fig_v2_offline_coverage",
        "fig_v2_live_coverage",
        "fig_v2_live_durations",
        "fig_v2_live_stages",
        "fig_v2_rule_risk",
        "fig_v2_notebook_risk",
        "fig_v2_objectives",
    ]
    for stem in stems:
        assert (OUT / "figures" / f"{stem}.png").is_file()
        assert (OUT / "figures" / f"{stem}.svg").is_file()
    before = (OUT / "combined_v2_completed_hashes.csv").read_bytes()
    _module().main()
    after = (OUT / "combined_v2_completed_hashes.csv").read_bytes()
    assert before == after
    manifest = _rows("combined_v2_completed_hashes.csv")
    assert all(row["relative_path"] != "combined_v2_completed_hashes.csv" for row in manifest)
    for row in manifest:
        target = OUT / row["relative_path"]
        data = target.read_bytes()
        assert hashlib.sha256(data).hexdigest() == row["sha256"]
        assert len(data) == int(row["bytes"])
    import pymupdf

    document = pymupdf.open(OUT / "Combined_Evaluation_V2.pdf")
    captions = []
    for page in document:
        assert page.get_text().strip()
        captions.extend(line.strip() for line in page.get_text().splitlines() if line.startswith("Figure "))
    assert document.page_count == 6
    assert len(captions) == 12
    assert "undefined" in document[-1].get_text()


def test_protected_dashboard_and_supervisor_package_remain_unchanged():
    module = _module()
    module.verify_manifest(
        "approved_interface",
        ROOT / "research_results" / "dashboard_integration" / "approved_post_integration_interface_manifest.csv",
    )
    supervisor = ROOT / "supervisor_package" / "dashboard.zip"
    audit = ROOT / "SUPERVISOR_READINESS_AUDIT.md"
    assert hashlib.sha256(supervisor.read_bytes()).hexdigest() == SUPERVISOR_ZIP_SHA256
    assert hashlib.sha256(audit.read_bytes()).hexdigest() == SUPERVISOR_AUDIT_SHA256
