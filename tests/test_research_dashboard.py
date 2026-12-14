"""Regression tests for the historical multi-service dashboard loaders."""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

import pytest

from src.assessment import assess_profiles
from src.data_loader import profiles_for_scope
from src.evaluation import score_labelled_frame
from src.research_dashboard import (
    ALL_LABELLED_SCOPE_SENTENCE,
    HELD_OUT_SCOPE_SENTENCE,
    approval_flags_are_false,
    cohort_confusion,
    display_metric,
    filter_findings,
    iam_model_comparison,
    live_service_metrics,
    load_findings,
    present_security_summary,
    require_file,
    research_calculation_unchanged,
    rule_catalogue,
)
from src.schema import ALL_PROFILES_SCOPE, HELD_OUT_SCOPE
from tests.aws_security.dashboard_interface import approved_interface_hashes


def test_catalogue_has_fifteen_implemented_rules():
    rules = rule_catalogue()
    assert list(rules["rule_id"]) == [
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
    ]
    assert (rules["live_aws_evaluated"] == "yes").all()
    assert (rules["offline_fixture_evaluated"] == "no").sum() == 3
    iam_002 = rules[rules["rule_id"] == "IAM-002"].iloc[0]
    assert "not an effective-permission analysis" in iam_002["limitations"]


def test_findings_keep_cohorts_separate_and_qualified():
    findings = load_findings()
    assert not findings["source_id"].duplicated().any()
    live = findings[(findings["evidence_class"] == "live_aws") & (findings["experiment"] == "EXP-EC2-A")]
    offline = findings[(findings["evidence_class"] == "offline_fixture") & (findings["experiment"] == "EXP-EC2-A")]
    assert len(live) == 3 and len(offline) == 3
    assert set(live["source_id"]).isdisjoint(offline["source_id"])
    s3_public = findings[(findings["rule_id"] == "S3-001") & (findings["experiment"] == "EXP-S3-A")].iloc[0]
    assert str(s3_public["configuration_evidence"]).startswith("Observed bucket versioning:")
    assert cohort_confusion(findings, "live_aws", "S3") == {"TP": 2, "TN": 7, "FP": 0, "FN": 0, "excluded": 0}
    assert cohort_confusion(findings, "live_aws", "CloudTrail")["excluded"] == 1
    assert cohort_confusion(findings, "offline_fixture", "EC2")["excluded"] == 24
    unknown = findings[findings["assessment_status"].isin(["UNKNOWN", "ERROR"])]
    assert not unknown.empty
    assert not (unknown["classification"] == "TN").any()
    assert not (unknown["assessment_status"] == "PASS").any()


def test_undefined_metrics_are_not_rewritten_as_zero_or_complete():
    live = live_service_metrics()
    vpc = live[live["service"] == "VPC"].iloc[0]
    assert vpc["precision"] == "undefined"
    assert vpc["recall"] == "undefined"
    assert display_metric("undefined") == "Undefined"
    assert display_metric("not applicable") == "N/A"
    assert "100%" not in " ".join(live.astype(str).values.ravel())
    assert "pooled" not in live.columns


def test_filters_and_empty_selection_do_not_invent_rows():
    findings = load_findings()
    failed = filter_findings(findings, status="FAIL", service="CloudTrail", evidence="live_aws")
    assert set(failed["assessment_status"]) == {"FAIL"}
    assert filter_findings(findings, experiment="EXP-DOES-NOT-EXIST").empty
    held = findings[
        (findings["evidence_class"] == "offline_fixture")
        & (findings["experiment"] == "EXP-CT-H")
        & (findings["rule_id"] == "CT-001")
        & (findings["resource_id"] == "beta")
    ].iloc[0]
    assert held["assessment_status"] == "FAIL"
    assert held["finding_class"] == "control_gap"
    assert held["priority_score"] == "31"
    assert held["priority_band"] == "Medium"


def test_only_the_dashboard_interface_files_differ_from_the_locked_manifests():
    root = Path(__file__).resolve().parents[1]
    allowed = {"README.md", "app.py", "assets/styles.css", "src/ui.py", "views/overview.py"}
    manifests = [
        root / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv",
        root / "research_results" / "aws_multiservice" / "controlled_experiments" / "ec2_research_integrity_manifest.csv",
        root / "documentation" / "protected_hashes_before_organisation.csv",
        root / "documentation" / "protected_hashes_after_organisation.csv",
    ]
    for manifest in manifests:
        mismatched = set()
        for row in csv.DictReader(manifest.open(encoding="utf-8")):
            path = root / row["relative_path"]
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if digest != row["sha256"] or path.stat().st_size != int(row["bytes"]):
                mismatched.add(row["relative_path"])
        assert mismatched == allowed
        approved = approved_interface_hashes()
        for relative_path, (expected_digest, expected_size) in approved.items():
            current = root / relative_path
            data = current.read_bytes()
            assert hashlib.sha256(data).hexdigest() == expected_digest
            assert len(data) == expected_size
    historical = {
        ".streamlit/config.toml",
        "README.md",
        "assets/styles.css",
        "src/charts.py",
        "src/data_loader.py",
        "src/explanations.py",
        "src/risk_engine.py",
        "src/ui.py",
        "views/explainable_ai.py",
        "views/iam_scanner.py",
        "views/methodology.py",
        "views/model_comparison.py",
        "views/model_evaluation.py",
        "views/overview.py",
        "views/policy_explorer.py",
        "views/risk_prioritisation.py",
    }
    publication = root / "research_results" / "final_evaluation" / "protected_file_hashes.csv"
    mismatched = set()
    for row in csv.DictReader(publication.open(encoding="utf-8")):
        path = root / row["relative_path"]
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != row["sha256"]:
            mismatched.add(row["relative_path"])
    assert mismatched == historical | {"app.py"}


def test_model_selection_and_safety_flags_remain():
    models = iam_model_comparison()
    selected = models[models["selected_on_training_cv_f1"] == "yes"]["model"].tolist()
    held_out = models[models["highest_observed_held_out_f1"] == "yes"]["model"].tolist()
    assert selected == ["Random Forest"]
    assert held_out == ["Gradient Boosting"]
    assert approval_flags_are_false()
    assert research_calculation_unchanged()
    root = Path(__file__).resolve().parents[1]
    source = (root / "src" / "research_dashboard.py").read_text(encoding="utf-8")
    application = (root / "app.py").read_text(encoding="utf-8")
    assert "boto3" not in source
    assert "views/security_overview.py" in application
    assert "views/iam_scanner.py" in application
    assert "views/methodology.py" in application


def test_archived_pre_integration_copies_match_their_original_hashes():
    root = Path(__file__).resolve().parents[1]
    backup = root / "backups" / "dashboard_before_multiservice_20261210T041500Z"
    recorded: dict[str, tuple[str, int]] = {}
    with (backup / "pre_integration_sha256.csv").open(encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            recorded[row["relative_path"]] = (row["sha256"], int(row["bytes"]))
    archived = [path for path in backup.rglob("*") if path.is_file() and path.name != "pre_integration_sha256.csv"]
    assert archived
    for path in archived:
        relative = path.relative_to(backup).as_posix()
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        expected_digest, expected_size = recorded[relative]
        assert digest == expected_digest, relative
        assert path.stat().st_size == expected_size
    later_locks = [
        root / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv",
        root / "research_results" / "aws_multiservice" / "controlled_experiments" / "ec2_research_integrity_manifest.csv",
        root / "documentation" / "protected_hashes_before_organisation.csv",
        root / "documentation" / "protected_hashes_after_organisation.csv",
    ]
    interface = {"README.md", "app.py", "assets/styles.css", "src/ui.py"}
    for manifest in later_locks:
        locked = {row["relative_path"]: row for row in csv.DictReader(manifest.open(encoding="utf-8"))}
        for relative in interface:
            archived_file = backup / relative
            digest = hashlib.sha256(archived_file.read_bytes()).hexdigest()
            assert digest == locked[relative]["sha256"]
            assert archived_file.stat().st_size == int(locked[relative]["bytes"])
            assert digest == recorded[relative][0]


def test_missing_research_file_is_reported_from_an_isolated_path():
    root = Path(__file__).resolve().parents[1]
    real = root / "research_results" / "combined_evaluation" / "COMBINED_RESEARCH_LIMITATIONS.md"
    absent = root / "research_results" / "dashboard_integration" / "acceptance_fixtures" / "absent_limitations.md"
    assert real.is_file()
    assert not absent.exists()
    with pytest.raises(FileNotFoundError, match="absent_limitations.md"):
        require_file(absent)
    assert real.is_file()
    assert not absent.exists()


def test_objective_page_reports_a_missing_limitations_file_without_deleting_it(monkeypatch):
    from pathlib import Path as PathType
    from streamlit.testing.v1 import AppTest

    root = Path(__file__).resolve().parents[1]
    real = root / "research_results" / "combined_evaluation" / "COMBINED_RESEARCH_LIMITATIONS.md"
    original = PathType.is_file

    def hidden_limitations(self):
        if self.name == "COMBINED_LIMITATIONS_V2.md":
            return False
        return original(self)

    monkeypatch.setattr(PathType, "is_file", hidden_limitations)
    app = AppTest.from_file(str(root / "views" / "objective_traceability.py"), default_timeout=30)
    app.run()
    assert not app.exception
    assert any("No limitation text was invented" in item.value for item in app.error)
    assert original(real)


def _summary(scope: str, threshold: float) -> str:
    metrics = {"accuracy": 0.875, "f1": 0.737, "false_negative": 25, "false_positive": 0}
    return present_security_summary(
        model_name="Random Forest",
        assessed=200 if scope == HELD_OUT_SCOPE else 1000,
        flagged=35,
        high_or_critical=26,
        metrics=metrics,
        scope=scope,
        threshold=threshold,
    )


def test_held_out_explanation_stays_on_the_held_out_scope_at_both_thresholds():
    for threshold in (0.50, 0.95):
        text = _summary(HELD_OUT_SCOPE, threshold)
        assert HELD_OUT_SCOPE_SENTENCE in text
        assert "includes training profiles" not in text
        assert "1,000 labelled profiles" not in text
        assert "not independent held-out performance" not in text
    assert _summary(HELD_OUT_SCOPE, 0.50).count(HELD_OUT_SCOPE_SENTENCE) == 1
    assert HELD_OUT_SCOPE_SENTENCE in _summary(HELD_OUT_SCOPE, 0.95)
    assert "custom decision threshold" not in _summary(HELD_OUT_SCOPE, 0.50)
    assert "custom decision threshold" in _summary(HELD_OUT_SCOPE, 0.95)


def test_all_labelled_explanation_is_not_independent_held_out_performance():
    for threshold in (0.50, 0.95):
        text = _summary(ALL_PROFILES_SCOPE, threshold)
        assert ALL_LABELLED_SCOPE_SENTENCE in text
        assert "excluded from model training" not in text
        assert "includes training profiles" not in text
    assert "custom decision threshold" not in _summary(ALL_PROFILES_SCOPE, 0.50)
    assert "custom decision threshold" in _summary(ALL_PROFILES_SCOPE, 0.95)


def test_threshold_change_does_not_change_the_scope_sentence():
    held_out = {
        _summary(HELD_OUT_SCOPE, threshold).split("The risk band")[0]
        for threshold in (0.50, 0.95)
    }
    assert len(held_out) == 2
    assert all(HELD_OUT_SCOPE_SENTENCE in text for text in held_out)
    labelled = [
        sentence
        for threshold in (0.50, 0.95)
        if (sentence := ALL_LABELLED_SCOPE_SENTENCE) in _summary(ALL_PROFILES_SCOPE, threshold)
    ]
    assert labelled == [ALL_LABELLED_SCOPE_SENTENCE, ALL_LABELLED_SCOPE_SENTENCE]


def test_recorded_random_forest_counts_remain_at_both_thresholds():
    expected = {
        (HELD_OUT_SCOPE, 0.50): (200, 58, 142, 0.930, 0.881, 26, 8),
        (HELD_OUT_SCOPE, 0.95): (200, 35, 165, 0.875, 0.737, 26, 25),
        (ALL_PROFILES_SCOPE, 0.50): (1000, 298, 702, 0.986, 0.977, 146, 8),
        (ALL_PROFILES_SCOPE, 0.95): (1000, 222, 778, 0.922, 0.851, 146, 78),
    }
    for (scope, threshold), recorded in expected.items():
        assessed = assess_profiles(profiles_for_scope(scope), "Random Forest", threshold)
        metrics = score_labelled_frame(assessed, "Random Forest", threshold)
        flagged = int((assessed["prediction"] == 1).sum())
        high_critical = int(assessed["risk_level"].isin(["High", "Critical"]).sum())
        actual = (
            len(assessed),
            flagged,
            len(assessed) - flagged,
            round(metrics["accuracy"], 3),
            round(metrics["f1"], 3),
            high_critical,
            int(metrics["false_negative"]),
        )
        assert actual == recorded
