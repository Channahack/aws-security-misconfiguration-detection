"""Account-level evaluation, catalogue coverage and research-file protection."""

import csv
from pathlib import Path

from tests.aws_security.dashboard_interface import assert_locked_row

from src.aws_security.reporting import (
    catalogue_headings_present,
    render_catalogue,
    render_markdown,
    render_permissions,
    write_report,
)
from src.aws_security.rule_engine import RULES, assess
from src.aws_security.schemas import SYNTHETIC_BANNER
from tests.aws_security.loaders import assert_case, cases_for, config_for, load_cases, run_case

ROOT = Path(__file__).resolve().parents[2]
HASH_MANIFEST = ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv"


def test_account_cases_match_expected_outcomes():
    for case in cases_for("account"):
        assert_case(case)


def test_unauthorised_scope_is_not_a_pass():
    case = next(item for item in load_cases() if item["case_id"] == "account_not_authorised")
    findings = run_case(case)
    assert len(findings) == 15
    assert {item.assessment_status for item in findings} == {"UNKNOWN"}


def test_catalogue_documents_every_rule():
    assert [spec.rule_id for spec in RULES] == [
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
    text = render_catalogue(RULES)
    assert catalogue_headings_present(text, RULES) == []
    assert "not an effective-permission analysis" in text
    assert "SSE-S3" in text
    assert "event history" in text
    for spec in RULES:
        for field in (
            "security_rationale",
            "applicability",
            "required_permissions",
            "detection_logic",
            "compliant_configuration",
            "non_compliant_configuration",
            "limitations",
            "remediation",
        ):
            value = getattr(spec, field)
            assert value, spec.rule_id


def test_report_labels_fixture_results_as_synthetic(tmp_path):
    case = next(item for item in load_cases() if item["case_id"] == "account_mixed_indicators")
    assessment = assess(case["account"], config_for(case))
    text = render_markdown(assessment.prioritised)
    assert SYNTHETIC_BANNER in text
    paths = write_report(tmp_path, assessment.prioritised)
    payload = paths["json"].read_text(encoding="utf-8")
    assert "NOT LIVE AWS EXPERIMENTAL EVIDENCE" in payload
    assert "priority_score" in payload


def test_checked_in_catalogue_matches_the_rule_specs():
    catalogue = (ROOT / "research_results" / "aws_multiservice" / "AWS_RULE_CATALOGUE.md").read_text(encoding="utf-8")
    permissions = (ROOT / "research_results" / "aws_multiservice" / "AWS_PERMISSION_REQUIREMENTS.md").read_text(encoding="utf-8")
    assert catalogue == render_catalogue(RULES)
    assert permissions == render_permissions()


def test_package_does_not_import_the_iam_risk_engine():
    package = ROOT / "src" / "aws_security"
    for path in package.glob("*.py"):
        for line in path.read_text(encoding="utf-8").splitlines():
            stripped = line.strip()
            if stripped.startswith(("import ", "from ")):
                assert "risk_engine" not in stripped, path.name
                assert "calculate_iam_risk" not in stripped, path.name


def test_protected_research_hashes_are_unchanged():
    rows = list(csv.DictReader(HASH_MANIFEST.open(encoding="utf-8")))
    assert len(rows) == 109
    for row in rows:
        path = ROOT / row["relative_path"]
        assert_locked_row(row["relative_path"], path.read_bytes(), row["sha256"], row["bytes"])


def test_expected_outcomes_are_authored_independently_of_the_detector():
    source = (ROOT / "tests" / "aws_security" / "fixtures" / "build_synthetic_fixtures.py").read_text(encoding="utf-8")
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert "src.aws_security" not in stripped
            assert "evaluate" not in stripped
    assert "evaluate(" not in source
    assert "evaluate_" not in source
