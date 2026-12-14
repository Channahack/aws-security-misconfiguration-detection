"""S3-001, S3-002 and S3-003 against synthetic fixtures."""

from tests.aws_security.loaders import assert_case, cases_for, load_cases, run_case


def test_s3_cases_match_expected_outcomes():
    cases = cases_for("s3")
    assert cases
    for case in cases:
        assert_case(case)


def test_absent_encryption_is_described_as_sse_s3_default():
    case = next(item for item in load_cases() if item["case_id"] == "s3_default_encryption_absent")
    finding = next(item for item in run_case(case) if item.rule_id == "S3-002")
    assert finding.assessment_status == "PASS"
    assert "SSE-S3" in finding.observed_configuration["applied_default"]
    assert "5 January 2023" in finding.observed_configuration["applied_default"]


def test_disabled_versioning_is_not_called_an_exploit():
    case = next(item for item in load_cases() if item["case_id"] == "s3_versioning_disabled")
    finding = next(item for item in run_case(case) if item.rule_id == "S3-003")
    assert finding.assessment_status == "FAIL"
    assert finding.finding_class == "control_gap"
    assert "not an exploitable vulnerability" in finding.limitations
