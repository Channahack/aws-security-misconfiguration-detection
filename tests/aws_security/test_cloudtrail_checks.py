"""CT-001, CT-002 and CT-003 against synthetic fixtures."""

from tests.aws_security.loaders import assert_case, cases_for, load_cases, run_case


def test_cloudtrail_cases_match_expected_outcomes():
    for case in cases_for("cloudtrail"):
        assert_case(case)


def test_absent_trail_does_not_claim_event_history_is_missing():
    case = next(item for item in load_cases() if item["case_id"] == "cloudtrail_absent")
    finding = next(item for item in run_case(case) if item.rule_id == "CT-001")
    text = finding.limitations + " " + finding.observed_configuration["note"]
    assert "event history" in text
    assert "not the same as missing CloudTrail event history" in finding.limitations
    assert finding.assessment_status == "FAIL"
