"""VPC-001, VPC-002 and VPC-003 against synthetic fixtures."""

from tests.aws_security.loaders import assert_case, cases_for, load_cases, run_case


def test_network_cases_match_expected_outcomes():
    for case in cases_for("network"):
        assert_case(case)


def test_outbound_world_rule_is_not_a_vulnerability():
    case = next(item for item in load_cases() if item["case_id"] == "network_outbound_world_ignored")
    findings = run_case(case)
    assert {item.assessment_status for item in findings} == {"PASS"}
    assert "Unrestricted outbound" in findings[0].limitations
