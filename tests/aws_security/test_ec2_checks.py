"""EC2-001, EC2-002 and EC2-003 against synthetic fixtures."""

from tests.aws_security.loaders import assert_case, cases_for, load_cases, run_case


def test_ec2_cases_match_expected_outcomes():
    for case in cases_for("ec2"):
        assert_case(case)


def test_public_ip_is_contextual_not_an_exploit():
    case = next(item for item in load_cases() if item["case_id"] == "ec2_public_ipv4")
    finding = next(item for item in run_case(case) if item.rule_id == "EC2-003")
    assert finding.finding_class == "contextual_indicator"
    assert "not an exploitable vulnerability" in finding.potential_security_impact


def test_hop_limit_is_noted_and_not_scored_as_a_failure():
    case = next(item for item in load_cases() if item["case_id"] == "ec2_hop_limit_not_a_failure")
    finding = next(item for item in run_case(case) if item.rule_id == "EC2-001")
    assert finding.assessment_status == "PASS"
    assert "Hop limit is not scored" in finding.limitations
