"""IAM-001, IAM-002 and IAM-003 against synthetic fixtures."""

from tests.aws_security.loaders import assert_case, cases_for


def test_iam_cases_match_expected_outcomes():
    cases = cases_for("iam")
    assert len(cases) >= 15
    for case in cases:
        assert_case(case)
