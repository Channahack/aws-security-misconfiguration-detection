"""Load synthetic fixtures and the separate expected-outcome oracle."""

from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from src.aws_security.cloudtrail_checks import evaluate_cloudtrail
from src.aws_security.ec2_checks import evaluate_ec2
from src.aws_security.iam_checks import evaluate_iam
from src.aws_security.network_checks import evaluate_network
from src.aws_security.rule_engine import evaluate
from src.aws_security.s3_checks import evaluate_s3
from src.aws_security.schemas import EvaluationConfig

FIXTURE_DIR = Path(__file__).resolve().parent / "fixtures"
CASES_PATH = FIXTURE_DIR / "synthetic_cases.json"
EXPECTED_PATH = FIXTURE_DIR / "expected_outcomes.json"

EVALUATORS = {
    "iam": evaluate_iam,
    "s3": evaluate_s3,
    "ec2": evaluate_ec2,
    "network": evaluate_network,
    "cloudtrail": evaluate_cloudtrail,
    "account": evaluate,
}

COMPARE_FIELDS = (
    "rule_id",
    "resource_identifier",
    "assessment_status",
    "finding_class",
    "exposure_indicator",
    "permission_indicator",
)


def load_cases() -> list[dict]:
    payload = json.loads(CASES_PATH.read_text(encoding="utf-8"))
    assert payload["label"].startswith("SYNTHETIC")
    return payload["cases"]


def load_expected() -> dict[str, list[dict]]:
    payload = json.loads(EXPECTED_PATH.read_text(encoding="utf-8"))
    assert "not detector output" in payload["label"]
    return payload["cases"]


def cases_for(evaluator: str) -> list[dict]:
    return [case for case in load_cases() if case["evaluator"] == evaluator]


def config_for(case: dict) -> EvaluationConfig:
    raw = dict(case.get("config") or {})
    if "as_of" in raw:
        raw["as_of"] = datetime.fromisoformat(raw["as_of"])
    return EvaluationConfig(**raw)


def run_case(case: dict):
    settings = config_for(case)
    evaluator = EVALUATORS[case["evaluator"]]
    if case["evaluator"] == "account":
        return evaluator(case["account"], settings)
    return evaluator(case["section"], settings)


def simplify(findings) -> list[dict]:
    rows = [{field: getattr(finding, field) for field in COMPARE_FIELDS} for finding in findings]
    return sorted(rows, key=lambda row: (row["rule_id"], row["resource_identifier"], row["assessment_status"]))


def expected_for(case_id: str) -> list[dict]:
    rows = load_expected()[case_id]
    return sorted(rows, key=lambda row: (row["rule_id"], row["resource_identifier"], row["assessment_status"]))


def assert_case(case: dict) -> None:
    actual = simplify(run_case(case))
    expected = expected_for(case["case_id"])
    assert actual == expected, case["case_id"]
    for finding in run_case(case):
        assert finding.evidence_source == "synthetic_fixture"
        assert finding.assessment_status in {"PASS", "FAIL", "NOT_APPLICABLE", "UNKNOWN", "ERROR"}
