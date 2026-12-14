"""Run the 15 representative checks as one assessment.

The engine does not call AWS. Callers pass a normalised account snapshot
from the collector or from a synthetic fixture. Severity is applied by the
separate prioritisation module after the rule results exist.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.aws_security.cloudtrail_checks import CT_RULES, evaluate_cloudtrail
from src.aws_security.ec2_checks import EC2_RULES, evaluate_ec2
from src.aws_security.iam_checks import IAM_RULES, evaluate_iam
from src.aws_security.network_checks import VPC_RULES, evaluate_network
from src.aws_security.risk_prioritisation import PrioritisationConfig, PrioritisedFinding, apply_severity
from src.aws_security.s3_checks import S3_RULES, evaluate_s3
from src.aws_security.schemas import EvaluationConfig, Finding, RuleSpec, section

RULES: tuple[RuleSpec, ...] = IAM_RULES + S3_RULES + EC2_RULES + VPC_RULES + CT_RULES
RULES_BY_ID = {spec.rule_id: spec for spec in RULES}


@dataclass(frozen=True)
class Assessment:
    findings: list[Finding]
    prioritised: list[PrioritisedFinding]

    def to_dicts(self) -> list[dict[str, object]]:
        return [item.to_dict() for item in self.prioritised]


def evaluate(account: dict, config: EvaluationConfig | None = None) -> list[Finding]:
    settings = config or EvaluationConfig()
    findings: list[Finding] = []
    findings.extend(evaluate_iam(_service(account, "iam"), settings))
    findings.extend(evaluate_s3(_service(account, "s3"), settings))
    findings.extend(evaluate_ec2(_service(account, "ec2"), settings))
    findings.extend(evaluate_network(_service(account, "network"), settings))
    findings.extend(evaluate_cloudtrail(_service(account, "cloudtrail"), settings))
    return findings


def assess(
    account: dict,
    config: EvaluationConfig | None = None,
    prioritisation: PrioritisationConfig | None = None,
) -> Assessment:
    findings = evaluate(account, config)
    return Assessment(findings=findings, prioritised=apply_severity(findings, prioritisation))


def _service(account: dict, name: str) -> dict:
    value = account.get(name)
    if not isinstance(value, dict):
        return section("none", scope_description=f"{name} was missing from the account snapshot.")
    return value
