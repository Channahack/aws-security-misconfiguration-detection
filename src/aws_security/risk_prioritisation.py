"""Transparent prioritisation for multi-service rule findings.

This is not ``src.risk_engine``. The notebook engine uses weights
30 / 25 / 20 / 20 / 10 / 10 / 10 / 5 and bands ending at 19, 39 and 69.
Nothing here was fitted to the IAM dataset or checked against an external
severity taxonomy. See ``WHY_BANDS_DIFFER``. The numbers are a documented
proposal so the dissertation can compare exposure, permission breadth,
resource type and impact without pretending the scale has been validated.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Mapping

from src.aws_security.schemas import Finding

METHODOLOGY_NOTE = (
    "These weights are a transparent research proposal for the multi-service rule findings. "
    "They are not the dissertation IAM notebook risk engine, they were not fitted to the IAM dataset, "
    "and they are not an externally validated severity scale."
)

WHY_BANDS_DIFFER = (
    "The notebook IAM engine scores one user profile with weights 30, 25, 20, 20, 10, 10, 10 and 5, "
    "and bands Low 0-19, Medium 20-39, High 40-69 and Critical 70-100. "
    "The multi-service scale scores a single rule finding from exposure, permission breadth, resource type and impact, "
    "then caps the total by finding class: contextual_indicator 24, control_gap 49, permission_indicator 74, misconfiguration 100. "
    "Its bands are Informational 0-9, Low 10-24, Medium 25-49, High 50-74 and Critical 75-100. "
    "The scales differ because they answer different questions and were not fitted to the same labelled rows. "
    "A score of 70 is Critical on the notebook scale and High on this scale. The two numbers are not the same severity."
)

# Dimension weights. A finding adds a weight only when its indicators select that component.
DEFAULT_WEIGHTS: Mapping[str, int] = MappingProxyType(
    {
        "internet_exposure_confirmed": 40,
        "internet_exposure_latent": 15,
        "internet_exposure_contextual": 10,
        "permission_broad_admin_indicator": 30,
        "permission_console_without_mfa": 15,
        "permission_stale_access_key": 10,
        "resource_data": 10,
        "resource_compute": 8,
        "resource_identity": 8,
        "resource_audit": 6,
        "resource_production_context": 5,
        "impact_iam_001": 30,
        "impact_iam_002": 25,
        "impact_iam_003": 15,
        "impact_s3_public": 30,
        "impact_s3_bpa_gap": 10,
        "impact_s3_latent": 15,
        "impact_s3_encryption": 15,
        "impact_s3_versioning": 8,
        "impact_ec2_imds": 25,
        "impact_ec2_ebs": 20,
        "impact_ec2_public_ip": 5,
        "impact_ssh": 25,
        "impact_rdp": 25,
        "impact_all_ports": 35,
        "impact_trail_absent": 25,
        "impact_trail_region": 15,
        "impact_trail_validation": 12,
    }
)

# Upper edges differ from the IAM engine on purpose (IAM uses 19, 39, 69).
DEFAULT_THRESHOLDS = (
    ("Informational", 0, 9),
    ("Low", 10, 24),
    ("Medium", 25, 49),
    ("High", 50, 74),
    ("Critical", 75, 100),
)

# bucket_configuration_weakness is intentionally absent. It must not add
# internet_exposure_confirmed: the public grant was not shown to be effective.
EXPOSURE_COMPONENTS = {
    "public_bucket": "internet_exposure_confirmed",
    "internet_ssh": "internet_exposure_confirmed",
    "internet_rdp": "internet_exposure_confirmed",
    "internet_all_ports": "internet_exposure_confirmed",
    "public_policy_latent": "internet_exposure_latent",
    "public_acl_latent": "internet_exposure_latent",
    "contextual_public_ip": "internet_exposure_contextual",
    "contextual_public_ipv6": "internet_exposure_contextual",
}

PERMISSION_COMPONENTS = {
    "explicit_broad_admin_indicator": "permission_broad_admin_indicator",
    "console_without_mfa": "permission_console_without_mfa",
    "stale_active_access_key": "permission_stale_access_key",
}

IMPACT_BY_RULE = {
    "IAM-001": "impact_iam_001",
    "IAM-002": "impact_iam_002",
    "IAM-003": "impact_iam_003",
    "S3-001": "impact_s3_public",
    "S3-002": "impact_s3_encryption",
    "S3-003": "impact_s3_versioning",
    "EC2-001": "impact_ec2_imds",
    "EC2-002": "impact_ec2_ebs",
    "EC2-003": "impact_ec2_public_ip",
    "VPC-001": "impact_ssh",
    "VPC-002": "impact_rdp",
    "VPC-003": "impact_all_ports",
    "CT-001": "impact_trail_absent",
    "CT-002": "impact_trail_region",
    "CT-003": "impact_trail_validation",
}

RESOURCE_BY_RULE = {
    "IAM-001": "resource_identity",
    "IAM-002": "resource_identity",
    "IAM-003": "resource_identity",
    "S3-001": "resource_data",
    "S3-002": "resource_data",
    "S3-003": "resource_data",
    "EC2-001": "resource_compute",
    "EC2-002": "resource_data",
    "EC2-003": "resource_compute",
    "VPC-001": "resource_compute",
    "VPC-002": "resource_compute",
    "VPC-003": "resource_compute",
    "CT-001": "resource_audit",
    "CT-002": "resource_audit",
    "CT-003": "resource_audit",
}

# Caps stop contextual notes and unproven permission indicators reaching a
# band the evidence does not support. They are part of the proposal.
CLASS_SCORE_CAPS = {
    "misconfiguration": 100,
    "control_gap": 49,
    "contextual_indicator": 24,
    "permission_indicator": 74,
}


@dataclass(frozen=True)
class PrioritisationConfig:
    weights: Mapping[str, int] = field(default_factory=lambda: DEFAULT_WEIGHTS)
    thresholds: tuple[tuple[str, int, int], ...] = DEFAULT_THRESHOLDS
    class_caps: Mapping[str, int] = field(default_factory=lambda: CLASS_SCORE_CAPS)

    def weight(self, key: str) -> int:
        try:
            return int(self.weights[key])
        except KeyError as error:
            raise KeyError(f"Missing prioritisation weight: {key}") from error


@dataclass(frozen=True)
class PrioritisedFinding:
    finding: Finding
    score: int | None
    band: str
    components: dict[str, int]
    cap_applied: str | None
    methodology_note: str

    def to_dict(self) -> dict[str, object]:
        payload = self.finding.to_dict()
        payload["priority_score"] = self.score
        payload["priority_band"] = self.band
        payload["priority_components"] = dict(self.components)
        payload["priority_cap_applied"] = self.cap_applied
        payload["methodology_note"] = self.methodology_note
        return payload


def band_for_score(score: int, thresholds: tuple[tuple[str, int, int], ...] = DEFAULT_THRESHOLDS) -> str:
    for name, low, high in thresholds:
        if low <= score <= high:
            return name
    raise ValueError(f"Score {score} is outside the configured thresholds")


def prioritise(
    findings: list[Finding],
    config: PrioritisationConfig | None = None,
) -> list[PrioritisedFinding]:
    """Score FAIL findings. PASS, NOT_APPLICABLE, UNKNOWN and ERROR stay unscored.

    Unscored rows sort after scored rows. They are not given a zero, because
    zero would look like an informational finding rather than an incomplete
    assessment.
    """
    settings = config or PrioritisationConfig()
    ranked = [_one(finding, settings) for finding in findings]
    ranked.sort(key=_sort_key)
    return ranked


def apply_severity(findings: list[Finding], config: PrioritisationConfig | None = None) -> list[PrioritisedFinding]:
    """Return prioritised rows whose findings carry the proposed band."""
    ranked = prioritise(findings, config)
    updated: list[PrioritisedFinding] = []
    for item in ranked:
        severity = item.band if item.score is not None else item.finding.proposed_severity
        updated.append(replace(item, finding=item.finding.with_severity(severity)))
    return updated


def _one(finding: Finding, config: PrioritisationConfig) -> PrioritisedFinding:
    if finding.assessment_status != "FAIL":
        return PrioritisedFinding(
            finding=finding,
            score=None,
            band="not_scored",
            components={},
            cap_applied=None,
            methodology_note=METHODOLOGY_NOTE,
        )
    components: dict[str, int] = {}
    exposure_key = EXPOSURE_COMPONENTS.get(finding.exposure_indicator)
    if exposure_key:
        components[exposure_key] = config.weight(exposure_key)
    permission_key = PERMISSION_COMPONENTS.get(finding.permission_indicator)
    if permission_key:
        components[permission_key] = config.weight(permission_key)
    impact_key = finding.impact_key or IMPACT_BY_RULE.get(finding.rule_id)
    if impact_key:
        components[impact_key] = config.weight(impact_key)
    resource_key = RESOURCE_BY_RULE.get(finding.rule_id)
    if resource_key:
        components[resource_key] = config.weight(resource_key)
    if str(finding.resource_context.get("environment", "")).lower() == "prod":
        components["resource_production_context"] = config.weight("resource_production_context")
    raw = sum(components.values())
    cap = config.class_caps.get(finding.finding_class, 100)
    if raw > cap:
        score = cap
        cap_applied = finding.finding_class
    else:
        score = raw
        cap_applied = None
    score = max(0, min(100, score))
    return PrioritisedFinding(
        finding=finding,
        score=score,
        band=band_for_score(score, config.thresholds),
        components=components,
        cap_applied=cap_applied,
        methodology_note=METHODOLOGY_NOTE,
    )


def _sort_key(item: PrioritisedFinding) -> tuple:
    if item.score is None:
        return (1, 0, item.finding.rule_id, item.finding.resource_identifier)
    return (0, -item.score, item.finding.rule_id, item.finding.resource_identifier)
