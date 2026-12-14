"""Heuristic IAM risk scores from the dissertation notebook.

The weights and thresholds are illustrative. They are not a validated
AWS severity scale, and they are separate from the model's prediction.
"""

from __future__ import annotations

import pandas as pd

RISK_WEIGHTS = (
    ("has_full_admin", 30, "Full administrator access", "An Allow statement grants Action * on Resource *."),
    ("has_public_principal", 25, "Public principal", "A statement principal is open to anyone ('*')."),
    ("has_passrole_wildcard", 20, "PassRole wildcard", "iam:PassRole is allowed on Resource *."),
    ("has_wildcard_resource", 10, "Wildcard resource", "A statement uses Resource *."),
    ("has_wildcard_action", 10, "Wildcard action", "A statement uses * or a service-wide :* action. Effect is not read, so Deny can set this flag."),
)

LEVELS = (
    ("Low", 0, 19),
    ("Medium", 20, 39),
    ("High", 40, 69),
    ("Critical", 70, 100),
)

REMEDIATION = {
    "Full administrator access": (
        "Replace Action * and Resource * with the specific API calls and resource ARNs this identity needs."
    ),
    "Public principal": (
        "Remove Principal *. In this dataset that flag is a public s3:GetObject grant. "
        "Name the accounts or roles that should read the object. An external ID does not close a public principal; it applies to cross-account role trust, which is a separate finding."
    ),
    "PassRole wildcard": (
        "Limit iam:PassRole to the role ARNs this identity is allowed to pass, and add a condition on iam:PassedToService."
    ),
    "Privilege escalation actions": (
        "Remove privilege-escalation actions such as iam:CreatePolicyVersion, iam:AttachUserPolicy and iam:PassRole unless a tightly scoped break-glass role needs them."
    ),
    "Wildcard resource": (
        "Replace Resource * with the ARNs of the buckets, functions or roles this identity should reach."
    ),
    "Wildcard action": (
        "Replace Action * or a service-wide action such as s3:* with the individual API calls this identity needs."
    ),
    "MFA disabled": (
        "Require multi-factor authentication for this identity before its credentials can be used. This score uses the profile's MFA flag. It does not measure access-key age."
    ),
    "Production environment": (
        "Production adds impact. Confirm the identity is still required in production and that its permissions are narrower than in development."
    ),
}

VULNERABILITY_GUIDANCE = {
    "full_admin": "The generator marked full administrator access. Scope the policy to named actions and resources.",
    "public_principal": "The generator marked a public principal. Remove '*' and name the trusted account.",
    "passrole_wildcard": "The generator marked a wildcard PassRole. Bind PassRole to specific role ARNs.",
    "privilege_escalation": "The generator marked privilege-escalation actions. Remove them from routine roles.",
    "wildcard_resource": "The generator marked a wildcard resource. Name the resources this identity may use.",
    "wildcard_action": "The generator marked a wildcard action. Name the API calls this identity may call.",
    "no_mfa_on_privileged": "The generator marked a privileged identity without MFA. Require MFA.",
    "missing_encryption": "The generator marked a missing encryption condition. Require encryption in transit or at rest where the service supports it.",
    "notaction_allow": "The generator marked an Allow with NotAction. NotAction allow-lists are easy to widen by accident. List the allowed actions instead.",
    "no_condition_constraints": "The generator marked a sensitive allow without conditions. Add conditions such as MFA, source IP or source account.",
    "cross_account_no_externalid": "The generator marked cross-account trust without an external ID. Require sts:ExternalId.",
}


def _as_number(value, default=0.0) -> float:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return float(default)
    return float(value)


def calculate_iam_risk(frame: pd.DataFrame) -> pd.Series:
    """Notebook risk function. The score is capped at 100."""
    required = [
        "has_full_admin",
        "has_public_principal",
        "has_passrole_wildcard",
        "priv_esc_action_count",
        "has_wildcard_resource",
        "has_wildcard_action",
        "mfa_enabled",
        "is_prod",
    ]
    missing = [column for column in required if column not in frame.columns]
    if missing:
        raise ValueError("Risk scoring is missing columns: " + ", ".join(missing))

    risk = pd.Series(0.0, index=frame.index, dtype=float)
    risk += frame["has_full_admin"] * 30
    risk += frame["has_public_principal"] * 25
    risk += frame["has_passrole_wildcard"] * 20
    risk += (frame["priv_esc_action_count"] > 0).astype(int) * 20
    risk += frame["has_wildcard_resource"] * 10
    risk += frame["has_wildcard_action"] * 10
    risk += (1 - frame["mfa_enabled"]) * 10
    risk += frame["is_prod"] * 5
    return risk.clip(upper=100)


def risk_level(score: float) -> str:
    value = float(score)
    if value < 0 or value > 100:
        raise ValueError("Risk scores must be between 0 and 100.")
    if value <= 19:
        return "Low"
    if value <= 39:
        return "Medium"
    if value <= 69:
        return "High"
    return "Critical"


def risk_levels(scores: pd.Series) -> pd.Series:
    return scores.map(risk_level)


def explain_risk_factors(row: pd.Series) -> list[dict]:
    """List the notebook weights that contributed to one profile."""
    factors: list[dict] = []
    for column, points, title, detail in RISK_WEIGHTS:
        if _as_number(row.get(column)) == 1:
            factors.append(
                {"factor": title, "points": points, "detail": detail, "remediation": REMEDIATION[title]}
            )
    if _as_number(row.get("priv_esc_action_count")) > 0:
        factors.append(
            {
                "factor": "Privilege escalation actions",
                "points": 20,
                "detail": (
                    f"{int(_as_number(row.get('priv_esc_action_count')))} privilege-escalation "
                    "action(s) are present. The score adds 20 once, not 20 per action."
                ),
                "remediation": REMEDIATION["Privilege escalation actions"],
            }
        )
    if _as_number(row.get("mfa_enabled"), default=1) == 0:
        factors.append(
            {
                "factor": "MFA disabled",
                "points": 10,
                "detail": "The profile context records MFA as disabled.",
                "remediation": REMEDIATION["MFA disabled"],
            }
        )
    if _as_number(row.get("is_prod")) == 1:
        factors.append(
            {
                "factor": "Production environment",
                "points": 5,
                "detail": "The profile is marked as production, so the same weakness has more impact.",
                "remediation": REMEDIATION["Production environment"],
            }
        )
    return factors


def factor_summary(row: pd.Series) -> str:
    factors = explain_risk_factors(row)
    if not factors:
        return "No weighted risk factors are present."
    return "; ".join(f"{item['factor']} (+{item['points']})" for item in factors)


def remediation_lines(row: pd.Series, vulnerabilities: list[str] | None = None) -> list[str]:
    """Suggested changes, kept separate from the generator's ground-truth tags."""
    lines = []
    seen = set()
    for item in explain_risk_factors(row):
        if item["remediation"] not in seen:
            lines.append(item["remediation"])
            seen.add(item["remediation"])
    for tag in vulnerabilities or []:
        guidance = VULNERABILITY_GUIDANCE.get(tag)
        if guidance and guidance not in seen:
            lines.append("Generator annotation: " + guidance)
            seen.add(guidance)
    if not lines:
        lines.append(
            "None of the weighted heuristic factors are present. "
            "Still review the policy for actions and resources this identity does not need."
        )
    return lines
