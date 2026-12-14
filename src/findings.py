"""Filter and explain findings without changing scores or predictions.

The functions here only slice an assessment table that the caller already
built. They do not rescore risk, reload models, or alter the source frame.
"""

from __future__ import annotations

import pandas as pd

from src.data_loader import parse_vulnerabilities
from src.risk_engine import explain_risk_factors, remediation_lines

RISK_OPTIONS = ["Low", "Medium", "High", "Critical"]
PREDICTION_OPTIONS = ["Misconfigured", "Compliant"]
ENVIRONMENT_OPTIONS = ["dev", "prod", "sandbox", "staging"]
ENTITY_TYPE_OPTIONS = ["user", "role"]

SORT_RISK_DESC = "Risk score (highest first)"
SORT_RISK_ASC = "Risk score (lowest first)"
SORT_SCORE = "Misconfiguration score (highest first)"
SORT_ID = "Profile ID"
SORT_OPTIONS = [SORT_RISK_DESC, SORT_RISK_ASC, SORT_SCORE, SORT_ID]

REQUIRED_COLUMNS = (
    "profile_id",
    "entity_name",
    "entity_type",
    "environment",
    "prediction_label",
    "misconfiguration_score",
    "risk_score",
    "risk_level",
)

# Observed features only. The notes describe what was recorded.
# They do not promote a coarse flag into a named vulnerability.
SECURITY_INDICATORS = (
    (
        "has_wildcard_action",
        "Wildcard actions",
        "binary",
        "Whether a statement uses an action wildcard such as * or a service-wide action. Effect is not read, so Deny can set the flag as well as Allow. This is an observed feature, not a named vulnerability on its own.",
    ),
    (
        "has_wildcard_resource",
        "Wildcard resources",
        "binary",
        "Whether a statement uses Resource *. This is an observed feature.",
    ),
    (
        "has_full_admin",
        "Full administrator access",
        "binary",
        "Whether an Allow statement grants Action * on Resource *.",
    ),
    (
        "has_public_principal",
        "Public principals",
        "binary",
        "Whether a statement principal is the wildcard '*'.",
    ),
    (
        "has_passrole_wildcard",
        "PassRole wildcard",
        "binary",
        "Whether iam:PassRole is allowed on Resource *.",
    ),
    (
        "priv_esc_action_count",
        "Privilege-escalation indicators",
        "count",
        "Count of actions on the extracted privilege-escalation list. A count above zero is an observed indicator. It does not show that privilege escalation is possible in a live account.",
    ),
    (
        "mfa_enabled",
        "MFA status",
        "mfa",
        "The synthetic profile flag for multi-factor authentication. This is not a measurement of access-key age.",
    ),
    (
        "has_encryption_condition",
        "Encryption condition",
        "binary",
        "Whether a statement condition refers to server-side encryption.",
    ),
    (
        "num_conditions",
        "Condition constraints",
        "count",
        "How many statements include a Condition block. A low count means fewer constraints were extracted. It does not identify a specific missing control.",
    ),
    (
        "has_mfa_condition",
        "MFA condition",
        "binary",
        "Whether a statement condition checks aws:MultiFactorAuthPresent.",
    ),
    (
        "has_ip_condition",
        "Source IP condition",
        "binary",
        "Whether a statement condition restricts aws:SourceIp.",
    ),
    (
        "cross_account_trust",
        "Cross-account trust",
        "binary",
        "Whether a principal names another AWS account. This does not, by itself, show that an external ID is missing.",
    ),
)


def filter_findings(
    frame: pd.DataFrame,
    *,
    risk_levels: list[str] | None = None,
    environments: list[str] | None = None,
    entity_types: list[str] | None = None,
    predictions: list[str] | None = None,
    query: str = "",
    sort_by: str = SORT_RISK_DESC,
) -> pd.DataFrame:
    """Return a filtered, sorted copy. The caller's frame is left unchanged.

    ``None`` means that filter is not applied. An empty list matches nothing.
    The search is a literal substring of the profile ID or entity name.
    """
    missing = [column for column in REQUIRED_COLUMNS if column not in frame.columns]
    if missing:
        raise ValueError("Findings table is missing columns: " + ", ".join(missing))

    view = frame.copy()
    if risk_levels is not None:
        view = view[view["risk_level"].isin(risk_levels)]
    if environments is not None:
        view = view[view["environment"].astype(str).isin(environments)]
    if entity_types is not None:
        view = view[view["entity_type"].astype(str).isin(entity_types)]
    if predictions is not None:
        view = view[view["prediction_label"].isin(predictions)]

    needle = query.strip()
    if needle:
        profile_match = (
            view["profile_id"].astype(str).str.contains(needle, case=False, na=False, regex=False)
        )
        name_match = (
            view["entity_name"].astype(str).str.contains(needle, case=False, na=False, regex=False)
        )
        view = view[profile_match | name_match]

    if sort_by == SORT_RISK_ASC:
        view = view.sort_values(
            ["risk_score", "misconfiguration_score", "profile_id"],
            ascending=[True, False, True],
            kind="mergesort",
        )
    elif sort_by == SORT_SCORE:
        view = view.sort_values(
            ["misconfiguration_score", "risk_score", "profile_id"],
            ascending=[False, False, True],
            kind="mergesort",
        )
    elif sort_by == SORT_ID:
        view = view.sort_values("profile_id", kind="mergesort")
    else:
        view = view.sort_values(
            ["risk_score", "misconfiguration_score", "profile_id"],
            ascending=[False, False, True],
            kind="mergesort",
        )
    return view.reset_index(drop=True)


def _observed(kind: str, value) -> str:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return "Not recorded"
    if kind == "mfa":
        return "Enabled" if float(value) == 1 else "Disabled"
    if kind == "count":
        return str(int(float(value)))
    return "Present" if float(value) == 1 else "Not present"


def security_indicators(row: pd.Series) -> list[dict]:
    """Observed feature values for one profile. No vulnerability is inferred."""
    rows = []
    for column, label, kind, note in SECURITY_INDICATORS:
        rows.append(
            {
                "indicator": label,
                "observed": _observed(kind, row.get(column) if column in row.index else None),
                "note": note,
            }
        )
    return rows


def score_breakdown(row: pd.Series) -> dict:
    """Explain the stored heuristic score. The score itself is not recomputed."""
    factors = explain_risk_factors(row)
    raw = int(sum(int(item["points"]) for item in factors))
    recorded = float(row["risk_score"])
    capped = raw > 100 and recorded == 100.0
    if not factors:
        note = (
            "No weighted factor is present, so the recorded heuristic score is "
            f"{recorded:.0f}. The 100-point cap does not change this profile."
        )
    elif capped:
        note = (
            f"The triggered weights sum to {raw}. The notebook formula then caps the "
            f"result at 100, so the recorded heuristic score is {recorded:.0f}."
        )
    elif raw <= 100 and recorded == float(raw):
        note = (
            f"The triggered weights sum to {raw}. The recorded heuristic score is "
            f"{recorded:.0f}. The 100-point cap does not change this profile."
        )
    else:
        note = (
            f"The triggered weights listed here sum to {raw}. "
            f"The recorded heuristic score is {recorded:.0f}."
        )
    return {
        "factors": factors,
        "raw_points": raw,
        "recorded_score": recorded,
        "capped": capped,
        "note": note,
    }


def guidance_sections(row: pd.Series) -> dict:
    """Separate operational remediation from generator annotations.

    Operational lines use only the heuristic factors. Generator tags are
    returned for a retrospective section when this row carries a label.
    """
    tags = parse_vulnerabilities(row.get("vulnerabilities")) if "vulnerabilities" in row.index else []
    labelled = "label" in row.index or "synthetic_label" in row.index
    return {
        "operational": remediation_lines(row, None),
        "tags": tags if labelled else [],
        "labelled": labelled,
    }
