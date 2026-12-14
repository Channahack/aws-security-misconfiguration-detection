"""Build one assessment table from a saved model and the notebook risk function."""

from __future__ import annotations

import pandas as pd

from src.data_loader import parse_vulnerabilities
from src.model_service import predict_features
from src.risk_engine import calculate_iam_risk, factor_summary, risk_levels
from src.schema import DEFAULT_THRESHOLD


def assess_profiles(
    frame: pd.DataFrame,
    model_name: str,
    threshold: float = DEFAULT_THRESHOLD,
) -> pd.DataFrame:
    """Attach a live prediction and a heuristic risk score to each profile."""
    batch = predict_features(model_name, frame, threshold)
    assessed = frame.copy()
    assessed["prediction"] = batch.labels.astype(int)
    assessed["prediction_label"] = assessed["prediction"].map(
        {0: "Compliant", 1: "Misconfigured"}
    )
    assessed["misconfiguration_score"] = batch.scores
    assessed["decision_threshold"] = batch.threshold
    assessed["threshold_adjusted"] = batch.threshold_adjusted
    assessed["model_name"] = model_name
    assessed["risk_score"] = calculate_iam_risk(assessed)
    assessed["risk_level"] = risk_levels(assessed["risk_score"])
    assessed["risk_factors"] = assessed.apply(factor_summary, axis=1)
    if "label" in assessed.columns:
        assessed["synthetic_label"] = assessed["label"].map(
            {0: "Compliant", 1: "Misconfigured"}
        )
    if "vulnerabilities" in assessed.columns:
        assessed["vulnerability_tags"] = assessed["vulnerabilities"].map(
            lambda value: "|".join(parse_vulnerabilities(value))
        )
    return assessed


def priority_findings(assessed: pd.DataFrame, limit: int = 8) -> pd.DataFrame:
    """Misconfigurations the model flagged, highest heuristic score first."""
    flagged = assessed[assessed["prediction"] == 1]
    return flagged.sort_values(
        ["risk_score", "misconfiguration_score"],
        ascending=False,
    ).head(limit)
