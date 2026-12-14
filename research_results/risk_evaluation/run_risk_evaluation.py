"""Held-out evaluation of the existing heuristic risk score.

This script only reads the saved models, the dataset, and the existing
evaluation exports. It writes this folder. It does not retrain a model,
change a weight, or edit the Streamlit application.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from src.data_loader import feature_columns, held_out_test, holdout_id_digest
from src.evaluation import classification_metrics, rule_based_detector
from src.model_service import predict_features
from src.risk_engine import RISK_WEIGHTS, calculate_iam_risk, explain_risk_factors, risk_levels
from src.schema import DEFAULT_THRESHOLD, HELDOUT_PROFILE_ID_SHA256, MODEL_NAMES

OUT_DIR = Path(__file__).resolve().parent
FIGURE_DIR = OUT_DIR / "figures"
PRIOR_DIR = PROJECT_ROOT / "research_results" / "final_evaluation"

LEVEL_ORDER = ("Low", "Medium", "High", "Critical")
LEVEL_COLOURS = {
    "Low": "#22C55E",
    "Medium": "#EAB308",
    "High": "#F97316",
    "Critical": "#EF4444",
}
MODEL_COLOURS = {
    "Heuristic risk score": "#334155",
    "Logistic Regression": "#5b8def",
    "Decision Tree": "#8b7cf6",
    "Random Forest": "#3ec6e0",
    "Gradient Boosting": "#67d6c3",
    "Rule-based baseline": "#8b97ad",
}
SLUG = {
    "Logistic Regression": "logistic_regression",
    "Decision Tree": "decision_tree",
    "Random Forest": "random_forest",
    "Gradient Boosting": "gradient_boosting",
}
KS = (10, 20, 50)

WEIGHT_ROWS = (
    {
        "record_type": "weight",
        "factor": "Full administrator access",
        "column": "has_full_admin",
        "condition": "equals 1",
        "weight": 30,
        "application": "once per profile",
        "also_a_model_input": True,
        "documented_rationale": (
            "Illustrative notebook weight. The risk-engine module states that the weights "
            "are not a validated AWS severity scale. No fitted coefficient or external "
            "severity mapping is stored for this factor."
        ),
    },
    {
        "record_type": "weight",
        "factor": "Public principal",
        "column": "has_public_principal",
        "condition": "equals 1",
        "weight": 25,
        "application": "once per profile",
        "also_a_model_input": True,
        "documented_rationale": (
            "Illustrative notebook weight for Principal '*'. No separate justification "
            "for the value 25 is recorded beyond the factor description in the risk engine."
        ),
    },
    {
        "record_type": "weight",
        "factor": "PassRole wildcard",
        "column": "has_passrole_wildcard",
        "condition": "equals 1",
        "weight": 20,
        "application": "once per profile",
        "also_a_model_input": True,
        "documented_rationale": (
            "Illustrative notebook weight for iam:PassRole on Resource '*'. "
            "The numeric value is not derived from incident data in this project."
        ),
    },
    {
        "record_type": "weight",
        "factor": "Privilege escalation actions",
        "column": "priv_esc_action_count",
        "condition": "greater than 0",
        "weight": 20,
        "application": "once per profile, not once per action",
        "also_a_model_input": True,
        "documented_rationale": (
            "Illustrative notebook weight. A count of 3 receives the same 20 points as a count of 1. "
            "The model receives the raw count; the heuristic collapses it to a binary contribution."
        ),
    },
    {
        "record_type": "weight",
        "factor": "Wildcard resource",
        "column": "has_wildcard_resource",
        "condition": "equals 1",
        "weight": 10,
        "application": "once per profile",
        "also_a_model_input": True,
        "documented_rationale": (
            "Illustrative notebook weight. The feature extractor sets this flag when any statement "
            "uses Resource '*', including an explicit Deny. The weight does not distinguish Allow from Deny."
        ),
    },
    {
        "record_type": "weight",
        "factor": "Wildcard action",
        "column": "has_wildcard_action",
        "condition": "equals 1",
        "weight": 10,
        "application": "once per profile",
        "also_a_model_input": True,
        "documented_rationale": (
            "Illustrative notebook weight. The feature extractor sets this flag for Action '*' or a "
            "service-wide ':*' action without reading Effect, so a Deny of s3:* also sets it."
        ),
    },
    {
        "record_type": "weight",
        "factor": "MFA disabled",
        "column": "mfa_enabled",
        "condition": "equals 0",
        "weight": 10,
        "application": "once per profile",
        "also_a_model_input": True,
        "documented_rationale": (
            "Illustrative notebook weight on the account-context MFA flag. "
            "The statement-level feature has_mfa_condition is not part of this score."
        ),
    },
    {
        "record_type": "weight",
        "factor": "Production environment",
        "column": "is_prod",
        "condition": "equals 1",
        "weight": 5,
        "application": "once per profile",
        "also_a_model_input": True,
        "documented_rationale": (
            "Illustrative impact adjustment for a production profile. "
            "It is not a vulnerability flag. The model also receives the environment category."
        ),
    },
    {
        "record_type": "cap",
        "factor": "Score cap",
        "column": "",
        "condition": "sum of triggered weights",
        "weight": 100,
        "application": "upper bound applied after the sum",
        "also_a_model_input": False,
        "documented_rationale": (
            "The eight weights sum to 130. calculate_iam_risk clips the sum at 100. "
            "A fully loaded profile is stored as 100, not 130."
        ),
    },
    {
        "record_type": "band",
        "factor": "Low",
        "column": "",
        "condition": "0 to 19 inclusive",
        "weight": "",
        "application": "severity label",
        "also_a_model_input": False,
        "documented_rationale": "Notebook band. Not an independently validated severity threshold.",
    },
    {
        "record_type": "band",
        "factor": "Medium",
        "column": "",
        "condition": "20 to 39 inclusive",
        "weight": "",
        "application": "severity label",
        "also_a_model_input": False,
        "documented_rationale": "Notebook band. Not an independently validated severity threshold.",
    },
    {
        "record_type": "band",
        "factor": "High",
        "column": "",
        "condition": "40 to 69 inclusive",
        "weight": "",
        "application": "severity label",
        "also_a_model_input": False,
        "documented_rationale": "Notebook band. Not an independently validated severity threshold.",
    },
    {
        "record_type": "band",
        "factor": "Critical",
        "column": "",
        "condition": "70 to 100 inclusive",
        "weight": "",
        "application": "severity label",
        "also_a_model_input": False,
        "documented_rationale": "Notebook band. Not an independently validated severity threshold.",
    },
)


def configure_matplotlib() -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 11,
            "axes.titlesize": 13,
            "axes.titleweight": "bold",
            "axes.labelsize": 11,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.facecolor": "white",
            "axes.spines.top": False,
            "axes.spines.right": False,
            "axes.grid": True,
            "grid.color": "#E2E8F0",
            "grid.linewidth": 0.6,
            "axes.axisbelow": True,
        }
    )


def save_figure(figure: plt.Figure, name: str) -> None:
    FIGURE_DIR.mkdir(parents=True, exist_ok=True)
    figure.savefig(FIGURE_DIR / name, dpi=300, bbox_inches="tight", pad_inches=0.28)
    plt.close(figure)


def tags_of(value) -> list[str]:
    if value is None or (isinstance(value, float) and np.isnan(value)):
        return []
    text = str(value).strip()
    if not text:
        return []
    return [part for part in text.split("|") if part]


def score_held_out() -> pd.DataFrame:
    frame = held_out_test().copy()
    if holdout_id_digest(frame) != HELDOUT_PROFILE_ID_SHA256:
        raise RuntimeError("Held-out profile IDs do not match the stored split digest.")
    if len(frame) != 200 or int((frame["label"] == 1).sum()) != 60:
        raise RuntimeError("The held-out partition is not 200 profiles with 60 misconfigurations.")
    frame["risk_score"] = calculate_iam_risk(frame)
    frame["risk_level"] = risk_levels(frame["risk_score"])
    raw = (
        frame["has_full_admin"] * 30
        + frame["has_public_principal"] * 25
        + frame["has_passrole_wildcard"] * 20
        + (frame["priv_esc_action_count"] > 0).astype(int) * 20
        + frame["has_wildcard_resource"] * 10
        + frame["has_wildcard_action"] * 10
        + (1 - frame["mfa_enabled"]) * 10
        + frame["is_prod"] * 5
    )
    frame["risk_score_before_cap"] = raw.astype(float)
    for name in MODEL_NAMES:
        batch = predict_features(name, frame, DEFAULT_THRESHOLD)
        if batch.threshold_adjusted or abs(batch.threshold - DEFAULT_THRESHOLD) > 1e-9:
            raise RuntimeError(f"{name} was not scored at the default 0.50 predict() threshold.")
        slug = SLUG[name]
        frame[f"pred_{slug}"] = batch.labels.astype(int)
        frame[f"score_{slug}"] = batch.scores.astype(float)
    frame["pred_rule"] = rule_based_detector(frame).astype(int)
    frame["tags"] = frame["vulnerabilities"].map(tags_of)
    return frame


def band_analysis(scored: pd.DataFrame) -> pd.DataFrame:
    rows = []
    for level in LEVEL_ORDER:
        band = scored[scored["risk_level"] == level]
        total = int(len(band))
        misconfigured = int((band["label"] == 1).sum())
        compliant = int((band["label"] == 0).sum())
        for name in MODEL_NAMES:
            pred = band[f"pred_{SLUG[name]}"].to_numpy().astype(int)
            labels = band["label"].to_numpy().astype(int)
            true_positive = int(((labels == 1) & (pred == 1)).sum())
            false_positive = int(((labels == 0) & (pred == 1)).sum())
            false_negative = int(((labels == 1) & (pred == 0)).sum())
            true_negative = int(((labels == 0) & (pred == 0)).sum())
            if true_positive + false_negative != misconfigured:
                raise RuntimeError("Detection counts do not match the misconfigured profiles in a band.")
            rows.append(
                {
                    "risk_level": level,
                    "model": name,
                    "total_profiles": total,
                    "actual_compliant": compliant,
                    "actual_misconfigured": misconfigured,
                    "misconfiguration_percentage": (100.0 * misconfigured / total) if total else pd.NA,
                    "misconfiguration_denominator": total,
                    "true_positives": true_positive,
                    "false_positives": false_positive,
                    "false_negatives": false_negative,
                    "true_negatives": true_negative,
                    "detection_rate": (true_positive / misconfigured) if misconfigured else pd.NA,
                    "detection_rate_numerator": true_positive,
                    "detection_rate_denominator": misconfigured,
                    "detection_rate_definition": (
                        "True positives divided by actual misconfigured profiles in this band. "
                        "This is not the share of all band profiles that were flagged, and it is "
                        "not evidence that the band is a validated severity level."
                    ),
                    "heuristic_score_min": float(band["risk_score"].min()) if total else pd.NA,
                    "heuristic_score_max": float(band["risk_score"].max()) if total else pd.NA,
                }
            )
    return pd.DataFrame(rows)


def boundary_ties(ordered: pd.DataFrame, score_column: str, k: int) -> dict:
    if len(ordered) < k:
        return {"tie_group_at_k": pd.NA, "kth_score": pd.NA, "tie_crosses_k_boundary": pd.NA}
    kth = float(ordered.iloc[k - 1][score_column])
    positions = np.flatnonzero(ordered[score_column].to_numpy() == kth)
    group = int(len(positions))
    crosses = bool(int(positions.min()) < k <= int(positions.max()))
    return {
        "tie_group_at_k": group,
        "kth_score": kth,
        "tie_crosses_k_boundary": crosses,
    }


def ranking_table(scored: pd.DataFrame) -> pd.DataFrame:
    n_positive = int((scored["label"] == 1).sum())
    rows = []

    def add(method, model, population, ordered, score_column, k, notes, tie_break):
        defined = len(ordered) >= k
        hits = int((ordered.head(k)["label"] == 1).sum()) if defined else pd.NA
        ties = boundary_ties(ordered, score_column, k) if defined else {
            "tie_group_at_k": pd.NA,
            "kth_score": pd.NA,
            "tie_crosses_k_boundary": pd.NA,
        }
        rows.append(
            {
                "ranking_method": method,
                "model": model,
                "k": k,
                "ranking_population": population,
                "population_size": int(len(ordered) if method != "heuristic_risk_score" else len(scored)),
                "positive_denominator": n_positive,
                "k_evaluated": int(k if defined else len(ordered)),
                "positives_in_top_k": hits,
                "precision_denominator": k,
                "precision_at_k": (float(hits) / k) if defined else pd.NA,
                "recall_denominator": n_positive,
                "recall_at_k": (float(hits) / n_positive) if defined else pd.NA,
                "precision_defined": bool(defined),
                "tie_break": tie_break,
                "kth_score": ties["kth_score"],
                "profiles_sharing_kth_score": ties["tie_group_at_k"],
                "tie_crosses_k_boundary": ties["tie_crosses_k_boundary"],
                "notes": notes,
            }
        )

    heuristic_order = scored.sort_values(
        ["risk_score", "profile_id"], ascending=[False, True], kind="mergesort"
    )
    for k in KS:
        add(
            "heuristic_risk_score",
            "Heuristic risk score (not a classifier)",
            "All 200 held-out profiles, ordered by the heuristic risk score",
            heuristic_order,
            "risk_score",
            k,
            "The classifier prediction is not used. Precision denominator is K. Recall denominator is the 60 held-out misconfigured profiles.",
            "risk_score descending, profile_id ascending",
        )
        # population_size for heuristic must stay 200 even though ordered is the full frame.
    for row in rows:
        if row["ranking_method"] == "heuristic_risk_score":
            row["population_size"] = len(scored)

    for name in MODEL_NAMES:
        slug = SLUG[name]
        score_order = scored.sort_values(
            [f"score_{slug}", "profile_id"], ascending=[False, True], kind="mergesort"
        )
        unique = set(np.round(scored[f"score_{slug}"], 10))
        hard = unique.issubset({0.0, 1.0})
        probability_note = (
            "Ranking uses the model score only. The heuristic is not used. "
            "Precision denominator is K. Recall denominator is the 60 held-out misconfigured profiles. "
            "The score is the saved pipeline's uncalibrated predict_proba for class 1."
        )
        if hard:
            probability_note += " Held-out scores are only 0 and 1, so profile_id decides the order inside each score."
        queue = scored[scored[f"pred_{slug}"] == 1]
        queue_order = queue.sort_values(
            ["risk_score", "profile_id"], ascending=[False, True], kind="mergesort"
        )
        for k in KS:
            add(
                "model_misconfiguration_probability",
                name,
                "All 200 held-out profiles, ordered by the uncalibrated misconfiguration score",
                score_order,
                f"score_{slug}",
                k,
                probability_note,
                "misconfiguration score descending, profile_id ascending",
            )
            defined_note = (
                "Population is the set of profiles this model predicted as misconfigured at threshold 0.50. "
                "Order is the heuristic risk score. Precision denominator is K. "
                "Recall denominator is the 60 held-out misconfigured profiles, not the model's true-positive count."
            )
            if len(queue) < k:
                defined_note += (
                    f" The queue contains {len(queue)} profiles, which is shorter than K={k}, "
                    "so Precision@K and Recall@K are not defined."
                )
            add(
                "predicted_positives_ranked_by_heuristic",
                name,
                "Held-out profiles predicted misconfigured, ordered by the heuristic risk score",
                queue_order,
                "risk_score",
                k,
                defined_note,
                "risk_score descending, profile_id ascending; model score is not a sort key",
            )
            rows[-1]["population_size"] = int(len(queue))
    return pd.DataFrame(rows)


def verify_against_prior(bands: pd.DataFrame, ranking: pd.DataFrame) -> None:
    prior_bands = pd.read_csv(PRIOR_DIR / "risk_prioritisation_results.csv")
    for _, prior in prior_bands.iterrows():
        match = bands[
            (bands["model"] == prior["model"]) & (bands["risk_level"] == prior["risk_level"])
        ]
        if len(match) != 1:
            raise RuntimeError("A prior risk-band row has no counterpart.")
        current = match.iloc[0]
        for left, right in (
            ("total_profiles", "n_profiles"),
            ("true_positives", "true_positives"),
            ("false_positives", "false_positives"),
            ("false_negatives", "false_negatives"),
            ("true_negatives", "true_negatives"),
        ):
            if int(current[left]) != int(prior[right]):
                raise RuntimeError(
                    f"Band recount differs for {prior['model']} {prior['risk_level']} {left}."
                )

    prior_rank = pd.read_csv(PRIOR_DIR / "risk_prioritisation_metrics.csv")
    for _, prior in prior_rank.iterrows():
        match = ranking[
            (ranking["ranking_method"] == prior["ranking_method"])
            & (ranking["model"] == prior["model"])
            & (ranking["k"] == int(prior["k"]))
        ]
        if len(match) != 1:
            raise RuntimeError(f"Missing ranking row for {prior['ranking_method']} {prior['model']} K={prior['k']}.")
        current = match.iloc[0]
        if bool(current["precision_defined"]) != bool(prior["precision_defined"]):
            raise RuntimeError("Defined/undefined ranking status differs from the prior export.")
        if int(current["population_size"]) != int(prior["population_size"]):
            raise RuntimeError("Ranking population size differs from the prior export.")
        if not bool(prior["precision_defined"]):
            continue
        if int(current["positives_in_top_k"]) != int(prior["positives_in_top_k"]):
            raise RuntimeError("Positives in top K differ from the prior export.")
        if abs(float(current["precision_at_k"]) - float(prior["precision_at_k"])) > 1e-12:
            raise RuntimeError("Precision@K differs from the prior export.")
        if abs(float(current["recall_at_k"]) - float(prior["recall_at_k"])) > 1e-12:
            raise RuntimeError("Recall@K differs from the prior export.")


def baseline_table(scored: pd.DataFrame) -> pd.DataFrame:
    rows = []
    comparisons = [(name, scored[f"pred_{SLUG[name]}"].to_numpy()) for name in MODEL_NAMES]
    comparisons.append(("Rule-based baseline", scored["pred_rule"].to_numpy()))
    for name, prediction in comparisons:
        metrics = classification_metrics(scored["label"], prediction)
        rows.append(
            {
                "model": name,
                "accuracy": metrics["accuracy"],
                "precision": metrics["precision"],
                "recall": metrics["recall"],
                "f1": metrics["f1"],
                "true_positives": metrics["true_positive"],
                "false_positives": metrics["false_positive"],
                "true_negatives": metrics["true_negative"],
                "false_negatives": metrics["false_negative"],
                "support": metrics["support"],
                "positive_support": metrics["positive_support"],
                "negative_support": metrics["negative_support"],
                "decision_rule": (
                    "Saved pipeline predict(), equivalent to probability >= 0.50."
                    if name != "Rule-based baseline"
                    else (
                        "Flag the profile when any of has_full_admin, has_public_principal, "
                        "has_passrole_wildcard, or uses_notaction equals 1. "
                        "No rule was added or tuned on this test partition."
                    )
                ),
            }
        )
    return pd.DataFrame(rows)


def tag_counts(frame: pd.DataFrame) -> dict[str, int]:
    counts: dict[str, int] = {}
    for tags in frame["tags"]:
        for tag in set(tags):
            counts[tag] = counts.get(tag, 0) + 1
    return dict(sorted(counts.items(), key=lambda item: (-item[1], item[0])))


def investigation(scored: pd.DataFrame, bands: pd.DataFrame) -> dict:
    high = scored[scored["risk_level"].isin(["High", "Critical"])].copy()
    zero = scored[(scored["label"] == 1) & (scored["risk_score"] == 0)].copy()
    compliant = scored[scored["label"] == 0]
    heavy = ["has_full_admin", "has_public_principal", "has_passrole_wildcard"]
    high_factors = []
    for _, row in high.iterrows():
        high_factors.append(sorted(item["factor"] for item in explain_risk_factors(row)))
    model_min = {}
    for name in MODEL_NAMES:
        slug = SLUG[name]
        model_min[name] = {
            "minimum_score_on_high_or_critical": float(high[f"score_{slug}"].min()),
            "maximum_score_on_high_or_critical": float(high[f"score_{slug}"].max()),
            "predicted_positive": int(high[f"pred_{slug}"].sum()),
            "false_negatives_in_high_or_critical": int(
                ((high["label"] == 1) & (high[f"pred_{slug}"] == 0)).sum()
            ),
        }
    rule_on_high = int(high["pred_rule"].sum())
    encryption = scored[scored["tags"].map(lambda tags: "missing_encryption" in tags)]
    privileged_mfa = scored[scored["tags"].map(lambda tags: "no_mfa_on_privileged" in tags)]
    model_features = list(feature_columns())
    risk_columns = [
        "has_full_admin",
        "has_public_principal",
        "has_passrole_wildcard",
        "priv_esc_action_count",
        "has_wildcard_resource",
        "has_wildcard_action",
        "mfa_enabled",
        "is_prod",
    ]
    unscored_model_inputs = [column for column in model_features if column not in risk_columns and column != "environment"]
    compliant_wildcard = compliant[
        ((compliant["has_wildcard_action"] == 1) | (compliant["has_wildcard_resource"] == 1))
        & (compliant["num_deny"] > 0)
        & (compliant["has_full_admin"] == 0)
    ]
    low_medium_fn = {}
    for name in MODEL_NAMES:
        slug = SLUG[name]
        missed = scored[
            (scored["label"] == 1)
            & (scored[f"pred_{slug}"] == 0)
            & (scored["risk_level"].isin(["Low", "Medium"]))
        ]
        low_medium_fn[name] = {
            "count": int(len(missed)),
            "risk_zero": int((missed["risk_score"] == 0).sum()),
            "tags": tag_counts(missed),
        }
    return {
        "held_out_profiles": int(len(scored)),
        "held_out_misconfigured": int((scored["label"] == 1).sum()),
        "held_out_compliant": int((scored["label"] == 0).sum()),
        "default_threshold": DEFAULT_THRESHOLD,
        "weight_sum_before_cap": 130,
        "cap": 100,
        "profiles_at_cap": int((scored["risk_score"] == 100).sum()),
        "profiles_whose_raw_sum_exceeds_cap": int((scored["risk_score_before_cap"] > 100).sum()),
        "band_counts": {
            level: int((scored["risk_level"] == level).sum()) for level in LEVEL_ORDER
        },
        "high_and_critical": {
            "profiles": int(len(high)),
            "actual_misconfigured": int((high["label"] == 1).sum()),
            "actual_compliant": int((high["label"] == 0).sum()),
            "score_min": float(high["risk_score"].min()),
            "score_max": float(high["risk_score"].max()),
            "factor_combinations": sorted({tuple(factors) for factors in high_factors}),
            "heavy_flag_present": int(
                high[heavy + ["priv_esc_action_count"]].assign(
                    heavy=(
                        (high["has_full_admin"] == 1)
                        | (high["has_public_principal"] == 1)
                        | (high["has_passrole_wildcard"] == 1)
                        | (high["priv_esc_action_count"] > 0)
                    )
                )["heavy"].sum()
            ),
            "full_admin": int((high["has_full_admin"] == 1).sum()),
            "public_principal": int((high["has_public_principal"] == 1).sum()),
            "passrole": int((high["has_passrole_wildcard"] == 1).sum()),
            "privilege_escalation": int((high["priv_esc_action_count"] > 0).sum()),
            "wildcard_action": int((high["has_wildcard_action"] == 1).sum()),
            "wildcard_resource": int((high["has_wildcard_resource"] == 1).sum()),
            "mfa_disabled": int((high["mfa_enabled"] == 0).sum()),
            "production": int((high["is_prod"] == 1).sum()),
            "rule_baseline_flagged": rule_on_high,
            "models": model_min,
            "tags": tag_counts(high),
        },
        "compliant_score_max": float(compliant["risk_score"].max()),
        "compliant_at_or_above_40": int((compliant["risk_score"] >= 40).sum()),
        "compliant_with_deny_and_wildcard_flag": int(len(compliant_wildcard)),
        "compliant_wildcard_score_max": float(compliant_wildcard["risk_score"].max()) if len(compliant_wildcard) else None,
        "zero_score_misconfigured": {
            "count": int(len(zero)),
            "tags": tag_counts(zero),
            "mfa_enabled": int((zero["mfa_enabled"] == 1).sum()) if len(zero) else 0,
            "is_prod": int((zero["is_prod"] == 1).sum()) if len(zero) else 0,
            "has_encryption_condition": int((zero["has_encryption_condition"] == 1).sum()) if len(zero) else 0,
            "has_mfa_condition": int((zero["has_mfa_condition"] == 1).sum()) if len(zero) else 0,
            "detected_by_model": {
                name: int(zero[f"pred_{SLUG[name]}"].sum()) if len(zero) else 0 for name in MODEL_NAMES
            },
            "detected_by_rule": int(zero["pred_rule"].sum()) if len(zero) else 0,
        },
        "missing_encryption_tag": {
            "held_out_profiles": int(len(encryption)),
            "misconfigured": int((encryption["label"] == 1).sum()),
            "risk_score_min": float(encryption["risk_score"].min()) if len(encryption) else None,
            "risk_score_max": float(encryption["risk_score"].max()) if len(encryption) else None,
            "risk_score_zero": int((encryption["risk_score"] == 0).sum()) if len(encryption) else 0,
            "has_encryption_condition_still_one": int((encryption["has_encryption_condition"] == 1).sum()) if len(encryption) else 0,
            "band_counts": {level: int((encryption["risk_level"] == level).sum()) for level in LEVEL_ORDER} if len(encryption) else {},
            "false_negatives": {
                name: int(((encryption["label"] == 1) & (encryption[f"pred_{SLUG[name]}"] == 0)).sum())
                for name in MODEL_NAMES
            },
        },
        "account_versus_statement_mfa": {
            "mfa_enabled_zero": int((scored["mfa_enabled"] == 0).sum()),
            "has_mfa_condition": int((scored["has_mfa_condition"] == 1).sum()),
            "mfa_disabled_but_statement_requires_mfa": int(
                ((scored["mfa_enabled"] == 0) & (scored["has_mfa_condition"] == 1)).sum()
            ),
            "mfa_enabled_but_no_statement_condition": int(
                ((scored["mfa_enabled"] == 1) & (scored["has_mfa_condition"] == 0)).sum()
            ),
            "no_mfa_on_privileged_tag": int(len(privileged_mfa)),
            "tag_with_account_mfa_still_enabled": int((privileged_mfa["mfa_enabled"] == 1).sum()) if len(privileged_mfa) else 0,
            "tag_with_statement_mfa_condition": int((privileged_mfa["has_mfa_condition"] == 1).sum()) if len(privileged_mfa) else 0,
            "tag_risk_score_zero": int((privileged_mfa["risk_score"] == 0).sum()) if len(privileged_mfa) else 0,
        },
        "low_medium_false_negatives": low_medium_fn,
        "model_input_columns": model_features,
        "risk_input_columns": risk_columns,
        "model_inputs_not_in_the_risk_score": unscored_model_inputs,
        "risk_weight_constants_match_engine": [item[1] for item in RISK_WEIGHTS] == [30, 25, 20, 10, 10],
        "detection_rates": bands[
            ["risk_level", "model", "actual_misconfigured", "true_positives", "false_negatives", "detection_rate"]
        ].to_dict(orient="records"),
    }


def draw_band_composition(bands: pd.DataFrame) -> None:
    base = bands[bands["model"] == MODEL_NAMES[0]].set_index("risk_level").loc[list(LEVEL_ORDER)]
    figure, axis = plt.subplots(figsize=(8.4, 5.2))
    x = np.arange(len(LEVEL_ORDER))
    compliant = base["actual_compliant"].to_numpy()
    misconfigured = base["actual_misconfigured"].to_numpy()
    axis.bar(x, compliant, width=0.62, color="#94A3B8")
    axis.bar(
        x,
        misconfigured,
        width=0.62,
        bottom=compliant,
        color=[LEVEL_COLOURS[level] for level in LEVEL_ORDER],
    )
    from matplotlib.patches import Patch

    axis.legend(
        handles=[
            Patch(facecolor="#94A3B8", label="Actual compliant"),
            Patch(facecolor=LEVEL_COLOURS["Low"], label="Misconfigured, Low"),
            Patch(facecolor=LEVEL_COLOURS["Medium"], label="Misconfigured, Medium"),
            Patch(facecolor=LEVEL_COLOURS["High"], label="Misconfigured, High"),
            Patch(facecolor=LEVEL_COLOURS["Critical"], label="Misconfigured, Critical"),
        ],
        frameon=False,
        loc="upper right",
        fontsize=8,
    )
    for index, level in enumerate(LEVEL_ORDER):
        total = int(base.loc[level, "total_profiles"])
        found = int(base.loc[level, "actual_misconfigured"])
        percent = 100.0 * found / total
        axis.text(index, total + 1.5, f"{found} of {total}\n({percent:.1f}%)", ha="center", va="bottom", fontsize=9)
    axis.set_xticks(x, LEVEL_ORDER)
    axis.set_ylabel("Held-out profiles")
    axis.set_xlabel("Heuristic risk band")
    axis.set_ylim(0, 118)
    axis.set_title("Actual misconfigurations by heuristic risk band")
    figure.text(
        0.01,
        -0.02,
        "Denominator for each percentage: profiles in that band. The 200 held-out profiles contain 60 misconfigured and 140 compliant profiles. "
        "Band colours mark the misconfigured portion. A high percentage is a property of this synthetic split, not a validation of the band.",
        fontsize=8,
        color="#334155",
    )
    save_figure(figure, "fig01_misconfigurations_by_risk_band.png")


def draw_false_negatives(bands: pd.DataFrame) -> None:
    figure, axis = plt.subplots(figsize=(8.8, 5.2))
    x = np.arange(len(LEVEL_ORDER))
    width = 0.18
    for offset, name in enumerate(MODEL_NAMES):
        subset = bands[bands["model"] == name].set_index("risk_level").loc[list(LEVEL_ORDER)]
        positions = x + (offset - 1.5) * width
        values = subset["false_negatives"].to_numpy()
        axis.bar(positions, values, width=width, color=MODEL_COLOURS[name], label=name)
        for position, value in zip(positions, values):
            axis.text(position, value + 0.15, str(int(value)), ha="center", va="bottom", fontsize=8)
    axis.set_xticks(x, ["Low\n13 misconfigured", "Medium\n21 misconfigured", "High\n22 misconfigured", "Critical\n4 misconfigured"])
    axis.set_ylabel("False negatives (count)")
    axis.set_xlabel("Heuristic risk band")
    axis.set_ylim(0, 9)
    axis.set_title("False negatives by risk band and model")
    axis.legend(frameon=False, ncol=2, loc="upper right")
    figure.text(
        0.01,
        -0.03,
        "A false negative is a held-out profile with label 1 and prediction 0 at the default 0.50 threshold. "
        "The counts under each band are the actual misconfigured profiles in that band, which are the detection-rate denominators.",
        fontsize=8,
        color="#334155",
    )
    save_figure(figure, "fig02_false_negatives_by_risk_band.png")


def _ranking_panel(axis, ranking: pd.DataFrame, method: str, value_column: str, title: str, ylabel: str) -> None:
    subset = ranking[ranking["ranking_method"] == method].copy()
    if method == "heuristic_risk_score":
        names = ["Heuristic risk score"]
    else:
        names = list(MODEL_NAMES)
    x = np.arange(len(KS))
    width = 0.15 if len(names) > 1 else 0.42
    for offset, name in enumerate(names):
        positions = x + (offset - (len(names) - 1) / 2) * width
        values = []
        for k in KS:
            row = subset[(subset["model"] == name) & (subset["k"] == k)].iloc[0]
            values.append(float(row[value_column]) if bool(row["precision_defined"]) else np.nan)
        axis.bar(positions, values, width=width * 0.92, color=MODEL_COLOURS[name], label=name)
        for position, value in zip(positions, values):
            if np.isnan(value):
                axis.text(position, 0.04, "n/d", ha="center", va="bottom", fontsize=8, color="#64748B")
            elif value < 0.995:
                axis.text(position, value + 0.03, f"{value:.2f}", ha="center", va="bottom", fontsize=8)
    axis.set_xticks(x, [f"K={k}" for k in KS])
    axis.set_ylim(0, 1.18)
    axis.set_title(title)
    axis.set_ylabel(ylabel)


def draw_precision(ranking: pd.DataFrame) -> None:
    figure, axes = plt.subplots(1, 2, figsize=(11.4, 5.4), sharey=True)
    _ranking_panel(
        axes[0],
        ranking,
        "model_misconfiguration_probability",
        "precision_at_k",
        "All 200 profiles, by model score",
        "Precision@K",
    )
    heuristic = ranking[ranking["ranking_method"] == "heuristic_risk_score"]
    width = 0.16
    x = np.arange(len(KS))
    heuristic_precision = [float(heuristic[heuristic["k"] == k]["precision_at_k"].iloc[0]) for k in KS]
    axes[0].plot(
        x,
        heuristic_precision,
        color=MODEL_COLOURS["Heuristic risk score"],
        marker="o",
        linewidth=1.6,
        label="Heuristic risk score",
    )
    for position, value in zip(x, heuristic_precision):
        if value < 0.995:
            axes[0].annotate(
                f"{value:.2f}",
                (position, value),
                textcoords="offset points",
                xytext=(12, -4),
                fontsize=8,
                color="#334155",
            )
    axes[0].legend(frameon=False, fontsize=8, ncol=3, loc="lower center", bbox_to_anchor=(0.5, 1.14))
    _ranking_panel(
        axes[1],
        ranking,
        "predicted_positives_ranked_by_heuristic",
        "precision_at_k",
        "Predicted misconfigurations, by heuristic score",
        "Precision@K",
    )
    axes[1].legend(frameon=False, fontsize=8, ncol=2, loc="lower center", bbox_to_anchor=(0.5, 1.14))
    figure.suptitle("Precision@K on the held-out partition", fontsize=14, fontweight="bold", y=1.22)
    figure.text(
        0.01,
        -0.04,
        "Precision@K = generator-positive profiles in the first K divided by K. Recall uses the same hits divided by 60. "
        "n/d means the predicted-positive queue is shorter than K, so the metric is undefined. "
        "Logistic Regression flags 49 profiles, so its K=50 result on the right is undefined. Ties use profile_id ascending.",
        fontsize=8,
        color="#334155",
    )
    save_figure(figure, "fig03_precision_at_k.png")


def draw_recall(ranking: pd.DataFrame) -> None:
    figure, axes = plt.subplots(1, 2, figsize=(11.4, 5.4), sharey=True)
    _ranking_panel(
        axes[0],
        ranking,
        "model_misconfiguration_probability",
        "recall_at_k",
        "All 200 profiles, by model score",
        "Recall@K",
    )
    heuristic = ranking[ranking["ranking_method"] == "heuristic_risk_score"]
    x = np.arange(len(KS))
    heuristic_recall = [float(heuristic[heuristic["k"] == k]["recall_at_k"].iloc[0]) for k in KS]
    axes[0].plot(
        x,
        heuristic_recall,
        color=MODEL_COLOURS["Heuristic risk score"],
        marker="o",
        linewidth=1.6,
        label="Heuristic risk score",
    )
    for position, value in zip(x, heuristic_recall):
        if value < 0.45:
            continue
        axes[0].annotate(
            f"{value:.2f}",
            (position, value),
            textcoords="offset points",
            xytext=(12, -4),
            fontsize=8,
            color="#334155",
        )
    axes[0].legend(frameon=False, fontsize=8, ncol=3, loc="lower center", bbox_to_anchor=(0.5, 1.14))
    _ranking_panel(
        axes[1],
        ranking,
        "predicted_positives_ranked_by_heuristic",
        "recall_at_k",
        "Predicted misconfigurations, by heuristic score",
        "Recall@K",
    )
    axes[1].legend(frameon=False, fontsize=8, ncol=2, loc="lower center", bbox_to_anchor=(0.5, 1.14))
    figure.suptitle("Recall@K on the held-out partition", fontsize=14, fontweight="bold", y=1.22)
    figure.text(
        0.01,
        -0.04,
        "Recall@K divides the same top-K hits by 60, the number of misconfigured profiles in the held-out set. "
        "It does not divide by the number of profiles in the queue. n/d means the queue is shorter than K. "
        "A recall of 0.17 at K=10 is 10 of 60, which is the maximum recall possible at that K.",
        fontsize=8,
        color="#334155",
    )
    save_figure(figure, "fig04_recall_at_k.png")


def draw_baseline(baseline: pd.DataFrame) -> None:
    metrics = ["accuracy", "precision", "recall", "f1"]
    labels = ["Accuracy", "Precision", "Recall", "F1-score"]
    figure, axis = plt.subplots(figsize=(9.2, 5.4))
    x = np.arange(len(metrics))
    names = list(baseline["model"])
    width = 0.15
    for offset, name in enumerate(names):
        row = baseline[baseline["model"] == name].iloc[0]
        positions = x + (offset - (len(names) - 1) / 2) * width
        values = [float(row[metric]) for metric in metrics]
        axis.bar(positions, values, width=width * 0.92, color=MODEL_COLOURS[name], label=name)
    axis.set_xticks(x, labels)
    axis.set_ylim(0, 1.22)
    axis.set_ylabel("Score on 200 held-out profiles")
    axis.set_title("Rule-based baseline and the four saved models")
    axis.legend(frameon=False, ncol=3, fontsize=8, loc="upper right")
    figure.text(
        0.01,
        -0.03,
        "Positive class: misconfigured (60 profiles). Negative class: compliant (140 profiles). "
        "Learned models use the saved predict() rule at 0.50. The baseline flags a profile if any of four existing flags is present. "
        "No baseline rule was added or adjusted on this test set.",
        fontsize=8,
        color="#334155",
    )
    save_figure(figure, "fig05_rule_baseline_versus_ml.png")


def draw_weights() -> None:
    weights = [row for row in WEIGHT_ROWS if row["record_type"] == "weight"]
    figure, axis = plt.subplots(figsize=(8.6, 5.2))
    labels = [row["factor"] for row in weights][::-1]
    values = [row["weight"] for row in weights][::-1]
    colours = ["#0369A1"] * len(values)
    axis.barh(labels, values, color=colours, height=0.62)
    for index, value in enumerate(values):
        axis.text(value + 0.4, index, str(value), va="center", fontsize=10)
    axis.set_xlim(0, 40)
    axis.set_xlabel("Points added to the heuristic score")
    axis.set_title("Risk-factor weights")
    figure.text(
        0.01,
        -0.04,
        "These are the eight notebook weights. They sum to 130 and the recorded score is capped at 100. "
        "Privilege escalation adds 20 once, however many matching actions are present. "
        "The values are illustrative. They were not fitted to incident outcomes.",
        fontsize=8,
        color="#334155",
    )
    save_figure(figure, "fig06_risk_factor_weights.png")


def main() -> None:
    configure_matplotlib()
    scored = score_held_out()
    bands = band_analysis(scored)
    ranking = ranking_table(scored)
    verify_against_prior(bands, ranking)
    baseline = baseline_table(scored)
    facts = investigation(scored, bands)
    weights = pd.DataFrame(WEIGHT_ROWS)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    bands.to_csv(OUT_DIR / "risk_band_analysis.csv", index=False)
    ranking.to_csv(OUT_DIR / "ranking_strategy_comparison.csv", index=False)
    baseline.to_csv(OUT_DIR / "rule_based_baseline_comparison.csv", index=False)
    weights.to_csv(OUT_DIR / "risk_scoring_weights.csv", index=False)
    (OUT_DIR / "evaluation_facts.json").write_text(json.dumps(facts, indent=2, default=str), encoding="utf-8")

    draw_band_composition(bands)
    draw_false_negatives(bands)
    draw_precision(ranking)
    draw_recall(ranking)
    draw_baseline(baseline)
    draw_weights()

    print(json.dumps({"baseline": baseline.to_dict(orient="records"), "facts": facts}, indent=2, default=str))


if __name__ == "__main__":
    main()
