"""Score one synthetic profile, or a CSV that matches the training schema."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd
import streamlit as st

from src.assessment import assess_profiles
from src.data_loader import (
    all_profiles_with_partition,
    feature_columns,
    load_policy_index,
    parse_vulnerabilities,
    training_partition,
)
from src.evaluation import score_labelled_frame
from src.explanations import FEATURE_GUIDE, prediction_narrative
from src.risk_engine import explain_risk_factors, remediation_lines, risk_level
from src.ui import choose_model, decision_threshold, page_header, selected_model
from src.validation import csv_export, validate_upload

page_header(
    "IAM assessment console",
    "Score one synthetic profile, or a CSV of the same flattened features. No AWS account is contacted and no credentials are requested.",
)
st.info(
    "This page assesses flattened feature columns. It does not scan a live AWS account, "
    "and the model decision is not produced by reading the raw policy JSON. "
    "The JSON, when shown, is the stored synthetic document for inspection.",
    icon=":material/policy:",
)

st.markdown("##### Model used for this scan")
choose_model("scanner")
model_name = selected_model()
threshold = decision_threshold()
st.caption(
    f"Scores at or above {threshold:.2f} are flagged. "
    "The score is the model's predict_proba output for the misconfigured class. "
    "It has not been calibrated to real-world frequencies."
)

catalogue, upload = st.tabs(["Existing synthetic profile", "Batch CSV assessment"])

with catalogue:
    profiles = all_profiles_with_partition().sort_values(["partition", "profile_id"])
    query = st.text_input("Search profile ID or entity name", placeholder="Paste part of an ID or name")
    filtered = profiles
    if query.strip():
        needle = query.strip().lower()
        filtered = profiles[
            profiles["profile_id"].str.lower().str.contains(needle, na=False, regex=False)
            | profiles["entity_name"].str.lower().str.contains(needle, na=False, regex=False)
        ]
    if filtered.empty:
        st.warning("No synthetic profile matches that search.")
    else:
        labels = [
            f"{row.profile_id} · {row.entity_name} · {row.partition.replace('_', ' ')}"
            for row in filtered.itertuples(index=False)
        ]
        choice = st.selectbox("Profile", labels)
        chosen_id = choice.split(" · ", 1)[0]
        row = profiles.loc[profiles["profile_id"] == chosen_id].iloc[0]
        assessed = assess_profiles(profiles.loc[profiles["profile_id"] == chosen_id], model_name, threshold).iloc[0]

        if row["partition"] == "training":
            st.warning(
                "This profile is in the training partition. A correct call here shows memory of training data. "
                "It is not evidence of generalisation. The synthetic label below was created by the dataset generator."
            )
        else:
            st.info(
                "This profile is in the held-out test partition. The synthetic label is shown for research comparison. "
                "A live review would not have that label."
            )

        st.markdown("##### Profile identity")
        identity = st.columns(4, gap="small")
        identity[0].metric("Entity", str(row["entity_name"]), border=True, height="stretch")
        identity[1].metric("Entity type", str(row["entity_type"]), border=True, height="stretch")
        identity[2].metric("Environment", str(row["environment"]), border=True, height="stretch")
        identity[3].metric("Partition", str(row["partition"]).replace("_", " "), border=True, height="stretch")
        st.caption(f"Profile ID {row['profile_id']}")

        st.markdown("##### Assessment result")
        top = st.columns(4, gap="small")
        top[0].metric("Prediction", assessed["prediction_label"], border=True, height="stretch")
        top[1].metric(
            "Misconfiguration score",
            f"{assessed['misconfiguration_score']:.3f}",
            border=True,
            height="stretch",
            help="Uncalibrated model output. Not a verified confidence or an incident probability.",
        )
        top[2].metric(
            "Heuristic risk score",
            f"{assessed['risk_score']:.0f} / 100",
            border=True,
            height="stretch",
            help="Notebook heuristic after the cap of 100. Separate from the model score.",
        )
        top[3].metric("Heuristic risk level", assessed["risk_level"], border=True, height="stretch")
        st.write(
            prediction_narrative(
                int(assessed["prediction"]),
                float(assessed["misconfiguration_score"]),
                threshold,
            )
        )
        st.caption(
            f"Synthetic generator label: {assessed['synthetic_label']}. "
            "That label was not an input to the model."
        )

        st.markdown("### Observed security indicators")
        feature_rows = []
        for column in feature_columns():
            value = row[column]
            feature_rows.append(
                {
                    "Feature": column,
                    "Value": "" if pd.isna(value) else str(value),
                    "What it means": FEATURE_GUIDE.get(column, ""),
                }
            )
        st.dataframe(pd.DataFrame(feature_rows), width="stretch", hide_index=True)

        st.markdown("### Triggered risk factors")
        factors = explain_risk_factors(row)
        if not factors:
            st.write("None of the weighted factors are present, so the illustrative score is 0 (Low).")
        else:
            st.dataframe(pd.DataFrame(factors)[["factor", "points", "detail"]], width="stretch", hide_index=True)
        st.caption(
            f"The points sum to {assessed['risk_score']:.0f} after the cap at 100. "
            f"The level {risk_level(assessed['risk_score'])} uses the notebook bands: "
            "Low 0–19, Medium 20–39, High 40–69, Critical 70–100. "
            "This is not a validated AWS severity rating, and it is not the model prediction."
        )

        st.markdown("### Recommended remediation")
        tags = parse_vulnerabilities(row.get("vulnerabilities"))
        for line in remediation_lines(row, tags):
            st.markdown(f"- {line}")
        if tags:
            st.caption(
                "Lines that start with 'Generator annotation' come from the synthetic vulnerability tags, "
                "which a real inference call would not receive."
            )

        st.markdown("### Original policy JSON")
        policy = load_policy_index().get(str(row["profile_id"]))
        if not isinstance(policy, dict):
            st.info("The original IAM JSON policy is not available for this profile.")
        else:
            st.caption("Stored synthetic policy. Account identifiers in this file are not live credentials.")
            with st.container(height=420, border=True):
                st.json(
                    {
                        "policy_name": policy.get("policy_name"),
                        "created_at": policy.get("created_at"),
                        "context": policy.get("context", {}),
                        "policy_document": policy.get("policy_document", {}),
                    }
                )

with upload:
    st.markdown(
        "Upload a CSV with the same feature columns the model was trained on. "
        "The file is read as a table. It is not executed, and pickle or joblib uploads are rejected."
    )
    uploaded = st.file_uploader("IAM feature CSV", type=["csv"], accept_multiple_files=False)
    if uploaded is None:
        st.caption("Choose a CSV to assess. Nothing is uploaded until you do.")
    else:
        result = validate_upload(uploaded.name, uploaded.getvalue())
        for warning in result.warnings:
            st.warning(warning)
        if not result.ok:
            for error in result.errors:
                st.error(error)
        else:
            batch = assess_profiles(result.frame, model_name, threshold)
            train_ids = set(training_partition()["profile_id"])
            overlap = 0
            if "profile_id" in batch.columns:
                overlap = int(batch["profile_id"].isin(train_ids).sum())
            summary = st.columns(3, gap="small")
            summary[0].metric("Rows assessed", f"{len(batch):,}", border=True, height="stretch")
            summary[1].metric(
                "Predicted misconfigured",
                f"{int((batch['prediction'] == 1).sum()):,}",
                border=True,
                height="stretch",
                help="Model predictions in this file. Not a ground-truth count.",
            )
            summary[2].metric(
                "High and Critical findings",
                f"{int(batch['risk_level'].isin(['High', 'Critical']).sum()):,}",
                border=True,
                height="stretch",
                help="Heuristic risk band, not the model decision.",
            )
            if overlap:
                st.warning(
                    f"{overlap} uploaded profile ID(s) also appear in the training partition. "
                    "Do not treat accuracy on those rows as a benchmark."
                )
            if "label" in batch.columns:
                metrics = score_labelled_frame(batch, model_name, threshold)
                st.markdown("**Metrics for this file only.** They are not the dissertation benchmark.")
                metric_cols = st.columns(4, gap="small")
                metric_cols[0].metric("Accuracy", f"{metrics['accuracy']:.3f}", border=True, height="stretch")
                metric_cols[1].metric("Precision", f"{metrics['precision']:.3f}", border=True, height="stretch")
                metric_cols[2].metric("Recall", f"{metrics['recall']:.3f}", border=True, height="stretch")
                metric_cols[3].metric("F1-score", f"{metrics['f1']:.3f}", border=True, height="stretch")
            else:
                st.info("This file has no label column, so accuracy, precision, recall and F1 are not calculated.")

            view_columns = [
                column
                for column in (
                    "profile_id",
                    "entity_name",
                    "environment",
                    "prediction_label",
                    "misconfiguration_score",
                    "risk_score",
                    "risk_level",
                    "risk_factors",
                    "synthetic_label",
                )
                if column in batch.columns
            ]
            st.dataframe(batch[view_columns], width="stretch", hide_index=True)
            st.download_button(
                "Export this assessment",
                data=csv_export(batch[view_columns]),
                file_name="iam_batch_assessment.csv",
                mime="text/csv",
            )
