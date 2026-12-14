"""Show the original synthetic policy JSON beside features, labels and predictions."""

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
)
from src.explanations import FEATURE_GUIDE, prediction_narrative
from src.risk_engine import explain_risk_factors, remediation_lines
from src.schema import BINARY_FEATURES
from src.ui import decision_threshold, page_header, selected_model

page_header(
    "IAM policy explorer",
    "Read the original synthetic policy document. Generator labels and vulnerability tags are ground truth for this study. They are not model outputs, and they would not be available during a live review.",
)
st.caption(
    "This page displays the stored policy and the features already extracted from it. "
    "It does not add statement-level detection beyond those stored fields."
)

model_name = selected_model()
threshold = decision_threshold()
st.caption(f"Predictions on this page use {model_name} at threshold {threshold:.2f}. Change either control in the sidebar.")

profiles = all_profiles_with_partition().sort_values(["partition", "profile_id"])
policies = load_policy_index()
query = st.text_input("Search by profile ID or entity name")
filtered = profiles
if query.strip():
    needle = query.strip().lower()
    filtered = profiles[
        profiles["profile_id"].str.lower().str.contains(needle, na=False, regex=False)
        | profiles["entity_name"].str.lower().str.contains(needle, na=False, regex=False)
    ]
if filtered.empty:
    st.warning("No profile matches that search.")
    st.stop()

choice = st.selectbox(
    "Profile",
    [
        f"{row.profile_id} · {row.entity_name}"
        for row in filtered.itertuples(index=False)
    ],
)
profile_id = choice.split(" · ", 1)[0]
row = profiles.loc[profiles["profile_id"] == profile_id].iloc[0]
policy = policies.get(profile_id)
assessed = assess_profiles(profiles.loc[profiles["profile_id"] == profile_id], model_name, threshold).iloc[0]

if row["partition"] == "training":
    st.warning(
        "Training profile. The synthetic label was available when this model was fitted. "
        "Do not read a match between the label and the prediction as a test result."
    )
else:
    st.info("Held-out test profile. The label is shown only so the synthetic study can be checked.")

cards = st.columns(4, gap="small")
cards[0].metric(
    "Model prediction",
    assessed["prediction_label"],
    border=True,
    height="stretch",
    help="Selected model class. Not the generator label.",
)
cards[1].metric(
    "Synthetic label",
    assessed["synthetic_label"],
    border=True,
    height="stretch",
    help="Generator ground truth for this study. A live review would not have this label.",
)
cards[2].metric(
    "Misconfiguration score",
    f"{assessed['misconfiguration_score']:.3f}",
    border=True,
    height="stretch",
    help="Uncalibrated model output. Not an incident probability.",
)
cards[3].metric(
    "Heuristic risk",
    f"{assessed['risk_level']} · {assessed['risk_score']:.0f}",
    border=True,
    height="stretch",
    help="Notebook heuristic after the cap of 100. Separate from the model score.",
)
st.write(
    prediction_narrative(int(assessed["prediction"]), float(assessed["misconfiguration_score"]), threshold)
)
present = [column for column in BINARY_FEATURES if column in row.index and row[column] == 1]
st.markdown("##### Security indicators present")
if present:
    with st.container(horizontal=True, gap="small"):
        for column in present:
            st.badge(column, color="blue")
else:
    st.caption("None of the stored binary indicators equal 1 on this profile.")
st.caption("A badge records a stored feature value. It is not a new policy interpretation.")
if assessed["prediction_label"] == assessed["synthetic_label"]:
    st.caption("On this profile the model prediction matches the synthetic label.")
else:
    st.caption("On this profile the model prediction does not match the synthetic label.")

document_tab, feature_tab, annotation_tab = st.tabs(
    ["Policy JSON", "Extracted features", "Annotations, risk and remediation"]
)

with document_tab:
    if policy is None:
        st.error("This profile ID is in the CSV but has no JSON policy document.")
    else:
        st.caption(
            f"{policy.get('entity_name', row['entity_name'])} · "
            f"policy {policy.get('policy_name', 'n/a')} · "
            f"created {policy.get('created_at', 'n/a')}"
        )
        with st.container(height=520, border=True):
            st.json(
                {
                    "context": policy.get("context", {}),
                    "policy_document": policy.get("policy_document", {}),
                }
            )
        st.caption("Account identifiers in this file are synthetic. They are not live AWS credentials.")

with feature_tab:
    feature_rows = []
    for column in feature_columns():
        value = row[column]
        feature_rows.append(
            {
                "Feature": column,
                "Value": "" if pd.isna(value) else str(value),
                "Plain English": FEATURE_GUIDE.get(column, ""),
            }
        )
    st.dataframe(pd.DataFrame(feature_rows), width="stretch", hide_index=True)
    st.caption("These are the columns the saved pipeline receives. The raw JSON is not passed to the model.")

with annotation_tab:
    tags = parse_vulnerabilities(row.get("vulnerabilities"))
    st.markdown("**Generator vulnerability annotations**")
    if policy is not None and isinstance(policy.get("vulnerabilities"), list):
        tags = policy["vulnerabilities"] or tags
    if not tags:
        st.write("The generator recorded no vulnerability tags. The synthetic label is compliant.")
    else:
        st.write("The generator attached these tags when it built the policy. The model did not produce them.")
        for tag in tags:
            st.markdown(f"- `{tag}`")
    st.markdown("**Heuristic risk factors**")
    factors = explain_risk_factors(row)
    if factors:
        st.dataframe(pd.DataFrame(factors)[["factor", "points", "detail"]], width="stretch", hide_index=True)
    else:
        st.write("No weighted heuristic factor is present.")
    st.markdown("**Remediation in context**")
    for line in remediation_lines(row, tags):
        st.markdown(f"- {line}")
