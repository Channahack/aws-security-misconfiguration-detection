"""Objective traceability from the approved proposal wording stored in the combined evaluation."""

from __future__ import annotations

import streamlit as st

from src.dashboard_ui import page_intro
from src.research_dashboard import ROOT, objective_traceability

page_intro(
    "Methodology and objective traceability",
    "The research question and the four objective sentences are the wording recorded from the approved proposal. "
    "All four remain partially achieved. Partial achievement is not converted into a completion percentage. "
    "No ethics approval document was found locally, and none is invented here.",
)

st.markdown("**Research question:** How effectively can an automated framework detect and prioritise security misconfigurations in AWS cloud environments?")
st.caption("Status of the question: partially demonstrated. Defined rates exist for named samples. They do not estimate effectiveness for AWS in general.")

table = objective_traceability()
st.dataframe(table, hide_index=True, width="stretch")
selected = st.selectbox("Objective", table["identifier"].tolist())
row = table[table["identifier"] == selected].iloc[0]
st.markdown(f"**Original objective:** {row['original_wording']}")
st.markdown(f"**Achievement classification:** {row['achievement']}")
st.markdown(f"**Experimental evidence:** {row['evidence']}")
st.markdown(f"**Unachieved scope:** {row['unachieved_scope']}")
st.caption("Source: OBJECTIVE_TRACEABILITY_V2.csv. The approved sentences are not rewritten to match the implementation.")

st.subheader("Architecture and method")
st.markdown(
    """
The system has three preserved paths. A synthetic IAM study trains and evaluates four models, then scores profiles with the notebook heuristic. A read-only collector can supply configuration to fifteen rules and the separate multi-service heuristic, but this dashboard does not call it. Offline fixtures exercise the same rules locally. The paths are not pooled.

Dataset: 1,000 synthetic profiles, 800 used for training and 200 held out (140 compliant and 60 misconfigured). Preprocessing is the saved pipeline's scaler and one-hot encoder. Random Forest was selected on training cross-validation F1.

Controlled experiments registered labels before the detector ran. Live approval flags remain false. Reproducibility instructions are in the combined evaluation guide. Regenerating that evaluation reads saved files and does not call AWS.
"""
)
limitations = ROOT / "research_results" / "combined_evaluation_v2" / "COMBINED_LIMITATIONS_V2.md"
if limitations.is_file():
    st.subheader("Research limitations")
    st.markdown(limitations.read_text(encoding="utf-8"))
else:
    st.error("The combined limitations file is missing. No limitation text was invented.")
