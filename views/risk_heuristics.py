"""Separate views of the two research risk heuristics."""

from __future__ import annotations

import streamlit as st

from src.dashboard_ui import cached_findings, page_intro, show_metrics, show_saved_figure
from src.research_dashboard import (
    CLASS_SCORE_CAPS,
    COMBINED_V2,
    iam_bands,
    iam_held_out_bands,
    iam_weight_rows,
    multiservice_bands,
    multiservice_weight_rows,
    risk_comparison,
    risk_evidence,
)

page_intro(
    "Risk prioritisation",
    "The notebook heuristic and the multi-service heuristic are separate research proposals. "
    "Their scores are not ranked against each other and neither scale has external severity calibration.",
)

choice = st.radio("Heuristic", ["IAM notebook heuristic", "Multi-service heuristic"], horizontal=True)
if choice.startswith("IAM"):
    st.caption("Source: src/risk_engine.py and the saved held-out band table. Cap 100. Bands Low 0–19, Medium 20–39, High 40–69, Critical 70–100.")
    st.dataframe(iam_weight_rows(), hide_index=True, width="stretch")
    st.subheader("Held-out band distribution")
    bands = iam_held_out_bands().set_index("risk_level").reindex(["Low", "Medium", "High", "Critical"])
    st.bar_chart(bands, width="stretch")
    st.dataframe(risk_comparison()[risk_comparison()["scale"] == "IAM notebook heuristic"], hide_index=True, width="stretch")
    st.markdown(
        "Remediation follows the factor that contributed: replace wildcards with named actions and resources, "
        "remove a public principal, and require MFA where the factor is present. The score is not a probability."
    )
else:
    st.caption("Source: src/aws_security/risk_prioritisation.py. A control-gap cap is 49, a contextual cap is 24, a permission-indicator cap is 74, and a misconfiguration cap is 100.")
    st.dataframe(multiservice_bands(), hide_index=True, width="stretch")
    st.dataframe(multiservice_weight_rows(), hide_index=True, width="stretch")
    findings = cached_findings()
    scored = findings[(findings["assessment_status"] == "FAIL") & (findings["priority_score"] != "")]
    st.subheader("Saved scored findings")
    st.caption("Grouped by evidence class. The table is not a cross-scale ranking.")
    st.dataframe(
        scored[["evidence_class", "service", "experiment", "rule_id", "finding_class", "priority_score", "priority_band", "evidence_source"]],
        hide_index=True,
        width="stretch",
    )
    st.markdown("Caps: " + ", ".join(f"{name} {value}" for name, value in CLASS_SCORE_CAPS.items()) + ".")
    st.markdown("Remediation is the text stored with each rule in the catalogue. A score does not demonstrate that a weakness was exploited.")
    st.subheader("Version 2 risk evidence")
    st.caption("IAM-001, IAM-002 and IAM-003 scores below are offline FAIL fixtures. The live IAM result exported no risk-findings array and no FAIL, so it is not given a score of zero. EC2-002 remains 30 Medium on this scale.")
    evidence = risk_evidence()
    show_metrics(evidence[evidence["scale"] == "Multi-service heuristic"], ["item", "value", "evidence"])
    live_iam = evidence[evidence["item"] == "IAM live FAIL findings"]
    if live_iam.empty:
        st.error("The version 2 risk table does not record the absent live IAM finding. Integration stopped rather than inventing a score.")
    else:
        st.info(f"IAM live risk evidence: {live_iam.iloc[0]['value']}. {live_iam.iloc[0]['evidence']}")
    show_saved_figure(COMBINED_V2 / "figures" / "fig_v2_rule_risk.png", "Multi-service heuristic scores from saved findings. The notebook scale is not on this chart.")
