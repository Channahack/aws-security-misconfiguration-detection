"""Filter saved findings without pooling their accuracy."""

from __future__ import annotations

import streamlit as st

from src.dashboard_ui import cached_findings, export_frame, page_intro
from src.research_dashboard import filter_findings

page_intro(
    "Experimental findings",
    "Each row keeps its evidence class and a source-qualified identifier. "
    "EXP-EC2-A names both a fixture and a live run; those rows stay distinct. "
    "Filters do not produce a combined accuracy. IAM live rows are a historical controlled observation and have no exported risk score.",
)

findings = cached_findings()
columns = st.columns(4)
service = columns[0].selectbox("Service", ["All", *sorted(findings["service"].unique())])
evidence = columns[1].selectbox("Evidence cohort", ["All", *sorted(findings["evidence_class"].unique())])
experiment = columns[2].selectbox("Experiment", ["All", *sorted(findings["experiment"].unique())])
status = columns[3].selectbox("Actual status", ["All", "PASS", "FAIL", "UNKNOWN", "ERROR", "NOT_APPLICABLE"])
columns = st.columns(4)
expected = columns[0].selectbox("Expected status", ["All", *sorted(value for value in findings["expected_status"].unique() if value)])
inclusion = columns[1].selectbox("Assessment inclusion", ["All", "binary", "excluded"])
finding_class = columns[2].selectbox("Finding class", ["All", *sorted(value for value in findings["finding_class"].unique() if value)])
rule_id = columns[3].selectbox("Rule", ["All", *sorted(findings["rule_id"].unique())])
severity = st.selectbox("Severity", ["All", *sorted(findings["priority_band"].unique())])
selected = filter_findings(
    findings,
    service=service,
    evidence=evidence,
    experiment=experiment,
    status=status,
    expected=expected,
    inclusion=inclusion,
    finding_class=finding_class,
    severity=severity,
    rule_id=rule_id,
)
st.caption(f"{len(selected)} saved rows. This count is not a detection rate.")
export_frame(selected, "filtered_experimental_findings.csv")
if selected.empty:
    st.stop()
visible = [
    "source_id",
    "evidence_class",
    "service",
    "experiment",
    "rule_id",
    "expected_status",
    "assessment_status",
    "assessment_inclusion",
    "finding_class",
    "priority_band",
    "priority_score",
    "observation_timestamp",
    "evidence_source",
]
st.dataframe(selected[visible], hide_index=True, width="stretch")
source_id = st.selectbox("Inspect finding", selected["source_id"].tolist())
row = selected[selected["source_id"] == source_id].iloc[0]
score_label = row["priority_score"] or ("not exported" if row["service"] == "IAM" and row["evidence_class"] == "live_aws" else "not scored")
st.markdown(f"**Expected:** {row['expected_status'] or 'not recorded'} · **Actual:** {row['assessment_status']} · **Class:** {row['finding_class'] or 'none'} · **Score:** {score_label}")
st.markdown(f"**Configuration:** {row['configuration_evidence']}")
st.markdown(f"**Provenance:** `{row['evidence_source']}`")
if row["exclusion_reason"]:
    st.caption(row["exclusion_reason"])
if row["assessment_status"] == "NOT_APPLICABLE":
    st.error("NOT_APPLICABLE means the rule did not apply to this configuration. It is excluded from the binary matrix and is not a pass, a fail, or a score of zero.")
elif row["assessment_status"] in {"UNKNOWN", "ERROR"}:
    st.error("UNKNOWN and ERROR are excluded from binary accuracy. They are not passes.")
