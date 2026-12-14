"""Interactive catalogue of the 15 implemented rules."""

from __future__ import annotations

import streamlit as st

from src.dashboard_ui import cached_rules, page_intro

page_intro(
    "Rule catalogue",
    "The 15 checks implemented in the rule engine. Current coverage notes come from Combined Evaluation V2. "
    "A version 1 note that IAM had no live evaluation is retained only as a description of that earlier stage.",
)

rules = cached_rules()
services = st.multiselect("Service", sorted(rules["service"].unique()), placeholder="All services")
classes = st.multiselect("Finding class", sorted(rules["finding_class"].unique()), placeholder="All finding classes")
identifiers = st.multiselect("Rule", rules["rule_id"].tolist(), placeholder="All rules")
selected = rules
if services:
    selected = selected[selected["service"].isin(services)]
if classes:
    selected = selected[selected["finding_class"].isin(classes)]
if identifiers:
    selected = selected[selected["rule_id"].isin(identifiers)]
if selected.empty:
    st.info("No rule matches the current filters.")
    st.stop()
st.dataframe(
    selected[["rule_id", "service", "title", "finding_class", "live_aws_evaluated", "offline_fixture_evaluated"]],
    hide_index=True,
    width="stretch",
)
rule_id = st.selectbox("Inspect rule", selected["rule_id"].tolist())
row = selected[selected["rule_id"] == rule_id].iloc[0]
st.subheader(row["title"])
st.markdown(f"**Required permissions:** {row['required_permissions']}")
st.markdown(f"**Configuration condition:** {row['condition']}")
st.markdown(f"**Risk scoring logic:** {row['risk_logic']}")
st.markdown(f"**Remediation:** {row['remediation']}")
st.markdown(f"**Limitations:** {row['limitations']}")
st.caption(row["evidence_note"])
