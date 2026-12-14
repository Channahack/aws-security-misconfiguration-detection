"""Service assessment from saved evidence. Live and offline cohorts stay separate."""

from __future__ import annotations

import streamlit as st

from src.dashboard_ui import cached_findings, cached_rules, confusion_table, page_intro, show_metrics
from src.research_dashboard import cohort_confusion, iam_exclusion_counts, iam_model_comparison, live_service_metrics, offline_metrics

page_intro(
    "Multi-service security assessment",
    "Select a service to inspect implemented rules and the saved experimental rows. "
    "Live reads and offline fixtures are separate. UNKNOWN, ERROR and NOT_APPLICABLE are not shown as PASS.",
)

service = st.selectbox("AWS service", ["IAM", "S3", "EC2", "VPC", "CloudTrail"])
rules = cached_rules()
service_rules = rules[rules["service"] == service]
st.subheader("Implemented rules")
st.dataframe(
    service_rules[["rule_id", "title", "finding_class", "live_aws_evaluated", "offline_fixture_evaluated", "evidence_note", "limitations"]],
    hide_index=True,
    width="stretch",
)

findings = cached_findings()
subset = findings[findings["service"] == service]
live_metrics = live_service_metrics()
offline = offline_metrics()
service_live = live_metrics[live_metrics["service"] == service]
service_offline = offline[offline["service"] == service]

st.subheader("Saved cohort summary")
if not service_live.empty:
    st.markdown("**Live evaluation**")
    show_metrics(service_live, ["service", "assessments", "binary", "excluded", "tp", "tn", "fp", "fn", "accuracy", "precision", "recall", "f1", "specificity", "false_negative_rate", "coverage_percent", "independent_samples"])
else:
    st.info("No live service row was exported. This is not a measured result of zero.")
if not service_offline.empty and str(service_offline.iloc[0]["assessments"]) != "not applicable":
    st.markdown("**Offline evaluation**")
    show_metrics(service_offline, ["service", "fixtures", "assessments", "binary", "excluded", "tp", "tn", "fp", "fn"])
else:
    st.info("No separate offline cohort is recorded for this service. The missing cohort is not displayed as a zero-finding scan.")

for evidence, title in (("live_aws", "Live confusion matrix"), ("offline_fixture", "Offline confusion matrix")):
    cohort = subset[subset["evidence_class"] == evidence]
    st.markdown(f"**{title}**")
    if cohort.empty:
        st.info(f"No saved {evidence.replace('_', ' ')} assessments exist for {service}. Absence is not a successful empty scan.")
        continue
    counts = cohort_confusion(findings, evidence, service)
    undefined = []
    if counts["TP"] + counts["FN"] == 0:
        undefined.append("recall, precision, F1 and the false-negative rate are Undefined")
    if counts["TN"] + counts["FP"] == 0:
        undefined.append("specificity and the false-positive rate are Undefined")
    note = "; ".join(undefined) if undefined else "Both classes are present in the binary rows."
    confusion_table(counts, undefined_note=note)

if service == "IAM":
    st.subheader("IAM offline exclusion breakdown")
    st.caption("Source: iam_exclusion_reasons.csv. These rows are outside the binary matrix.")
    st.dataframe(iam_exclusion_counts(), hide_index=True, width="stretch")
    st.subheader("Separate machine-learning study")
    st.caption("These held-out figures are not IAM-001, IAM-002 or IAM-003, and they are not the live rule read.")
    models = iam_model_comparison()
    show_metrics(models, ["model", "selected_on_training_cv_f1", "highest_observed_held_out_f1", "held_out_accuracy", "held_out_precision", "held_out_recall", "held_out_f1"])

if subset.empty:
    st.info("No saved finding is available for this service.")
    st.stop()

experiment = st.selectbox("Experimental case", ["All", *sorted(subset["experiment"].unique())])
if experiment != "All":
    subset = subset[subset["experiment"] == experiment]
choice = st.selectbox("Finding", subset["source_id"].tolist() or ["No saved finding"])
if choice == "No saved finding" or subset.empty:
    st.info("No saved finding is available for this selection.")
    st.stop()
row = subset[subset["source_id"] == choice].iloc[0]
st.subheader(f"{row['rule_id']} · expected {row['expected_status'] or 'not recorded'} · actual {row['assessment_status']}")
spec = service_rules[service_rules["rule_id"] == row["rule_id"]].iloc[0]
columns = st.columns(3)
columns[0].metric("Finding class", row["finding_class"] or "none")
score = row["priority_score"] or "Not scored"
if row["evidence_class"] == "live_aws" and row["service"] == "IAM":
    score = "Not exported"
columns[1].metric("Risk band", row["priority_band"])
columns[2].metric("Risk score", score)
st.markdown(f"**Configuration evidence:** {row['configuration_evidence']}")
st.markdown(f"**Evidence source:** `{row['evidence_source']}`")
st.markdown(f"**Case:** {row['experiment']} · **Cohort:** {row['evidence_class']} · **Inclusion:** {row['assessment_inclusion']}")
st.markdown(f"**Observed:** {row['observation_timestamp']}")
st.markdown(f"**Condition:** {spec['condition']}")
st.markdown(f"**Risk scoring logic:** {spec['risk_logic']}")
st.markdown(f"**Limitations:** {spec['limitations']}")
st.markdown(f"**Remediation:** {spec['remediation']}")
if row["assessment_status"] in {"UNKNOWN", "ERROR", "NOT_APPLICABLE"}:
    st.error("This status is excluded from binary rates. It is not a pass and it is not a true negative.")
