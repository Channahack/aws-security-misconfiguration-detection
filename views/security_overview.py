"""Historical security-intelligence overview. No live AWS feed."""

from __future__ import annotations

import streamlit as st

from src.dashboard_ui import cached_findings, page_intro, show_metrics
from src.research_dashboard import (
    detection_times,
    iam_model_comparison,
    live_service_metrics,
    live_timing_metrics,
    offline_metrics,
    research_counts,
)

page_intro(
    "Security intelligence overview",
    "Verified research facts from Combined Evaluation V2. Machine-learning results, offline fixtures "
    "and controlled live reads stay in separate categories. No pooled detection accuracy is calculated. "
    "This is historical research evidence, not a continuously connected production SOC.",
)

counts = research_counts()
models = iam_model_comparison()
live = live_service_metrics()
offline = offline_metrics()
timings = live_timing_metrics()
findings = cached_findings()

with st.container():
    first = st.columns(4)
    first[0].metric("AWS service categories", counts["services"], help="Distinct services in the implemented rule catalogue.")
    first[1].metric("Detection rules", counts["rules"], help="Source: the rule engine, reconciled with the version 2 per-rule table.")
    first[2].metric("Trained ML classifiers", counts["classifiers"], help="Source: IAM_MODEL_COMPARISON.csv, excluding the feature-flag baseline.")
    first[3].metric("Synthetic IAM profiles", f"{counts['profiles']:,}", help="Source: 02_iam_dataset.csv.")
    second = st.columns(4)
    second[0].metric("Held-out ML profiles", counts["held_out_profiles"], help="Source: combined_assessment_coverage.csv.")
    second[1].metric("Offline rule fixtures", counts["offline_fixtures"], help="Sum of numeric fixture counts. S3 has no offline cohort and is not counted as zero.")
    second[2].metric("Controlled live executions", counts["live_executions"], help="Rows in combined_live_timing_metrics.csv. Three of them repeat one S3 bucket.")
    second[3].metric("Research objectives", f"{counts['partial_objectives']} partial", help="All four approved objectives remain partially achieved. This is not a completion percentage.")

st.caption(
    f"The {counts['live_executions']} live executions include {counts['s3_repeated_executions']} configurations of the same S3 bucket. "
    "They are not seven independent samples of one population."
)

st.subheader("1. IAM machine-learning evaluation")
st.caption("Source: the preserved held-out comparison. Random Forest was selected on training cross-validation F1. Gradient Boosting has the highest observed held-out F1. This is not live rule detection and no model was run against AWS.")
selected = models[models["model"] != "Feature-flag rule baseline"][
    ["model", "selected_on_training_cv_f1", "highest_observed_held_out_f1", "cv_mean_f1", "held_out_f1"]
]
st.dataframe(selected, hide_index=True, width="stretch")

st.subheader("2. Constructed offline rule-based evaluation")
st.caption("Source: combined_offline_service_metrics.csv. Each service stays in its own row. S3 is marked not applicable rather than zero.")
show_metrics(offline, ["service", "fixtures", "assessments", "binary", "excluded", "tp", "tn", "fp", "fn", "pooled"])

st.subheader("3. Controlled live AWS evaluation")
st.caption("Source: combined_live_service_metrics.csv. Undefined rates stay Undefined. IAM precision, recall, F1 and the false-negative rate are undefined because there is no positive live case.")
show_metrics(live, ["service", "assessments", "binary", "excluded", "tp", "tn", "fp", "fn", "coverage_percent", "independent_samples"])
show_metrics(live, ["service", "accuracy", "precision", "recall", "f1", "specificity", "false_positive_rate", "false_negative_rate"])

st.subheader("Representative saved findings")
st.caption("Live FAIL rows and a short offline sample. Cohorts are not added together. The IAM live read produced no FAIL.")
live_fail = findings[(findings["evidence_class"] == "live_aws") & (findings["assessment_status"] == "FAIL")]
offline_sample = findings[(findings["evidence_class"] == "offline_fixture") & (findings["assessment_status"] == "FAIL")].head(6)
visible = ["evidence_class", "service", "experiment", "rule_id", "assessment_status", "finding_class", "priority_band", "evidence_source"]
if live_fail.empty:
    st.info("No live FAIL row is present in the loaded evidence. That absence is not a score of zero.")
else:
    st.dataframe(live_fail[visible], hide_index=True, width="stretch")
st.dataframe(offline_sample[visible], hide_index=True, width="stretch")

st.subheader("Live execution durations")
st.caption("Source: combined_live_timing_metrics.csv. Workloads differ, so the durations are not a ranking of service speed. Machine-learning inference times stay on the Detection Time page.")
show_metrics(timings, ["experiment", "workload", "authentication_ms", "collection_ms", "verification_ms", "rule_evaluation_ms", "risk_scoring_ms", "end_to_end_ms", "individual_sts_ms"])
historical = detection_times()
st.caption(f"Version 1 still holds {int((historical['evidence_class'] != 'live_aws').sum())} local benchmark rows. Those rows are not mixed into the live table above.")
