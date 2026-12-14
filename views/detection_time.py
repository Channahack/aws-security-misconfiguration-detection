"""Saved detection-time measurements. Benchmarks are not rerun."""

from __future__ import annotations

import streamlit as st

from src.dashboard_ui import page_intro, show_metrics, show_saved_figure
from src.research_dashboard import (
    COMBINED_V2,
    detection_times,
    iam_live_api_timings,
    iam_live_stage_timings,
    iam_local_fixture_timings,
    live_timing_metrics,
)

page_intro(
    "Detection-time analysis",
    "Three measurements stay separate: machine-learning inference on an in-memory profile, "
    "local rule-fixture execution, and live AWS configuration collection. "
    "Different live workloads are not a statistically controlled speed comparison.",
)

st.subheader("Live AWS collection and evaluation")
st.caption("Source: combined_live_timing_metrics.csv and iam_live_stage_timings.csv. Authentication and collection dominate. Rule evaluation and risk scoring remain visible here even when they are below one tenth of a millisecond. S3 verification was not recorded. No individual STS duration was exported.")
show_metrics(
    live_timing_metrics(),
    ["experiment", "workload", "authentication_ms", "collection_ms", "verification_ms", "rule_evaluation_ms", "risk_scoring_ms", "residual_or_overhead_ms", "end_to_end_ms", "individual_sts_ms", "comparable_across_services"],
)
stages = iam_live_stage_timings()
st.markdown("**IAM live stages**")
st.dataframe(stages, hide_index=True, width="stretch")
operations = iam_live_api_timings()
st.markdown("**Nine recorded IAM operations**")
st.dataframe(operations, hide_index=True, width="stretch")
total = float(operations["duration_ms"].sum())
st.caption(f"The nine operation durations sum to {total:.3f} ms. That sum is collection time. It is not an STS measurement, and it is not comparable with the local fixture means below.")
show_saved_figure(COMBINED_V2 / "figures" / "fig_v2_live_durations.png", "Saved end-to-end durations by workload. A longer bar is not a faster or slower service.")
show_saved_figure(COMBINED_V2 / "figures" / "fig_v2_live_stages.png", "Recorded stages. Missing S3 verification is omitted rather than drawn as zero. Sub-millisecond stages are not visible at this scale; the table above keeps them.")

st.subheader("Local IAM rule-fixture execution")
local = iam_local_fixture_timings()
st.caption("Source: iam_local_processing_times.csv. These are local Python timings after the recorded warm-up. They are not AWS API latency and they are not placed on the live duration axis.")
show_metrics(local, ["case_id", "warmup_iterations", "measured_iterations", "mean_ms", "median_ms", "sample_sd_ms"])
st.caption(f"Case-mean range in this file: {local['mean_ms'].min():.3f} ms to {local['mean_ms'].max():.3f} ms.")

st.subheader("Machine-learning inference benchmark")
historical = detection_times()
inference = historical[historical["evidence_class"] != "live_aws"]
st.caption("Source: the preserved detection-time comparison. These means measure scoring of a profile that is already in memory. They are not live AWS collection.")
if inference.empty:
    st.info("No local inference rows were found in the preserved timing table.")
else:
    show_metrics(inference, ["evidence_class", "workload", "end_to_end_or_mean_ms", "interpretation"])
