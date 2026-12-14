"""Compare the four saved models on the same held-out profiles."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import streamlit as st

from src.charts import MODEL_COLOURS, confusion_heatmap, horizontal_values, metric_bars
from src.data_loader import load_cv_comparison, load_published_detection_time
from src.evaluation import (
    benchmark_all,
    benchmark_model,
    recommendation,
    recompute_training_cv,
)
from src.explanations import accuracy_caveat
from src.schema import DEFAULT_THRESHOLD, MODEL_NAMES
from src.ui import choose_model, decision_threshold, page_header, selected_model
from src.validation import csv_export

page_header(
    "Four-model comparison",
    "All four algorithms are scored on the same 200 held-out profiles. Training profiles are not included in this comparison.",
)

st.markdown("##### Active model elsewhere in the dashboard")
choose_model("comparison")
st.caption(
    f"{selected_model()} is the model used on the overview, scanner and risk pages. "
    "The table below always shows every algorithm."
)

use_sidebar_threshold = st.checkbox(
    "Apply the sidebar decision threshold to this comparison",
    value=False,
    help="Leave this off to compare models with the default 0.50 benchmark rule.",
)
threshold = decision_threshold() if use_sidebar_threshold else DEFAULT_THRESHOLD
if use_sidebar_threshold:
    st.info(
        f"This table is threshold-adjusted at {threshold:.2f}. "
        "It is not the default 0.50 benchmark."
    )
else:
    st.success("This table uses the default 0.50 decision threshold on the held-out test set.")

include_latency = st.checkbox(
    "Measure prediction latency on this computer",
    value=False,
    help="Optional. Reports the median time to call predict() on the 200 test profiles. It is not a cloud benchmark.",
)

table = benchmark_all(threshold=threshold, include_latency=include_latency)
metric = st.selectbox(
    "Metric to compare",
    ["F1", "Recall", "Precision", "Accuracy"],
    help="The chart and the ranking follow this metric. The full table stays visible.",
)

learned = table[table["Model"].isin(MODEL_NAMES)].copy()
st.plotly_chart(
    metric_bars(learned, metric, f"Held-out {metric} by model"),
    width="stretch",
)
st.caption("Each bar is annotated with the calculated value. The rule-based baseline is in the table, not in this chart.")

ranking = learned.sort_values([metric, "F1"], ascending=False).reset_index(drop=True)
ranking.insert(0, "Rank", ranking.index + 1)
st.markdown(f"### Ranking by held-out {metric}")
st.dataframe(ranking, width="stretch", hide_index=True)
st.download_button(
    "Export this comparison",
    data=csv_export(table),
    file_name="held_out_model_comparison.csv",
    mime="text/csv",
)

st.markdown("### Why the highest accuracy is not automatically the best detector")
st.write(accuracy_caveat(table))

st.markdown("### Confusion matrices")
st.caption(
    "Rows are the actual synthetic class and columns are the predicted class. "
    "Each matrix uses the same held-out profiles. "
    "A cell count is also shown on hover as a share of those labelled profiles. "
    "Model colours in the bar chart above stay the same for each algorithm."
)
for group in (MODEL_NAMES[:2], MODEL_NAMES[2:]):
    matrix_columns = st.columns(2, gap="medium")
    for column, name in zip(matrix_columns, group):
        metrics = benchmark_model(name, threshold)
        with column:
            st.plotly_chart(confusion_heatmap(metrics, name), width="stretch")

st.markdown("### Training-set cross-validation")
st.caption(
    "These five-fold figures were produced in the notebook on the 800 training profiles "
    "and saved to results/four_model_cv_comparison.csv. They are shown as that saved "
    "training result. They are not held-out test scores, and opening this page does not refit the models."
)
cv_table = load_cv_comparison().sort_values("CV F1", ascending=False)
st.dataframe(cv_table, width="stretch", hide_index=True)
st.caption(
    "Random Forest has the highest mean cross-validation F1. Gradient boosting is close, "
    "and the gap is smaller than Random Forest's F1 standard deviation. "
    "That is not evidence of statistical superiority."
)

if st.button("Recompute five-fold cross-validation on the training partition"):
    with st.spinner("Refitting temporary clones on the 800 training profiles. Saved model files are not changed."):
        st.session_state["recomputed_cv"] = recompute_training_cv()

if "recomputed_cv" in st.session_state:
    recomputed = st.session_state["recomputed_cv"]
    st.markdown("**Recomputed just now on the training partition**")
    st.dataframe(recomputed, width="stretch", hide_index=True)
    merged = cv_table.merge(recomputed, on="Model", suffixes=(" (saved)", " (recomputed)"))
    st.caption(
        "Compare the saved notebook file with this recomputation. "
        "Small differences can appear from parallel numeric libraries; large differences would mean the split or the saved models had drifted."
    )
    st.dataframe(merged, width="stretch", hide_index=True)

st.markdown("### Model recommendation")
objective = st.selectbox(
    "What should the recommendation optimise?",
    [
        "Balanced performance",
        "Minimise missed misconfigurations",
        "Minimise false alarms",
        "Prefer interpretability",
    ],
)
advice = recommendation(objective, test_metrics=table if not use_sidebar_threshold else None)
basis = (
    "Measured on training-set cross-validation."
    if advice["basis"] == "measured_cv"
    else "Qualitative interpretability judgement, not a metric win."
)
st.markdown(
    f'<div class="callout"><strong>{advice["model"]}</strong> — {basis}<br><br>{advice["reason"]}</div>',
    unsafe_allow_html=True,
)
if use_sidebar_threshold:
    st.caption(
        "The recommendation still uses the saved cross-validation results, not the threshold-adjusted test table. "
        "Choosing a winner from the test set would be tuning on the test set."
    )

heldout_leader = learned.sort_values(metric, ascending=False).iloc[0]
st.caption(
    f"For reference only, the highest held-out {metric} in the table above is "
    f"{heldout_leader['Model']} ({heldout_leader[metric]:.4f}). "
    "That ranking can change from one split to another and was not used to train the models. "
    "It is not a claim of statistical superiority."
)

st.markdown("### Rule-based baseline")
st.caption(
    "The four-flag rule is calculated on the same held-out profiles as the models above. "
    "It is a transparent baseline, not a saved pipeline."
)
st.plotly_chart(
    horizontal_values(
        list(table["Model"]),
        [float(value) for value in table["F1"]],
        [MODEL_COLOURS.get(name, "#22D3EE") for name in table["Model"]],
        "Held-out F1, models and rule",
        x_title="F1",
        text=[f"{float(value):.3f}" for value in table["F1"]],
        height=380,
    ),
    width="stretch",
)

st.markdown("### Stored training cross-validation")
st.plotly_chart(
    horizontal_values(
        list(cv_table["Model"]),
        [float(value) for value in cv_table["CV F1"]],
        [MODEL_COLOURS.get(name, "#22D3EE") for name in cv_table["Model"]],
        "Saved training-set CV F1",
        x_title="Mean cross-validation F1",
        text=[f"{float(value):.3f}" for value in cv_table["CV F1"]],
        height=320,
    ),
    width="stretch",
)
st.caption(
    "Stored notebook result. Random Forest is selected because this training-set figure is the highest. "
    "The chart is not the held-out test."
)

st.markdown("### Stored detection-time results")
st.caption(
    "These figures are read from research_results/detection_time_evaluation. "
    "Opening this page does not rerun the benchmark. "
    "They are local elapsed times on the machine that recorded them, not live AWS collection latency, "
    "and they were not used to reselect Random Forest."
)
timing = load_published_detection_time()
efficiency = timing["efficiency"]
st.plotly_chart(
    horizontal_values(
        list(efficiency["detector"]),
        [float(value) for value in efficiency["single_profile_median_ms"]],
        [MODEL_COLOURS.get(name, "#64748B") for name in efficiency["detector"]],
        "Stored single-profile median latency",
        x_title="Median milliseconds",
        text=[f"{float(value):.3f} ms" for value in efficiency["single_profile_median_ms"]],
        height=380,
    ),
    width="stretch",
)
held_out_throughput = timing["throughput"]
held_out_throughput = held_out_throughput[
    (held_out_throughput["batch_size"] == 200) & (held_out_throughput["data_source"] == "held_out_test")
]
st.plotly_chart(
    horizontal_values(
        list(held_out_throughput["detector"]),
        [float(value) for value in held_out_throughput["profiles_per_second"]],
        [MODEL_COLOURS.get(name, "#64748B") for name in held_out_throughput["detector"]],
        "Stored throughput at 200 held-out profiles",
        x_title="Profiles per second",
        text=[f"{float(value):,.0f}" for value in held_out_throughput["profiles_per_second"]],
        height=380,
    ),
    width="stretch",
)
st.caption(
    "Throughput at 1,000 rows is in the stored CSV as timing only. "
    "It is not an accuracy result and it is not plotted here as a held-out score."
)
st.plotly_chart(
    horizontal_values(
        list(efficiency["detector"]),
        [float(value) for value in efficiency["f1_score"]],
        [MODEL_COLOURS.get(name, "#64748B") for name in efficiency["detector"]],
        "Stored held-out F1 beside the timing study",
        x_title="Published F1",
        text=[f"{float(value):.3f}" for value in efficiency["f1_score"]],
        height=380,
    ),
    width="stretch",
)
st.dataframe(
    efficiency[
        [
            "detector",
            "f1_score",
            "single_profile_median_ms",
            "batch_200_median_ms",
            "batch_200_profiles_per_second",
            "selected_on_training_cv_f1",
        ]
    ],
    width="stretch",
    hide_index=True,
)
st.caption(
    "Accuracy and F1 in this table are the stored classification results. "
    "The millisecond columns are the stored timing results. "
    "The optional latency checkbox above measures a fresh predict() call and is separate from this table."
)
