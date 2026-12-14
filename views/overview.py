"""Security overview. Every count is calculated from the active model and scope."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import streamlit as st

from src.charts import (
    LEVEL_COLOURS,
    MODEL_COLOURS,
    PREDICTION_COLOURS,
    donut,
    horizontal_values,
)
from src.components import render_findings_explorer, render_metric_grid, render_risk_legend
from src.data_loader import load_published_model_metrics
from src.evaluation import score_labelled_frame
from src.explanations import ERROR_GUIDE, METRIC_GUIDE
from src.research_dashboard import present_security_summary
from src.schema import BINARY_FEATURES
from src.ui import (
    assessment_scope,
    context_banners,
    decision_threshold,
    load_assessment,
    page_header,
    scope_is_benchmark,
    selected_model,
)

page_header(
    "AWS Cloud Security Intelligence",
    "Machine learning-based IAM misconfiguration detection and risk prioritisation.",
)
context_banners()

model_name = selected_model()
threshold = decision_threshold()
scope = assessment_scope()
assessed = load_assessment()
total = int(len(assessed))
flagged = int((assessed["prediction"] == 1).sum()) if total else 0
compliant = total - flagged
high_critical = int(assessed["risk_level"].isin(["High", "Critical"]).sum()) if total else 0
priority_high = (
    int(((assessed["prediction"] == 1) & assessed["risk_level"].isin(["High", "Critical"])).sum())
    if total
    else 0
)
detection_rate = 0 if total == 0 else flagged / total

metrics = None
if total and "label" in assessed.columns:
    metrics = score_labelled_frame(assessed, model_name, threshold)

mode_text = (
    "Benchmark mode: held-out profiles at threshold 0.50."
    if scope_is_benchmark()
    else "Exploratory mode: these figures follow the sidebar scope and threshold, not the default benchmark."
)
st.info(
    f"Selected model: {model_name}. Predictions use the saved pipeline at threshold {threshold:.2f}. {mode_text}",
    icon=":material/model_training:",
)

action_left, action_right = st.columns(2, gap="small")
with action_left:
    if st.button("Begin model analysis", type="primary", width="stretch", icon=":material/monitoring:"):
        st.switch_page("views/model_evaluation.py")
with action_right:
    if st.button("Open the IAM scanner", width="stretch", icon=":material/policy:"):
        st.switch_page("views/iam_scanner.py")

accuracy_value = "n/a"
accuracy_help = "Ground-truth labels are not available for this population, so accuracy is not shown."
f1_value = "n/a"
f1_help = "Ground-truth labels are not available for this population, so F1-score is not shown."
false_negative_value = "n/a"
false_negative_help = "Ground-truth labels are not available, so false negatives are not shown."
if metrics is not None:
    support = int(metrics["support"])
    accuracy_value = f"{metrics['accuracy']:.3f}"
    accuracy_help = f"{METRIC_GUIDE['Accuracy']} Denominator: {support:,} labelled profiles in this scope."
    f1_value = f"{metrics['f1']:.3f}"
    f1_help = METRIC_GUIDE["F1"]
    false_negative_value = f"{int(metrics['false_negative']):,}"
    false_negative_help = ERROR_GUIDE["false_negative"]

st.subheader("Command metrics", anchor=False)
st.caption(
    "Counts follow the selected model and the current scope. "
    "Predicted labels are model outputs. They are not ground-truth misconfigurations. "
    "Accuracy, F1 and false negatives appear only where synthetic labels exist."
)
render_metric_grid(
    [
        {
            "label": "Total assessed",
            "value": f"{total:,}",
            "help": "IAM profiles in the current assessment scope.",
            "icon": ":material/groups:",
        },
        {
            "label": "Predicted misconfigured",
            "value": f"{flagged:,}",
            "help": "Profiles the selected model flags as misconfigured. This is not the number of profiles the dataset labels as misconfigured.",
            "icon": ":material/policy:",
        },
        {
            "label": "Predicted compliant",
            "value": f"{compliant:,}",
            "help": "Profiles the selected model classifies as compliant. This is a prediction, not a ground-truth count.",
            "icon": ":material/verified_user:",
        },
        {
            "label": "Detection rate",
            "value": f"{detection_rate:.1%}",
            "help": (
                f"Predicted misconfigured profiles divided by profiles assessed "
                f"({flagged:,} of {total:,}). This is not recall. "
                "Recall uses ground-truth misconfigurations as the denominator."
            ),
            "icon": ":material/radar:",
        },
        {
            "label": "Model accuracy",
            "value": accuracy_value,
            "help": accuracy_help,
            "icon": ":material/target:",
        },
        {
            "label": "F1-score",
            "value": f1_value,
            "help": f1_help,
            "icon": ":material/balance:",
        },
        {
            "label": "High and Critical",
            "value": f"{high_critical:,}",
            "help": "Profiles whose heuristic risk band is High or Critical. The band does not depend on the model prediction.",
            "icon": ":material/priority_high:",
        },
        {
            "label": "False negatives",
            "value": false_negative_value,
            "help": false_negative_help,
            "icon": ":material/visibility_off:",
        },
    ],
    min_width=300,
)
if metrics is not None and scope_is_benchmark():
    st.caption("Accuracy, F1 and false negatives are the held-out benchmark at threshold 0.50.")
elif metrics is not None:
    st.caption("Accuracy, F1 and false negatives describe the current scope and threshold. They are not the held-out 0.50 benchmark.")
st.caption(
    f"Flagged and also High or Critical: {priority_high:,}. "
    "That overlap is a review queue, not a separate severity scale."
)

st.subheader("Plain-English security summary", anchor=False)
st.write(
    present_security_summary(
        model_name=model_name,
        assessed=total,
        flagged=flagged,
        high_or_critical=high_critical,
        metrics=metrics,
        scope=scope,
        threshold=threshold,
    )
)

st.subheader("Analytical view", anchor=False)
st.caption(
    f"The two donuts and the indicator chart use all {total:,} profiles in the current scope. "
    "The four-model chart is the stored held-out benchmark and does not follow the sidebar threshold. "
    "Table filters below do not change these charts."
)
level_order = ["Low", "Medium", "High", "Critical"]
level_counts = [int((assessed["risk_level"] == level).sum()) if total else 0 for level in level_order]
published = load_published_model_metrics()
indicator_names = [column for column in BINARY_FEATURES if column in assessed.columns]
indicator_counts = [int((assessed[column] == 1).sum()) if total else 0 for column in indicator_names]
chart_left, chart_right = st.columns(2, gap="medium")
with chart_left:
    st.plotly_chart(
        donut(
            level_order,
            level_counts,
            [LEVEL_COLOURS[level] for level in level_order],
            "Heuristic risk distribution",
        ),
        width="stretch",
    )
    render_risk_legend()
with chart_right:
    st.plotly_chart(
        donut(
            ["Predicted compliant", "Predicted misconfigured"],
            [compliant, flagged],
            [PREDICTION_COLOURS["Compliant"], PREDICTION_COLOURS["Misconfigured"]],
            "Predicted classification",
        ),
        width="stretch",
    )
    st.caption(
        "Blue is a compliant prediction and violet is a misconfigured prediction. "
        "These colours are not risk severity."
    )
    if metrics is not None:
        st.caption(
            f"Synthetic labels in this scope: {metrics['negative_support']:,} compliant and "
            f"{metrics['positive_support']:,} misconfigured. "
            f"The model missed {int(metrics['false_negative']):,} and raised "
            f"{int(metrics['false_positive']):,} false alarms."
        )
model_left, indicator_right = st.columns(2, gap="medium")
with model_left:
    st.plotly_chart(
        horizontal_values(
            list(published["model"]),
            [float(value) for value in published["f1_score"]],
            [MODEL_COLOURS.get(name, "#22D3EE") for name in published["model"]],
            "Stored held-out F1",
            x_title="F1 on the 200 held-out profiles at 0.50",
            text=[f"{float(value):.3f}" for value in published["f1_score"]],
            height=320,
        ),
        width="stretch",
    )
    st.caption(
        "Stored experimental result. Random Forest remains the selected model on training cross-validation F1. "
        "Gradient Boosting has the highest observed held-out F1 in this table. "
        "That is not a claim of statistical superiority."
    )
with indicator_right:
    st.plotly_chart(
        horizontal_values(
            indicator_names,
            indicator_counts,
            ["#3B82F6"] * len(indicator_names),
            "Misconfiguration indicators present",
            x_title="Profiles in the current scope",
            text=[f"{count:,}" for count in indicator_counts],
            height=420,
        ),
        width="stretch",
    )
    st.caption(
        "Each bar counts profiles where that stored feature equals 1. "
        "A present flag is an observation in the synthetic table. It is not a live finding."
    )

render_findings_explorer(
    assessed,
    key_prefix="overview",
    default_predictions=["Misconfigured"],
    model_name=model_name,
    threshold=threshold,
)
