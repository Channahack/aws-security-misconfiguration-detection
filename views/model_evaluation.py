"""Live evaluation of the model selected in the sidebar or on this page."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import streamlit as st
from sklearn.metrics import auc, roc_curve

from src.charts import PREDICTION_COLOURS, confusion_heatmap, count_bars, roc_curve_figure, score_histogram
from src.components import render_metric_grid
from src.data_loader import load_published_model_metrics
from src.evaluation import benchmark_model, score_labelled_frame
from src.explanations import ERROR_GUIDE, METRIC_GUIDE, model_explanation
from src.model_service import estimator_summary
from src.schema import DEFAULT_THRESHOLD, HELD_OUT_SCOPE
from src.ui import (
    assessment_scope,
    cached_assessment,
    choose_model,
    context_banners,
    decision_threshold,
    page_header,
    scope_is_benchmark,
    selected_model,
)

page_header(
    "Model selection and evaluation",
    "Choose a saved model. Accuracy, precision, recall, F1 and the confusion matrix are recalculated on the profiles in the current scope.",
)
context_banners()

st.markdown("##### Select a model")
choose_model("evaluation")
st.caption("The same choice is stored in the sidebar, so the other pages follow it.")

model_name = selected_model()
threshold = decision_threshold()
scope = assessment_scope()
explanation = model_explanation(model_name)
summary = estimator_summary(model_name)

with st.expander("How this model works, in plain English", expanded=True):
    st.markdown(f"**How it works.** {explanation['how']}")
    st.markdown(f"**Strengths.** {explanation['strengths']}")
    st.markdown(f"**Limitations.** {explanation['limitations']}")
    st.markdown(f"**Why it can help an IAM review.** {explanation['why_useful']}")
    st.markdown(f"**Missed threats or false alarms.** {explanation['preference']}")

parameter_bits = ", ".join(f"{key} = {value}" for key, value in summary["parameters"].items())
st.caption(
    f"Saved estimator: {summary['estimator']}. Pipeline steps: {' then '.join(summary['pipeline_steps'])}. "
    f"Parameters read from the file: {parameter_bits}."
)

assessed = cached_assessment(scope, model_name, threshold)
if "label" not in assessed.columns:
    st.info("This scope has no labels, so classification metrics are not calculated.")
    st.stop()

live = score_labelled_frame(assessed, model_name, threshold)
benchmark = benchmark_model(model_name, DEFAULT_THRESHOLD)

st.markdown("### Results for the selected model")
if scope_is_benchmark():
    st.success(
        "These figures are the held-out test benchmark at the default 0.50 threshold. "
        "They were just calculated from the saved model. They are not copied from a results table."
    )
else:
    st.markdown(
        "The first row follows the sidebar scope and threshold. "
        "The second row is always the held-out test set at 0.50, so the dissertation benchmark stays visible."
    )

def _show_metrics(title: str, metrics: dict) -> None:
    st.markdown(f"**{title}**")
    support = int(metrics["support"])
    positives = int(metrics["positive_support"])
    flagged_support = int(metrics["true_positive"] + metrics["false_positive"])
    render_metric_grid(
        [
            {
                "label": "Accuracy",
                "value": f"{metrics['accuracy']:.4f}",
                "help": f"{METRIC_GUIDE['Accuracy']} Denominator: {support:,} labelled profiles.",
            },
            {
                "label": "Precision",
                "value": f"{metrics['precision']:.4f}",
                "help": (
                    f"{METRIC_GUIDE['Precision']} Denominator: {flagged_support:,} profiles flagged "
                    f"({int(metrics['true_positive']):,} true positives)."
                ),
            },
            {
                "label": "Recall",
                "value": f"{metrics['recall']:.4f}",
                "help": (
                    f"{METRIC_GUIDE['Recall']} Denominator: {positives:,} ground-truth misconfigurations "
                    f"({int(metrics['true_positive']):,} true positives)."
                ),
            },
            {
                "label": "F1-score",
                "value": f"{metrics['f1']:.4f}",
                "help": METRIC_GUIDE["F1"],
            },
            {
                "label": "True positives",
                "value": f"{int(metrics['true_positive']):,}",
                "help": "Misconfigurations correctly flagged.",
            },
            {
                "label": "False positives",
                "value": f"{int(metrics['false_positive']):,}",
                "help": ERROR_GUIDE["false_positive"],
            },
            {
                "label": "True negatives",
                "value": f"{int(metrics['true_negative']):,}",
                "help": "Compliant profiles correctly left alone.",
            },
            {
                "label": "False negatives",
                "value": f"{int(metrics['false_negative']):,}",
                "help": ERROR_GUIDE["false_negative"],
            },
        ]
    )


active_title = (
    f"{model_name} on the held-out test set at 0.50"
    if scope_is_benchmark()
    else f"{model_name} on the current scope at threshold {threshold:.2f}"
)
_show_metrics(active_title, live)
if not scope_is_benchmark():
    _show_metrics(
        f"Benchmark only: {model_name} on the held-out test set at 0.50",
        benchmark,
    )

stored_metrics = load_published_model_metrics()
stored_row = stored_metrics.loc[stored_metrics["model"] == model_name]
stored_auc = float(stored_row["roc_auc"].iloc[0]) if not stored_row.empty else None
roc_ready = None
if assessed["label"].nunique() >= 2:
    fpr, tpr, _thresholds = roc_curve(
        assessed["label"].astype(int),
        assessed["misconfiguration_score"].astype(float),
    )
    roc_ready = (fpr, tpr, float(auc(fpr, tpr)))
auc_bits = []
if roc_ready is not None:
    auc_bits.append(
        {
            "label": "ROC-AUC, this view",
            "value": f"{roc_ready[2]:.4f}",
            "help": (
                "Area under the ROC curve from the uncalibrated scores already produced for this scope. "
                "It is not a calibrated incident probability and it is not a new experiment."
            ),
        }
    )
if stored_auc is not None:
    auc_bits.append(
        {
            "label": "Stored held-out ROC-AUC",
            "value": f"{stored_auc:.4f}",
            "help": "Published held-out ROC-AUC at threshold 0.50. This card does not change when the sidebar threshold moves.",
        }
    )
if auc_bits:
    render_metric_grid(auc_bits, min_width=240)
    if scope_is_benchmark() and roc_ready is not None and stored_auc is not None:
        st.caption(
            "Benchmark mode. The view AUC is calculated from the current held-out scores. "
            "The stored AUC is the published held-out figure."
        )
    elif not scope_is_benchmark():
        st.caption("The view AUC follows the sidebar scope and threshold. The stored AUC remains the published held-out figure.")

st.markdown("##### What the metrics mean")
for label, text in METRIC_GUIDE.items():
    st.markdown(f"**{label}.** {text}")
st.markdown(f"**False alarms.** {ERROR_GUIDE['false_positive']}")
st.markdown(f"**Missed threats.** {ERROR_GUIDE['false_negative']}")

left, right = st.columns(2)
with left:
    st.plotly_chart(
        confusion_heatmap(live, f"Confusion matrix — {model_name}"),
        width="stretch",
    )
    st.caption(
        "Rows are the synthetic label. Columns are the model prediction. "
        "True negatives are actually compliant and predicted compliant. "
        "False positives are actually compliant and predicted misconfigured. "
        "False negatives are actually misconfigured and predicted compliant. "
        "True positives are actually misconfigured and predicted misconfigured."
    )
with right:
    if roc_ready is None:
        st.info("ROC is not shown because this scope does not contain both synthetic classes.")
    else:
        st.plotly_chart(
            roc_curve_figure(roc_ready[0], roc_ready[1], roc_ready[2], f"ROC — {model_name}"),
            width="stretch",
        )
        st.caption(
            "The curve uses the uncalibrated misconfiguration scores for this view. "
            "The dashed line is chance. This is not a SHAP explanation."
        )

st.plotly_chart(
    count_bars(
        ["Predicted compliant", "Predicted misconfigured"],
        [int((assessed["prediction"] == 0).sum()), int((assessed["prediction"] == 1).sum())],
        "Predicted distribution",
        [PREDICTION_COLOURS["Compliant"], PREDICTION_COLOURS["Misconfigured"]],
        denominator=int(len(assessed)),
        scope_label="in the current scope",
    ),
    width="stretch",
)
if scope == HELD_OUT_SCOPE:
    st.caption("Calculated on the 200 held-out profiles only.")
else:
    st.caption("Calculated on all 1,000 labelled profiles, including training records.")

st.markdown("### Misconfiguration scores and the threshold")
st.plotly_chart(
    score_histogram(
        assessed["misconfiguration_score"],
        threshold,
        f"Score distribution — {model_name}",
    ),
    width="stretch",
)
st.caption(
    "The dashed line is the decision threshold. Moving it in the sidebar recalculates "
    "the predictions and the metrics above. These scores come from predict_proba. "
    "Calibration against real AWS incidents has not been verified, so a score of 0.80 "
    "does not mean an 80% chance of a real-world breach."
)
rounded_scores = set(assessed["misconfiguration_score"].round(6).unique())
if rounded_scores.issubset({0.0, 1.0}):
    st.info(
        "Every misconfiguration score in this scope is exactly 0 or 1. "
        "Any threshold between those two values leaves the same decisions, so moving "
        "the slider will not change this model's counts. The page still recalculates them. "
        "Logistic regression, random forest and gradient boosting have scores between 0 and 1, so their thresholds do change decisions."
    )

changed = int((live["predictions"] != benchmark_model(model_name, DEFAULT_THRESHOLD)["predictions"]).sum()) if scope == HELD_OUT_SCOPE else None
if scope == HELD_OUT_SCOPE and abs(threshold - DEFAULT_THRESHOLD) >= 1e-9:
    st.info(
        f"Compared with the default 0.50 rule on the same held-out profiles, "
        f"{changed} prediction(s) change at threshold {threshold:.2f}."
    )
