"""Combined Evaluation V2. Undefined rates are not replaced. Version 1 remains historical."""

from __future__ import annotations

import streamlit as st

from src.dashboard_ui import cached_findings, confusion_table, page_intro, show_metrics, show_saved_figure
from src.research_dashboard import (
    ROOT,
    assessment_coverage,
    cohort_confusion,
    combined_report_pdf,
    evidence_inventory,
    iam_model_comparison,
    live_service_metrics,
    methodology_figure,
    offline_metrics,
    risk_evidence,
)

page_intro(
    "Combined evaluation",
    "This page presents Combined Evaluation V2. The machine-learning study, the offline fixtures "
    "and the controlled live reads are reported separately. Version 1 remains available as historical evidence "
    "and is not the latest evaluation. The trained models did not perform live AWS inference.",
)

models = iam_model_comparison()
st.subheader("Original IAM machine-learning evaluation")
st.caption("Random Forest remains selected because its training cross-validation F1 is the highest. Gradient Boosting has the highest observed held-out F1. The held-out partition was not used to change the selection, and the difference is not reported as statistically significant.")
show_metrics(
    models,
    ["model", "selected_on_training_cv_f1", "highest_observed_held_out_f1", "cv_mean_f1", "held_out_accuracy", "held_out_precision", "held_out_recall", "held_out_f1", "false_positives", "false_negatives"],
)
baseline = models[models["model"] == "Feature-flag rule baseline"].iloc[0]
st.markdown(
    f"The feature-flag baseline, which is not IAM-001 to IAM-003, has held-out recall {baseline['held_out_recall']} "
    f"and {baseline['false_negatives']} false negatives on the synthetic partition."
)

findings = cached_findings()
st.subheader("Controlled live service evaluation")
st.caption("A missing positive or negative class leaves the corresponding rate Undefined. IAM, VPC and EC2 have no live positive case. CloudTrail has no live negative case.")
for service in ("IAM", "S3", "VPC", "EC2", "CloudTrail"):
    cohort = findings[(findings["evidence_class"] == "live_aws") & (findings["service"] == service)]
    st.markdown(f"**{service}**")
    if cohort.empty:
        st.info(f"No live rows were loaded for {service}.")
        continue
    counts = cohort_confusion(findings, "live_aws", service)
    notes = []
    if counts["TP"] + counts["FN"] == 0:
        notes.append("Precision, recall, F1 and the false-negative rate are Undefined.")
    if counts["TN"] + counts["FP"] == 0:
        notes.append("Specificity and the false-positive rate are Undefined.")
    confusion_table(counts, undefined_note=" ".join(notes) or "Both classes appear in the binary rows.")
show_metrics(live_service_metrics(), ["service", "assessments", "binary", "excluded", "tp", "tn", "fp", "fn", "coverage_percent", "independent_samples"])
show_metrics(live_service_metrics(), ["service", "accuracy", "precision", "recall", "f1", "specificity", "false_positive_rate", "false_negative_rate"])

st.subheader("Offline rule-based service evaluation")
st.caption("S3 has no separate offline cohort. Fixture agreement demonstrates specified configurations. It is not real-world generalisation and it is not added to the live matrices.")
for service in ("IAM", "VPC", "EC2", "CloudTrail"):
    st.markdown(f"**{service} fixtures**")
    confusion_table(cohort_confusion(findings, "offline_fixture", service), undefined_note="Excluded rows stay outside the matrix.")
show_metrics(offline_metrics(), ["service", "fixtures", "assessments", "binary", "excluded", "tp", "tn", "fp", "fn", "pooled"])

st.subheader("Assessment coverage")
st.caption("Coverage is the share of assessments that enter the binary table. It is not recall, and the categories are not pooled.")
show_metrics(assessment_coverage(), ["category", "cohort", "assessments", "binary", "excluded", "coverage", "pooled"])

st.subheader("Risk prioritisation evidence")
st.caption("The two scales remain separate. A blank or 'none exported' value is not a measured score of zero.")
show_metrics(risk_evidence(), ["scale", "item", "value", "evidence", "combined_with_other_scale"])

st.subheader("Methodology")
st.caption("The diagram shows the machine-learning branch and the rule branch meeting only at reporting.")
show_saved_figure(methodology_figure(), "Research methodology. Metrics are not pooled, and no live model inference is shown.")

st.subheader("Evidence inventory and report")
show_metrics(evidence_inventory(), ["category", "item", "role"])
pdf = combined_report_pdf()
if pdf.is_file():
    st.download_button("Download Combined Evaluation V2 PDF", data=pdf.read_bytes(), file_name=pdf.name, mime="application/pdf")
else:
    st.error("The Combined Evaluation V2 PDF is missing. No report was invented.")
st.caption("Version 1 remains in research_results/combined_evaluation and is historical evidence, not the latest evaluation.")

limitations = ROOT / "research_results" / "combined_evaluation_v2" / "COMBINED_LIMITATIONS_V2.md"
st.subheader("Critical research limitations")
if limitations.is_file():
    st.markdown(limitations.read_text(encoding="utf-8"))
else:
    st.error("The version 2 limitations file is missing. No limitation text was invented.")
