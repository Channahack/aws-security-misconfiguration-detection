"""Research methodology, dataset limits and the audit of the saved models."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import streamlit as st

from src.data_loader import (
    load_cv_comparison,
    load_profiles,
    load_summary,
    verify_holdout_integrity,
)
from src.evaluation import benchmark_all
from src.schema import HELDOUT_PROFILE_ID_SHA256
from src.charts import count_bars
from src.ui import page_header

page_header(
    "Research methodology and limitations",
    "How the four models were trained, how this dashboard scores them, and what the synthetic dataset cannot support.",
)

integrity = verify_holdout_integrity()
if integrity["ok"]:
    st.success(
        "Held-out split check passed: 800 training and 200 test profiles, "
        "60 misconfigured profiles in the test set, no shared profile IDs, "
        "and the test-ID digest matches the split reconstructed for this application."
    )
else:
    st.error(f"Held-out split check failed: {integrity}")

summary = load_summary()
profiles = load_profiles()
cv_table = load_cv_comparison().sort_values("CV F1", ascending=False)
live = benchmark_all()

st.markdown("### Research workflow")
st.markdown(
    """
    <div class="workflow">
      <div class="workflow-step"><div class="n">01</div><strong>Synthetic dataset</strong><span>1,000 generated IAM profiles. The label is assigned before the policy is written.</span></div>
      <div class="workflow-step"><div class="n">02</div><strong>Stratified split</strong><span>800 training and 200 held-out profiles, random_state 42. The test IDs are checked on this page.</span></div>
      <div class="workflow-step"><div class="n">03</div><strong>Saved models</strong><span>Four pipelines fitted on the training partition only. This dashboard loads them. It does not refit them in ordinary use.</span></div>
      <div class="workflow-step"><div class="n">04</div><strong>Heuristic ranking</strong><span>A separate capped score orders findings. It does not enter the model, and the model score does not enter it.</span></div>
    </div>
    """,
    unsafe_allow_html=True,
)

st.markdown("### Research objective")
st.write(
    "The dissertation asks whether classical machine-learning models can detect misconfigured "
    "AWS IAM profiles from features extracted from policy documents, and whether a separate "
    "heuristic can then rank the findings for review. The dashboard exists so a reader can "
    "change the model and see the measurements change, rather than reading a single static table."
)

st.markdown("### Dataset")
st.write(
    f"The approved source is the Mendeley synthetic AWS IAM Policy Configuration Profiles dataset "
    f"shipped with this project. The flattened table contains {int(summary['total_records'])} profiles: "
    f"{int(summary['compliant'])} labelled compliant and {int(summary['misconfigured'])} labelled misconfigured. "
    "The nested JSON file stores the policy documents those features were extracted from. "
    "No live AWS account was scanned, and the application does not ask for AWS credentials."
)
st.write(
    "The dataset generator assigns the compliant or misconfigured label first, then builds a policy "
    "that matches that label. Misconfigured profiles are created by injecting one or more vulnerability "
    "patterns. The label is therefore not discovered after the fact. It is the instruction the generator followed."
)

prod_mismatch = int(
    ((profiles["environment"] == "prod") != (profiles["is_prod"] == 1)).sum()
)
st.write(
    f"In the shipped table, is_prod disagrees with environment == prod in {prod_mismatch} row(s). "
    "Both columns are still model inputs, so the production signal is encoded twice. "
    "That is redundant design, not target leakage. The target column, the vulnerability tags, "
    "the profile ID and the entity name are excluded from every model call."
)

st.plotly_chart(
    count_bars(
        ["Training", "Held-out test"],
        [800, 200],
        "Train and held-out partition sizes",
        ["#3B82F6", "#22D3EE"],
        denominator=1000,
        scope_label="in the labelled dataset",
    ),
    width="stretch",
)
st.caption("The 800 and 200 counts are the reconstructed stratified split. They are not a sample drawn on this page.")

st.markdown("### Features, split and models")
st.write(
    "Twenty-one features are saved in models/feature_columns.joblib. "
    "Categorical entity type and environment are one-hot encoded inside each pipeline. "
    "The other columns are standardised inside the same pipeline. "
    "The dashboard passes the raw columns through and does not encode them a second time."
)
st.write(
    "The notebook split is a stratified 80/20 division with random_state 42. "
    f"This application reconstructs that split. The SHA-256 digest of the sorted held-out profile IDs is `{HELDOUT_PROFILE_ID_SHA256}`."
)
st.write(
    "Four pipelines were fitted on the training partition only and saved with scikit-learn 1.9.1: "
    "logistic regression, a class-weighted decision tree, a class-weighted random forest of 200 trees, "
    "and gradient boosting with 100 trees and a learning rate of 0.1. "
    "This dashboard loads those files. It does not refit them during ordinary use, and it does not tune them on the test set."
)

left, right = st.columns(2)
with left:
    st.markdown("**Training-set cross-validation, as saved**")
    st.dataframe(cv_table, width="stretch", hide_index=True)
with right:
    st.markdown("**Held-out test metrics, calculated now at threshold 0.50**")
    st.dataframe(
        live[live["Model"] != "Rule-based baseline"][
            ["Model", "Accuracy", "Precision", "Recall", "F1", "False negatives", "False positives"]
        ],
        width="stretch",
        hide_index=True,
    )
held_out_leader = (
    live[live["Model"] != "Rule-based baseline"].sort_values("F1", ascending=False).iloc[0]["Model"]
)
st.caption(
    "The cross-validation ranking and the single held-out ranking do not have to agree. "
    "Random Forest leads mean cross-validation F1, and that is why it is the selected model. "
    f"On this 200-row split, {held_out_leader} "
    "has the highest observed positive-class F1. "
    "That held-out observation was not used to choose the model. "
    "The cross-validation gap between Random Forest and Gradient Boosting is smaller than "
    "Random Forest's F1 standard deviation, so the project does not claim statistical superiority."
)

st.markdown("### How a model was selected")
st.write(
    "The notebook selected Random Forest because it had the highest mean F1 across five stratified "
    "folds of the training partition. That is a balanced-performance rule. It is not a claim that "
    "the forest is uniformly best. Logistic regression is the precision leader in that same table "
    "and is the more interpretable linear model. Gradient boosting has the tightest F1 standard deviation. "
    "The decision tree is the most rule-like and also the weakest cross-validation F1, and it memorises "
    "the training partition. The comparison page lets a reader switch the objective and see which "
    "of those statements the measurements support. Interpretability remains a qualitative reason."
)

st.markdown("### Metrics")
st.write(
    "Accuracy is the share of profiles whose synthetic label matches the prediction. "
    "Precision, recall and F1 use the misconfigured class as the positive class. "
    "Recall is the share of labelled synthetic misconfigurations the model finds. "
    "A false negative is a missed threat. A false positive is a false alarm. "
    "Because 700 of 1,000 profiles are compliant, accuracy can look strong while recall stays incomplete. "
    "A classifier that called every profile compliant would score 0.70 accuracy and detect nothing."
)
st.write(
    "The default decision rule is the saved model's predict() method, equivalent to a 0.50 score threshold. "
    "The sidebar can move that threshold. Those results are labelled threshold-adjusted and are not substituted for the benchmark."
)

st.markdown("### Computational benchmarking")
st.write(
    "Detection time was measured separately and stored under research_results/detection_time_evaluation. "
    "The Model Comparison page reads those tables. It does not rerun the timers. "
    "The recorded times are local elapsed times for loading and scoring feature rows that were already in memory. "
    "They do not include IAM API calls, network latency, or raw JSON extraction, and they were not used to change the Random Forest selection."
)

st.markdown("### Research integrity")
st.write(
    "The held-out profile-ID digest is checked above. "
    "A separate note, RESEARCH_INTEGRITY_VERIFICATION.md, compares the current risk engine with the archived protected copy. "
    "The scoring weights, severity thresholds and score cap were unchanged. "
    "This presentation redesign does not retrain a model, edit the notebook, or replace a published result table."
)

st.markdown("### Risk scoring")
st.write(
    "After detection, the notebook assigns an illustrative score: full administrator access 30, "
    "public principal 25, PassRole wildcard 20, any privilege-escalation action 20, wildcard resource 10, "
    "wildcard action 10, MFA disabled 10, and production 5. The score is capped at 100. "
    "Low is 0–19, Medium 20–39, High 40–69 and Critical 70–100. "
    "The score does not enter the model, and the model probability does not enter the score."
)

st.markdown("### What the audit checked")
st.write(
    "Before the dashboard was built, the four joblib pipelines were loaded with the installed "
    "scikit-learn 1.9.1. Each pipeline contains its preprocessor and classifier. "
    "Their feature names match the saved schema and the CSV. "
    "Predicting the reconstructed test partition produces different decisions across the four models, "
    "so a model switch changes the dashboard. "
    "The training and test profile IDs do not overlap. "
    "Benchmark functions refuse a frame that is not marked as held-out test data."
)

st.markdown("### Limitations")
st.markdown(
    """
- The policies are synthetic. A result here is not a measured detection rate for real AWS organisations.
- Because the generator writes the label before the policy, models may be recognising the generator's rules. Features that never occur in the compliant class are close to a copy of the label.
- One 200-profile test split is noisy. A different seed could reorder the models. Cross-validation standard deviations are reported for that reason.
- Decision-tree and random-forest training accuracy can reach 1.0. That is memorisation of the training profiles, which is why training accuracy is not the selection metric.
- predict_proba scores are not calibrated probabilities of a real incident.
- Global permutation importance does not explain an individual decision. No local attribution method is fitted.
- The risk bands are a teaching heuristic. They have not been validated against incident loss. Detecting every High and Critical profile on this split is not an external validation of those bands.
- Wildcard action and wildcard resource flags do not read Allow versus Deny. A defensive Deny of s3:* on Resource * can raise the same flags as an over-broad Allow.
- Vulnerability annotations are stored for analysis. They are not model inputs, and they are not used to produce the operational remediation.
- The study does not scan a live account, and it must not be presented as a penetration test or a compliance attestation.
"""
)

st.markdown("### Ethical considerations")
st.write(
    "The synthetic records contain invented account identifiers so that the policy shape can be studied "
    "without customer data. This application never asks for AWS keys, and it refuses to load uploaded "
    "model files. A false negative in a real deployment would leave an overly permissive identity in place. "
    "This prototype is not a control that should be trusted with that decision. "
    "Readers should describe the findings as a synthetic benchmark with a known generator, "
    "including the cases where the models disagree."
)

st.markdown("### Supervisor demonstration, in short")
st.markdown(
    """
1. Stay on the held-out scope and the 0.50 threshold. Note the research banner.
2. On Security Overview, change the sidebar model and watch the flagged count, accuracy and F1 change.
3. On Model Evaluation, read the plain-English model card, the confusion matrix, and then move the threshold. The page keeps the 0.50 benchmark visible beside the adjusted result.
4. On Model Comparison, switch the chart metric to Recall. Read why accuracy is a weak security objective, then change the recommendation objective. The balanced-performance choice follows cross-validation, and it does not claim the forest is statistically superior to gradient boosting.
5. On the IAM Scanner, open one training profile and one held-out profile. The partition warning is the difference. Upload a CSV only if it uses the training columns.
6. On Risk Prioritisation, filter to Critical and export the filtered rows. The score explanation lists the contributing points.
7. On Policy Explorer, compare the JSON, the generator tags and the model prediction. The tags are ground truth, not a model explanation.
8. On Explainable AI, read the permutation chart and the statement that it is global. The false-negative table is the operational miss.
9. Return here if a result needs the dataset caveat: the label was assigned before the policy was written.
"""
)
