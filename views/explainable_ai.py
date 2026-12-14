"""Global explanations from the saved models. Local attributions are not claimed."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import streamlit as st

from src.charts import grouped_class_rates, importance_bars
from src.data_loader import class_feature_rates, held_out_test
from src.evaluation import error_examples
from src.explanations import (
    FEATURE_GUIDE,
    RISK_EXAMPLES,
    load_or_compute_permutation,
)
from src.model_service import transformed_importance
from src.ui import context_banners, decision_threshold, page_header, selected_model

page_header(
    "Explainable AI",
    "Permutation importance shows which original features the selected model relies on across the held-out test set. It does not prove why one profile was classified as it was.",
)
context_banners()
model_name = selected_model()
threshold = decision_threshold()

st.markdown(
    '<div class="callout"><strong>What this page will not claim.</strong> '
    "A global ranking is not a local explanation. "
    "The saved pipelines do not include a per-decision attribution method such as SHAP. "
    "Tree paths also sit behind scaling and one-hot encoding, so a raw decision path would not be a faithful plain-English reason. "
    "Local explanations are therefore not shown.</div>",
    unsafe_allow_html=True,
)

st.markdown("### Global feature importance")
st.caption(
    "The bars rank original features by the mean drop in held-out F1 when each column is shuffled. "
    "That is a global measurement. It is not an explanation of one profile, and it is not a SHAP value."
)
with st.spinner(f"Loading permutation importance for {model_name} on the held-out test set."):
    importance = load_or_compute_permutation(model_name)

st.plotly_chart(
    importance_bars(
        importance,
        "importance_mean",
        "feature",
        f"Permutation importance — {model_name}",
    ),
    width="stretch",
)
st.caption(
    "Each bar is the mean drop in held-out F1 when that original column is shuffled. "
    "The whisker is the standard deviation across repeats. "
    "The result is cached in results/permutation_importance_test.csv so it is not recomputed on every click. "
    "Training profiles are not used."
)

st.markdown("### Interpretation of the leading global features")
st.caption("These cards repeat the stored feature guide. They do not add a local or causal explanation.")
for _, record in importance.head(6).iterrows():
    feature = record["feature"]
    st.markdown(
        f"**{feature}** ({record['importance_mean']:.4f} mean F1 drop). "
        f"{FEATURE_GUIDE.get(feature, '')}"
    )

native = transformed_importance(model_name)
with st.expander("Model-specific global view of the transformed features"):
    if native is None:
        st.write("This estimator does not expose coefficients or impurity importance.")
    else:
        if "coefficient" in native.columns:
            st.markdown(
                "Logistic regression coefficients are weights on the scaled numeric columns "
                "and the one-hot category columns. A positive coefficient pushes toward misconfigured. "
                "This is still a global view of the transformed space."
            )
            st.dataframe(native.head(15), width="stretch", hide_index=True)
        else:
            st.markdown(
                "Impurity importance is how often the transformed feature is used to split trees, "
                "weighted by how much those splits reduce impurity. "
                "It favours features the trees use often. It is not a reason for one prediction, "
                "and it is not the same measurement as permutation importance."
            )
            st.dataframe(native.head(15), width="stretch", hide_index=True)

st.markdown("### Why these IAM patterns matter")
st.caption("This section is security context. It is not a model output.")
for example in RISK_EXAMPLES:
    st.markdown(f"**{example['title']}.** {example['text']}")

st.markdown("### How often indicators appear in the synthetic classes")
st.caption(
    "Calculated from the full labelled dataset as a description of the generator, not as model accuracy."
)
rates = class_feature_rates()
focus = [
    "has_full_admin",
    "has_public_principal",
    "has_passrole_wildcard",
    "has_wildcard_action",
    "has_wildcard_resource",
    "uses_notaction",
    "mfa_enabled",
    "is_prod",
]
st.plotly_chart(
    grouped_class_rates(rates[rates["feature"].isin(focus)], "Indicator rate by synthetic class"),
    width="stretch",
)
exclusive = rates.pivot(index="feature", columns="synthetic_class", values="rate")
exclusive = exclusive[(exclusive["Compliant"] == 0) & (exclusive["Misconfigured"] > 0)]
if exclusive.empty:
    st.write("No binary feature is completely absent from the compliant class.")
else:
    names = ", ".join(exclusive.index.tolist())
    st.write(
        "These indicators never appear on profiles the generator labelled compliant, "
        f"while they do appear on misconfigured profiles: {names}. "
        "A model can lean on that generator rule. That is a property of the synthetic data, "
        "not proof that the same feature would separate real AWS accounts."
    )

st.markdown("### False alarms and missed threats on the held-out set")
st.caption(f"Examples use {model_name} at threshold {threshold:.2f}. Labels are the synthetic ground truth.")
false_positives, false_negatives = error_examples(model_name, threshold)
columns = [
    "profile_id",
    "entity_name",
    "environment",
    "misconfiguration_score",
    "has_full_admin",
    "has_public_principal",
    "has_wildcard_action",
    "has_wildcard_resource",
    "mfa_enabled",
    "vulnerabilities",
]
left, right = st.columns(2)
with left:
    st.markdown("**False positives — compliant profiles that were flagged**")
    if false_positives.empty:
        st.write("This model has no false positives on the held-out set at this threshold.")
    else:
        st.dataframe(false_positives[columns], width="stretch", hide_index=True)
        st.caption(
            "An analyst would be asked to review a policy the generator marked acceptable. "
            "That costs time. It does not, by itself, mean the policy is harmless in a real account."
        )
with right:
    st.markdown("**False negatives — misconfigured profiles that were missed**")
    if false_negatives.empty:
        st.write("This model has no false negatives on the held-out set at this threshold.")
    else:
        st.dataframe(false_negatives[columns], width="stretch", hide_index=True)
        st.caption(
            "These identities stay unmarked. In an operational review that is the more serious error, "
            "because the synthetic weakness would not be queued for remediation."
        )

st.caption(
    f"The held-out partition contains {len(held_out_test())} profiles. "
    "Changing the model or the threshold changes these examples."
)
