"""Reusable dashboard widgets. Presentation only; scores come from the caller."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.data_loader import load_policy_index
from src.explanations import prediction_narrative
from src.findings import (
    ENTITY_TYPE_OPTIONS,
    ENVIRONMENT_OPTIONS,
    PREDICTION_OPTIONS,
    RISK_OPTIONS,
    SORT_OPTIONS,
    SORT_RISK_DESC,
    filter_findings,
    guidance_sections,
    score_breakdown,
    security_indicators,
)
from src.validation import csv_export

RISK_BADGE = {
    "Low": "green",
    "Medium": "yellow",
    "High": "orange",
    "Critical": "red",
}
PREDICTION_BADGE = {
    "Compliant": "blue",
    "Misconfigured": "violet",
}

FINDINGS_RENAME = {
    "profile_id": "Profile ID",
    "entity_name": "Entity name",
    "entity_type": "Entity type",
    "environment": "Environment",
    "prediction_label": "Model prediction",
    "misconfiguration_score": "Misconfiguration score",
    "risk_score": "Heuristic risk score",
    "risk_level": "Risk severity",
}


def render_metric_grid(items: list[dict], *, min_width: int = 240) -> None:
    """Equal cards that wrap instead of squeezing labels onto one clipped line."""
    with st.grid(columns="auto", min_column_width=min_width, gap="small"):
        for item in items:
            st.metric(
                item["label"],
                item["value"],
                help=item.get("help"),
                icon=item.get("icon"),
                border=True,
                height="stretch",
            )


def render_risk_legend() -> None:
    with st.container(horizontal=True, gap="small"):
        st.badge("Low 0–19", color="green", help="Heuristic band. Not a model prediction.")
        st.badge("Medium 20–39", color="yellow", help="Heuristic band. Not a model prediction.")
        st.badge("High 40–69", color="orange", help="Heuristic band. Not a model prediction.")
        st.badge("Critical 70–100", color="red", help="Heuristic band. Not a model prediction.")
    st.caption(
        "These colours are reserved for the heuristic risk bands. "
        "Model predictions use a separate blue and violet."
    )


def _option_list(preferred: list[str], observed: pd.Series) -> list[str]:
    extra = [
        str(value)
        for value in sorted(observed.dropna().astype(str).unique())
        if str(value) not in preferred
    ]
    return [*preferred, *extra]


def _selected_row(state) -> int | None:
    selection = getattr(state, "selection", None)
    if selection is None:
        return None
    rows = getattr(selection, "rows", None)
    if rows is None and isinstance(selection, dict):
        rows = selection.get("rows")
    if not rows:
        return None
    return int(rows[0])


def _field_table(pairs: list[tuple[str, str]]) -> None:
    st.dataframe(
        pd.DataFrame(pairs, columns=["Field", "Value"]),
        width="stretch",
        hide_index=True,
    )


def render_profile_detail(record: pd.Series, model_name: str, threshold: float) -> None:
    """Inline detail for the profile selected in the findings table."""
    active_model = str(record["model_name"]) if "model_name" in record.index else model_name
    active_threshold = (
        float(record["decision_threshold"]) if "decision_threshold" in record.index else float(threshold)
    )
    prediction = str(record["prediction_label"])
    risk_level = str(record["risk_level"])
    score = float(record["misconfiguration_score"])
    risk_score = float(record["risk_score"])

    with st.container(border=True):
        st.subheader(str(record["entity_name"]), anchor=False)
        st.caption(f"Profile {record['profile_id']}")
        with st.container(horizontal=True, gap="small"):
            st.badge(
                prediction,
                color=PREDICTION_BADGE.get(prediction, "gray"),
                icon=":material/policy:",
                help="Class assigned by the selected model at the active threshold. This is not the heuristic risk band.",
            )
            st.badge(
                f"Model score {score:.3f}",
                color="gray",
                help=(
                    "Uncalibrated model output for the misconfigured class. "
                    "It is not a verified confidence and it is not the probability of a real incident."
                ),
            )
            st.badge(
                risk_level,
                color=RISK_BADGE.get(risk_level, "gray"),
                icon=":material/priority_high:",
                help="Heuristic risk band from the notebook weights. It is separate from the model prediction.",
            )
            st.badge(
                f"Heuristic {risk_score:.0f} / 100",
                color=RISK_BADGE.get(risk_level, "gray"),
                help="Recorded heuristic score after the 100-point cap.",
            )

        profile_col, model_col = st.columns(2, gap="medium")
        with profile_col:
            st.markdown("##### Profile information")
            partition = str(record["partition"]) if "partition" in record.index else ""
            partition_text = {
                "training": "Training partition. This profile was available when the models were fitted.",
                "held_out_test": "Held-out test partition. This profile was not used for training.",
            }.get(partition, "Partition not recorded on this row.")
            policy = load_policy_index().get(str(record["profile_id"]))
            policy_name = "Not available"
            if isinstance(policy, dict) and policy.get("policy_name"):
                policy_name = str(policy["policy_name"])
            _field_table(
                [
                    ("Profile ID", str(record["profile_id"])),
                    ("Entity name", str(record["entity_name"])),
                    ("Entity type", str(record["entity_type"])),
                    ("Environment", str(record["environment"])),
                    ("Policy name", policy_name),
                    ("Statements", _count(record, "num_statements")),
                    ("Allow statements", _count(record, "num_allow")),
                    ("Deny statements", _count(record, "num_deny")),
                    ("Partition", partition_text),
                ]
            )
        with model_col:
            st.markdown("##### Model assessment")
            _field_table(
                [
                    ("Selected model", active_model),
                    ("Predicted class", prediction),
                    ("Misconfiguration score", f"{score:.3f}"),
                    ("Active decision threshold", f"{active_threshold:.2f}"),
                ]
            )
            st.caption(
                prediction_narrative(int(record["prediction"]), score, active_threshold)
            )
            st.caption(
                "The score is the model's uncalibrated output. "
                "Do not read it as a verified confidence or as the probability of a real-world incident."
            )

        st.markdown("##### Risk assessment")
        breakdown = score_breakdown(record)
        if breakdown["factors"]:
            st.dataframe(
                pd.DataFrame(breakdown["factors"])[["factor", "points", "detail"]],
                width="stretch",
                hide_index=True,
                column_config={
                    "factor": st.column_config.TextColumn("Triggered factor"),
                    "points": st.column_config.NumberColumn("Weight", format="%d"),
                    "detail": st.column_config.TextColumn("What was observed"),
                },
            )
        else:
            st.info("No weighted heuristic factor contributed. The recorded score is 0.")
        if breakdown["capped"]:
            st.warning(breakdown["note"])
        else:
            st.caption(breakdown["note"])
        st.caption(
            "Each weight above is the notebook contribution of that factor. "
            "Privilege escalation adds 20 once, however many such actions are present. "
            "These points are not model attributions."
        )

        st.markdown("##### Security indicators")
        st.caption(
            "These are feature values stored for this profile. "
            "A present flag is an observation. It is not, by itself, a confirmed vulnerability."
        )
        st.dataframe(
            pd.DataFrame(security_indicators(record)),
            width="stretch",
            hide_index=True,
            column_config={
                "indicator": "Indicator",
                "observed": "Observed value",
                "note": "What this records",
            },
        )

        st.markdown("##### Remediation guidance")
        st.caption(
            "Recommendations below follow the heuristic factors that are present. "
            "They do not use the generator's vulnerability tags."
        )
        guidance = guidance_sections(record)
        for line in guidance["operational"]:
            st.markdown(f"- {line}")

        if guidance["labelled"]:
            st.markdown("##### Retrospective evaluation evidence")
            st.caption(
                "The synthetic label and generator tags below were written by the dataset generator. "
                "They are not model outputs, and they were not used to write the remediation above. "
                "A live review of an unseen profile would not have this section."
            )
            if "synthetic_label" in record.index:
                st.markdown(f"- Synthetic label: **{record['synthetic_label']}**.")
            elif "label" in record.index:
                label = "Misconfigured" if int(record["label"]) == 1 else "Compliant"
                st.markdown(f"- Synthetic label: **{label}**.")
            if guidance["tags"]:
                st.markdown("- Generator vulnerability tags:")
                for tag in guidance["tags"]:
                    st.markdown(f"  - `{tag}`")
            else:
                st.markdown("- The generator recorded no vulnerability tags.")
            if partition == "training":
                st.caption(
                    "This profile is in the training partition. "
                    "A match between the label and the prediction is not a held-out result."
                )

        with st.expander("Policy inspection — original IAM JSON"):
            if not isinstance(policy, dict):
                st.info(
                    "The original IAM JSON policy is not available for this profile. "
                    "The assessment uses the extracted feature columns only."
                )
            else:
                st.caption(
                    "Formatted synthetic policy document. Account identifiers in this file are not live credentials."
                )
                st.json(
                    {
                        "policy_name": policy.get("policy_name"),
                        "created_at": policy.get("created_at"),
                        "context": policy.get("context", {}),
                        "policy_document": policy.get("policy_document", {}),
                    }
                )

        st.markdown("##### Explainability")
        explain_left, explain_mid, explain_right = st.columns(3, gap="medium")
        with explain_left:
            st.markdown("**Observed indicators**")
            st.caption(
                "The security-indicator table lists feature values that were extracted from the profile. "
                "Those values are observations, not a model explanation."
            )
        with explain_mid:
            st.markdown("**Heuristic contributions**")
            st.caption(
                "The risk table lists the notebook weights that fired. "
                "That arithmetic is separate from the model and is not a SHAP attribution."
            )
        with explain_right:
            st.markdown("**Model explanation**")
            st.caption(
                f"{active_model} predicted {prediction.lower()} because the misconfiguration score "
                f"{score:.3f} is {'at or above' if score >= active_threshold else 'below'} "
                f"the threshold {active_threshold:.2f}. "
                "This application does not compute SHAP values or any other local feature attribution. "
                "Permutation importance on the Explainable AI page is a global measure and is not the reason for this profile."
            )


def _count(record: pd.Series, column: str) -> str:
    if column not in record.index or pd.isna(record[column]):
        return "Not recorded"
    return str(int(record[column]))


def render_findings_explorer(
    assessed: pd.DataFrame,
    *,
    key_prefix: str,
    default_predictions: list[str],
    model_name: str,
    threshold: float,
) -> None:
    """Searchable findings table and inline detail. Does not change benchmark inputs."""
    st.subheader("Priority findings", anchor=False)
    st.caption(
        "Filters apply only to this table. "
        "KPI cards and charts on this page stay on the full selected scope."
    )

    environments = _option_list(ENVIRONMENT_OPTIONS, assessed["environment"])
    entity_types = _option_list(ENTITY_TYPE_OPTIONS, assessed["entity_type"])
    _ensure_filter_state(key_prefix, default_predictions, environments, entity_types)

    def _clear() -> None:
        st.session_state[f"{key_prefix}_levels"] = list(RISK_OPTIONS)
        st.session_state[f"{key_prefix}_preds"] = list(default_predictions)
        st.session_state[f"{key_prefix}_envs"] = list(environments)
        st.session_state[f"{key_prefix}_types"] = list(entity_types)
        st.session_state[f"{key_prefix}_query"] = ""
        st.session_state[f"{key_prefix}_sort"] = SORT_RISK_DESC

    with st.container(horizontal=True, vertical_alignment="center", gap="small"):
        st.button(
            "Clear filters",
            key=f"{key_prefix}_clear",
            on_click=_clear,
            icon=":material/filter_alt_off:",
        )

    level_col, pred_col, env_col, type_col = st.columns(4, gap="small")
    levels = level_col.multiselect(
        "Risk level",
        options=RISK_OPTIONS,
        key=f"{key_prefix}_levels",
        help="Heuristic severity. This does not change the model prediction.",
    )
    predictions = pred_col.multiselect(
        "Model prediction",
        options=PREDICTION_OPTIONS,
        key=f"{key_prefix}_preds",
        help="Class assigned by the selected model. This is not the synthetic ground-truth label.",
    )
    chosen_env = env_col.multiselect(
        "Environment",
        options=environments,
        key=f"{key_prefix}_envs",
    )
    chosen_types = type_col.multiselect(
        "Entity type",
        options=entity_types,
        key=f"{key_prefix}_types",
    )
    search_col, sort_col = st.columns([2, 1], gap="small")
    query = search_col.text_input(
        "Search profile ID or entity name",
        key=f"{key_prefix}_query",
        placeholder="Profile ID or entity name",
        help="Literal match. A dot is not treated as a wildcard.",
    )
    sort_by = sort_col.selectbox(
        "Sort",
        SORT_OPTIONS,
        key=f"{key_prefix}_sort",
        help="Risk-score order uses the recorded heuristic score.",
    )

    try:
        view = filter_findings(
            assessed,
            risk_levels=levels,
            environments=chosen_env,
            entity_types=chosen_types,
            predictions=predictions,
            query=query,
            sort_by=sort_by,
        )
    except ValueError as exc:
        st.error(str(exc))
        return

    st.caption(f"{len(view):,} of {len(assessed):,} profiles in the current scope match these filters.")
    if view.empty:
        st.info("No profiles match these filters. Clear the filters or widen the selection.")
        return

    shown = view.loc[:, list(FINDINGS_RENAME)].rename(columns=FINDINGS_RENAME)
    state = st.dataframe(
        shown,
        width="stretch",
        hide_index=True,
        height=420,
        on_select="rerun",
        selection_mode="single-row",
        key=f"{key_prefix}_table",
        column_config={
            "Profile ID": st.column_config.TextColumn("Profile ID", width=300),
            "Entity name": st.column_config.TextColumn("Entity name", width=230),
            "Entity type": st.column_config.TextColumn("Entity type", width=110),
            "Environment": st.column_config.TextColumn("Environment", width=120),
            "Model prediction": st.column_config.TextColumn(
                "Model prediction",
                help="Selected model class at the active threshold. Not the ground-truth label.",
                width=160,
            ),
            "Misconfiguration score": st.column_config.NumberColumn(
                "Misconfiguration score",
                format="%.3f",
                width=180,
                help="Uncalibrated model score for the misconfigured class. Not an incident probability.",
            ),
            "Heuristic risk score": st.column_config.ProgressColumn(
                "Heuristic risk score",
                min_value=0,
                max_value=100,
                format="%.0f",
                width=170,
                help="Notebook heuristic after the cap of 100. Separate from the model score.",
            ),
            "Risk severity": st.column_config.TextColumn(
                "Risk severity",
                width=130,
                help="Low 0–19, Medium 20–39, High 40–69, Critical 70–100.",
            ),
        },
    )
    export_columns = [
        column
        for column in (
            "profile_id",
            "entity_name",
            "entity_type",
            "environment",
            "partition",
            "model_name",
            "prediction_label",
            "misconfiguration_score",
            "decision_threshold",
            "risk_score",
            "risk_level",
            "risk_factors",
            "synthetic_label",
        )
        if column in view.columns
    ]
    st.download_button(
        "Download matching profiles",
        data=csv_export(view[export_columns]),
        file_name=f"{key_prefix}_findings.csv",
        mime="text/csv",
        icon=":material/download:",
        key=f"{key_prefix}_download",
    )

    index = _selected_row(state)
    st.markdown("##### Selected profile")
    if index is None or index < 0 or index >= len(view):
        st.info("Select a row in the table to open its profile, risk breakdown, and remediation here.")
        return
    render_profile_detail(view.iloc[index], model_name, threshold)


def _ensure_filter_state(
    key_prefix: str,
    default_predictions: list[str],
    environments: list[str],
    entity_types: list[str],
) -> None:
    st.session_state.setdefault(f"{key_prefix}_levels", list(RISK_OPTIONS))
    st.session_state.setdefault(f"{key_prefix}_preds", list(default_predictions))
    st.session_state.setdefault(f"{key_prefix}_envs", list(environments))
    st.session_state.setdefault(f"{key_prefix}_types", list(entity_types))
    st.session_state.setdefault(f"{key_prefix}_query", "")
    st.session_state.setdefault(f"{key_prefix}_sort", SORT_RISK_DESC)
