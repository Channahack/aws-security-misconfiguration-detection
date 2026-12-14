"""Shared Streamlit layout pieces. No figures are computed at import time."""

from __future__ import annotations

import streamlit as st

from src.assessment import assess_profiles
from src.data_loader import profiles_for_scope
from src.schema import (
    ALL_PROFILES_SCOPE,
    DEFAULT_MODEL,
    DEFAULT_THRESHOLD,
    HELD_OUT_SCOPE,
    MODEL_NAMES,
)

RESEARCH_NOTICE = (
    "Research prototype — results are based on synthetic AWS IAM configurations "
    "and do not represent a live AWS security assessment."
)


def init_state() -> None:
    st.session_state.setdefault("selected_model", DEFAULT_MODEL)
    st.session_state.setdefault("decision_threshold", DEFAULT_THRESHOLD)
    st.session_state.setdefault("assessment_scope", HELD_OUT_SCOPE)


def selected_model() -> str:
    init_state()
    return st.session_state.selected_model


def decision_threshold() -> float:
    init_state()
    return float(st.session_state.decision_threshold)


def assessment_scope() -> str:
    init_state()
    return st.session_state.assessment_scope


def scope_is_benchmark() -> bool:
    return assessment_scope() == HELD_OUT_SCOPE and abs(decision_threshold() - DEFAULT_THRESHOLD) < 1e-9


@st.cache_data(show_spinner=False)
def cached_assessment(scope: str, model_name: str, threshold: float):
    return assess_profiles(profiles_for_scope(scope), model_name, threshold)


def load_assessment():
    """Return the cached assessment for the sidebar controls, or stop on failure."""
    try:
        with st.spinner("Scoring profiles with the saved model..."):
            return cached_assessment(assessment_scope(), selected_model(), decision_threshold())
    except Exception as exc:
        st.error(
            "The assessment could not be completed. The saved models and the dataset were not changed. "
            f"Details: {exc}"
        )
        st.stop()


def research_notice() -> None:
    st.info(RESEARCH_NOTICE, icon=":material/science:")


def page_header(title: str, lede: str) -> None:
    st.markdown('<div class="page-kicker">AWS Cloud Security Intelligence</div>', unsafe_allow_html=True)
    st.title(title, anchor=False)
    st.markdown(lede)
    render_status_strip()
    research_notice()


def render_status_strip() -> None:
    """Shell indicators. These describe the loaded study, not a live SOC feed."""
    mode = "Benchmark mode" if scope_is_benchmark() else "Exploratory mode"
    mode_class = "chip-benchmark" if scope_is_benchmark() else "chip-explore"
    threshold = decision_threshold()
    threshold_name = "0.50" if abs(threshold - DEFAULT_THRESHOLD) < 1e-9 else f"{threshold:.2f}"
    chips = [
        ("Model", selected_model(), ""),
        ("Scope", assessment_scope(), ""),
        ("Threshold", threshold_name, ""),
        ("Mode", mode, mode_class),
        ("Dataset", "Loaded", ""),
        ("Assessment", "Ready", ""),
    ]
    parts = []
    for label, value, extra in chips:
        parts.append(
            f'<span class="chip {extra}"><span class="k">{label}</span>{value}</span>'
        )
    st.markdown(f'<div class="status-row">{"".join(parts)}</div>', unsafe_allow_html=True)


def context_banners() -> None:
    if scope_is_benchmark():
        st.success(
            "Benchmark mode. Figures use the 200 held-out profiles at the default 0.50 threshold. "
            "Those profiles were not used to train the models."
        )
        return
    reasons = []
    if assessment_scope() == ALL_PROFILES_SCOPE:
        reasons.append("the scope includes the 800 training profiles")
    if abs(decision_threshold() - DEFAULT_THRESHOLD) >= 1e-9:
        reasons.append(
            f"the decision threshold is {decision_threshold():.2f} rather than 0.50"
        )
    detail = " and ".join(reasons) if reasons else "the current controls differ from the benchmark"
    st.warning(
        "Exploratory mode. "
        + detail[0].upper()
        + detail[1:]
        + ". Accuracy, precision, recall, F1, false positives and false negatives "
        "on this view are not the dissertation benchmark."
    )


def choose_model(prefix: str) -> None:
    """Page-level model switch. Shares state with the sidebar control."""

    def _choose(name: str) -> None:
        st.session_state.selected_model = name

    st.caption("The same model is stored for every page.")
    with st.container(horizontal=True, gap="small"):
        current = selected_model()
        for name in MODEL_NAMES:
            st.button(
                name,
                key=f"{prefix}_{name}",
                type="primary" if name == current else "secondary",
                on_click=_choose,
                args=(name,),
                wrap=True,
                icon=":material/model_training:" if name == current else None,
            )


def render_sidebar() -> None:
    st.sidebar.markdown(
        """
        <div class="brand">
          <div class="brand-mark" aria-hidden="true">
            <svg width="20" height="20" viewBox="0 0 24 24" fill="none">
              <path d="M12 2.5 19.5 6v6.2c0 4.4-3.1 7.6-7.5 9.3C7.6 19.8 4.5 16.6 4.5 12.2V6L12 2.5Z" stroke="#22D3EE" stroke-width="1.6"/>
              <path d="M8.5 12.1 11 14.5 15.7 9.4" stroke="#22D3EE" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
          </div>
          <div>
            <div class="brand-kicker">Historical experimental evidence</div>
            <div class="brand-title">AWS Cloud Security Intelligence</div>
          </div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.sidebar.caption("Research mode. Saved evidence only. IAM controls below apply to the machine-learning pages and do not scan AWS.")
    st.sidebar.subheader("Assessment controls")
    st.sidebar.selectbox(
        "Detection model",
        MODEL_NAMES,
        key="selected_model",
        help="Every page recalculates predictions with the saved pipeline you select.",
    )
    st.sidebar.slider(
        "Decision threshold",
        min_value=0.05,
        max_value=0.95,
        step=0.05,
        key="decision_threshold",
        help=(
            "A profile is flagged when its misconfiguration score is at or above this value. "
            "0.50 reproduces the models' default predict() benchmark. "
            "The score is not a calibrated real-world probability."
        ),
    )
    st.sidebar.radio(
        "Assessment scope",
        [HELD_OUT_SCOPE, ALL_PROFILES_SCOPE],
        key="assessment_scope",
        help=(
            "The held-out test set is the 200 profiles the models did not train on. "
            "All labelled profiles also includes those 800 training records."
        ),
    )
    mode = "Benchmark mode" if scope_is_benchmark() else "Exploratory mode"
    threshold_name = (
        "0.50"
        if abs(decision_threshold() - DEFAULT_THRESHOLD) < 1e-9
        else f"{decision_threshold():.2f}"
    )
    st.sidebar.caption(
        f"{mode}. Model: {selected_model()}. Threshold: {threshold_name}. Scope: {assessment_scope()}."
    )


SCOPES = (HELD_OUT_SCOPE, ALL_PROFILES_SCOPE)
