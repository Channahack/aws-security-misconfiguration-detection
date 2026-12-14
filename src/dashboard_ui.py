"""Shared presentation for the historical research dashboard."""

from __future__ import annotations

import streamlit as st

from src.research_dashboard import display_metric, load_findings, rule_catalogue

RESEARCH_MODE = "Historical experimental evidence"


def research_banner() -> None:
    st.markdown(
        f'<div class="mode-banner">Research mode · {RESEARCH_MODE}. '
        "Saved experiments only. No live AWS scan is running.</div>",
        unsafe_allow_html=True,
    )


def page_intro(title: str, lede: str) -> None:
    st.markdown('<div class="page-kicker">AWS Cloud Security Intelligence</div>', unsafe_allow_html=True)
    st.title(title, anchor=False)
    st.markdown(lede)
    research_banner()


@st.cache_data(show_spinner=False)
def cached_findings():
    # The literal is part of the cache key when the loader's evidence labels change.
    _revision = "combined-evaluation-v2"
    del _revision
    return load_findings()


@st.cache_data(show_spinner=False)
def cached_rules():
    return rule_catalogue()


def show_metrics(frame, columns: list[str]) -> None:
    present = [column for column in columns if column in frame.columns]
    visible = frame[present].copy()
    for column in present:
        visible[column] = visible[column].map(display_metric)
    st.dataframe(visible, hide_index=True, width="stretch")


def confusion_table(counts: dict[str, int], *, undefined_note: str) -> None:
    st.dataframe(
        {
            "": ["Registered FAIL", "Registered PASS"],
            "Detector FAIL": [counts["TP"], counts["FP"]],
            "Detector PASS": [counts["FN"], counts["TN"]],
        },
        hide_index=True,
        width="stretch",
    )
    st.caption(f"Excluded non-binary assessments: {counts['excluded']}. {undefined_note}")


def show_saved_figure(path, caption: str) -> None:
    if path.is_file():
        st.image(str(path), caption=caption, width="stretch")
        return
    st.error(f"The saved figure is missing: {path.name}. No replacement figure was drawn.")


def export_frame(frame, name: str) -> None:
    if frame.empty:
        st.info("No rows match the current filters. UNKNOWN and ERROR are not treated as PASS.")
        return
    st.download_button(
        "Export filtered rows as CSV",
        data=frame.to_csv(index=False).encode("utf-8"),
        file_name=name,
        mime="text/csv",
    )
