"""Sort and filter heuristic risk scores beside the selected model's detections."""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pandas as pd
import streamlit as st

from src.charts import LEVEL_COLOURS, donut, horizontal_values, risk_histogram
from src.components import render_findings_explorer, render_metric_grid, render_risk_legend
from src.risk_engine import LEVELS
from src.ui import context_banners, decision_threshold, load_assessment, page_header, selected_model

page_header(
    "Risk prioritisation",
    "The score below is the notebook heuristic. It ranks findings. It does not decide whether the model calls a profile misconfigured.",
)
context_banners()
model_name = selected_model()
threshold = decision_threshold()
assessed = load_assessment()
total = int(len(assessed))

st.info(
    "The model answers whether a profile looks misconfigured. "
    "The heuristic answers how urgently a flagged profile should be reviewed. "
    "A profile can be flagged and still sit in a low band, or sit in a high band while the model calls it compliant. "
    "Bands are Low 0–19, Medium 20–39, High 40–69 and Critical 70–100, capped at 100.",
    icon=":material/priority_high:",
)

weights = pd.DataFrame(
    [
        ["Full administrator access", 30],
        ["Public principal", 25],
        ["PassRole wildcard", 20],
        ["Privilege escalation actions present", 20],
        ["Wildcard resource", 10],
        ["Wildcard action", 10],
        ["MFA disabled", 10],
        ["Production environment", 5],
    ],
    columns=["Factor", "Points"],
)
with st.expander("Heuristic weights used for every score"):
    st.dataframe(weights, width="stretch", hide_index=True)
    st.caption(
        "Privilege-escalation actions add 20 points once, not 20 for each action. "
        "These weights are the dissertation heuristic. They are not an independently validated AWS severity scale."
    )

model_low = int(((assessed["prediction"] == 1) & (assessed["risk_level"] == "Low")).sum()) if total else 0
heuristic_high = (
    int(((assessed["prediction"] == 0) & assessed["risk_level"].isin(["High", "Critical"])).sum())
    if total
    else 0
)
st.subheader("Where the model and the heuristic disagree", anchor=False)
render_metric_grid(
    [
        {
            "label": "Flagged, Low heuristic",
            "value": f"{model_low:,}",
            "help": "The model flags the profile, but the heuristic band is Low.",
            "icon": ":material/south:",
        },
        {
            "label": "Compliant, high heuristic",
            "value": f"{heuristic_high:,}",
            "help": "The model calls the profile compliant, but the heuristic band is High or Critical.",
            "icon": ":material/north:",
        },
    ],
    min_width=280,
)

level_order = [name for name, _low, _high in LEVELS]
level_counts = [int((assessed["risk_level"] == level).sum()) if total else 0 for level in level_order]
band_notes = {
    "Low": "0–19",
    "Medium": "20–39",
    "High": "40–69",
    "Critical": "70–100",
}
cards = []
for level, count in zip(level_order, level_counts):
    cards.append(
        f'<div class="sev-card" style="border-top:2px solid {LEVEL_COLOURS[level]}">'
        f'<div class="sev-label">{level}</div>'
        f'<div class="sev-value">{count:,}</div>'
        f'<div class="sev-note">Heuristic {band_notes[level]}</div>'
        f"</div>"
    )
st.markdown(f'<div class="sev-grid">{"".join(cards)}</div>', unsafe_allow_html=True)
st.caption(
    "These counts are heuristic bands for the current scope. "
    "They are not an externally validated severity measurement, and they do not follow the model threshold."
)

st.subheader("Risk distribution", anchor=False)
st.caption(
    f"Both charts use all {total:,} profiles in the current scope. "
    "Table filters do not change them."
)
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
        risk_histogram(assessed["risk_score"] if total else [], "Heuristic risk-score distribution"),
        width="stretch",
    )

factor_defs = [
    ("Full administrator access", "has_full_admin", "flag"),
    ("Public principal", "has_public_principal", "flag"),
    ("PassRole wildcard", "has_passrole_wildcard", "flag"),
    ("Privilege escalation present", "priv_esc_action_count", "count"),
    ("Wildcard resource", "has_wildcard_resource", "flag"),
    ("Wildcard action", "has_wildcard_action", "flag"),
    ("MFA disabled", "mfa_enabled", "inverse"),
    ("Production environment", "is_prod", "flag"),
]
factor_labels = []
factor_values = []
for label, column, kind in factor_defs:
    if column not in assessed.columns or total == 0:
        count = 0
    elif kind == "count":
        count = int((assessed[column] > 0).sum())
    elif kind == "inverse":
        count = int((assessed[column] == 0).sum())
    else:
        count = int((assessed[column] == 1).sum())
    factor_labels.append(label)
    factor_values.append(count)
st.plotly_chart(
    horizontal_values(
        factor_labels,
        factor_values,
        ["#22D3EE"] * len(factor_labels),
        "Profiles where each heuristic factor is present",
        x_title="Profiles in the current scope",
        text=[f"{value:,}" for value in factor_values],
        height=420,
    ),
    width="stretch",
)
st.caption(
    "This chart counts observations. It does not change the points assigned to each factor. "
    "Privilege escalation is counted once per profile, matching the score."
)

render_findings_explorer(
    assessed,
    key_prefix="risk",
    default_predictions=["Misconfigured", "Compliant"],
    model_name=model_name,
    threshold=threshold,
)
