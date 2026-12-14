"""Plotly charts styled for the dark operations dashboard.

Risk colours are reserved for heuristic severity. Model and prediction
colours stay in a separate blue palette so the two are not confused.
"""

from __future__ import annotations

import pandas as pd
import plotly.graph_objects as go

MODEL_COLOURS = {
    "Logistic Regression": "#3B82F6",
    "Decision Tree": "#A78BFA",
    "Random Forest": "#22D3EE",
    "Gradient Boosting": "#10B981",
    "Rule-based baseline": "#64748B",
    "Rule-based detector": "#64748B",
}

LEVEL_COLOURS = {
    "Low": "#22C55E",
    "Medium": "#EAB308",
    "High": "#F97316",
    "Critical": "#EF4444",
}

PREDICTION_COLOURS = {
    "Compliant": "#3B82F6",
    "Misconfigured": "#A78BFA",
}

_FONT = 'Inter, "Segoe UI", sans-serif'
_TEXT = "#F1F5F9"
_MUTED = "#94A3B8"
_GRID = "rgba(36, 48, 71, 0.9)"


def _layout(title: str, height: int, *, margin: dict | None = None) -> dict:
    return dict(
        title=dict(text=title, x=0, xanchor="left", font=dict(size=16, color=_TEXT)),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(color=_MUTED, family=_FONT, size=13),
        height=height,
        margin=margin or dict(l=16, r=16, t=56, b=16),
        legend=dict(orientation="h", yanchor="bottom", y=1.02, x=0),
        autosize=True,
    )


def empty_chart(message: str, title: str = "No data") -> go.Figure:
    figure = go.Figure()
    figure.update_layout(**_layout(title, 280))
    figure.add_annotation(
        text=message,
        showarrow=False,
        font=dict(size=14, color=_TEXT),
        xref="paper",
        yref="paper",
        x=0.5,
        y=0.5,
    )
    figure.update_xaxes(visible=False)
    figure.update_yaxes(visible=False)
    return figure


def metric_bars(frame: pd.DataFrame, metric: str, title: str) -> go.Figure:
    if frame.empty:
        return empty_chart("No model metrics are available to chart.", title)
    colours = [MODEL_COLOURS.get(name, "#3ec6e0") for name in frame["Model"]]
    figure = go.Figure(
        go.Bar(
            y=frame["Model"],
            x=frame[metric],
            orientation="h",
            marker_color=colours,
            text=[f"{value:.3f}" for value in frame[metric]],
            textposition="outside",
            cliponaxis=False,
            hovertemplate="%{y}<br>" + metric + ": %{x:.4f}<extra></extra>",
        )
    )
    figure.update_layout(**_layout(title, 420, margin=dict(l=16, r=48, t=56, b=16)))
    figure.update_xaxes(
        range=[0, 1.22],
        gridcolor=_GRID,
        title=metric,
        automargin=True,
    )
    figure.update_yaxes(autorange="reversed", automargin=True)
    return figure


def count_bars(
    labels: list[str],
    values: list[int],
    title: str,
    colours: list[str],
    *,
    denominator: int | None = None,
    scope_label: str = "in this scope",
) -> go.Figure:
    if not labels:
        return empty_chart("Nothing to chart.", title)
    total = int(denominator if denominator is not None else sum(values))
    percents = [f"{(value / total):.1%}" if total else "n/a" for value in values]
    figure = go.Figure(
        go.Bar(
            x=labels,
            y=values,
            marker_color=colours,
            text=[f"{value} ({percent})" for value, percent in zip(values, percents)],
            textposition="outside",
            cliponaxis=False,
            customdata=percents,
            hovertemplate=(
                "%{x}<br>%{y} of "
                + f"{total} profiles {scope_label}"
                + " (%{customdata})<extra></extra>"
            ),
        )
    )
    peak = max(values) if values else 0
    figure.update_layout(**_layout(title, 400, margin=dict(l=16, r=16, t=56, b=16)))
    figure.update_yaxes(
        gridcolor=_GRID,
        title="Profiles",
        range=[0, max(peak * 1.32, 1)],
        automargin=True,
    )
    figure.update_xaxes(automargin=True)
    return figure


def confusion_heatmap(metrics: dict, title: str) -> go.Figure:
    matrix = [
        [metrics["true_negative"], metrics["false_positive"]],
        [metrics["false_negative"], metrics["true_positive"]],
    ]
    total = sum(sum(row) for row in matrix)
    share = [
        [f"{(value / total):.1%} of {total} labelled profiles" if total else "n/a" for value in row]
        for row in matrix
    ]
    figure = go.Figure(
        go.Heatmap(
            z=matrix,
            x=["Predicted compliant", "Predicted misconfigured"],
            y=["Actually compliant", "Actually misconfigured"],
            text=matrix,
            texttemplate="%{text}",
            textfont=dict(size=16, color="#F4F7FB"),
            customdata=share,
            colorscale=[[0, "#111827"], [1, "#22D3EE"]],
            showscale=False,
            hovertemplate=(
                "Actual: %{y}<br>Predicted: %{x}<br>Count: %{z}<br>%{customdata}<extra></extra>"
            ),
        )
    )
    figure.update_layout(**_layout(title, 380, margin=dict(l=16, r=16, t=56, b=16)))
    figure.update_xaxes(title="Predicted class", automargin=True)
    figure.update_yaxes(title="Actual class", autorange="reversed", automargin=True)
    return figure


def score_histogram(scores, threshold: float, title: str) -> go.Figure:
    series = pd.Series(scores)
    if series.empty:
        return empty_chart("No misconfiguration scores are available.", title)
    figure = go.Figure(
        go.Histogram(
            x=series,
            nbinsx=20,
            marker_color="#3B82F6",
            name="Profiles",
            hovertemplate="Score bin %{x}<br>Profiles: %{y}<extra></extra>",
        )
    )
    figure.add_vline(
        x=threshold,
        line_dash="dash",
        line_color="#EAB308",
        annotation_text=f"Threshold {threshold:.2f}",
        annotation_font_color="#EAB308",
    )
    figure.update_layout(**_layout(title, 360))
    figure.update_xaxes(
        title="Misconfiguration score (uncalibrated, not an incident probability)",
        range=[0, 1],
        automargin=True,
    )
    figure.update_yaxes(title="Profiles", gridcolor=_GRID, automargin=True)
    return figure


def importance_bars(frame: pd.DataFrame, value_column: str, label_column: str, title: str) -> go.Figure:
    if frame.empty:
        return empty_chart("No importance values are available.", title)
    ordered = frame.head(12).iloc[::-1]
    error = None
    custom = None
    hover = "%{y}<br>" + value_column.replace("_", " ") + ": %{x:.4f}<extra></extra>"
    if "importance_std" in ordered.columns and value_column == "importance_mean":
        error = dict(type="data", array=ordered["importance_std"])
        custom = ordered["importance_std"]
        hover = (
            "%{y}<br>Mean F1 drop: %{x:.4f}"
            "<br>Standard deviation: %{customdata:.4f}<extra></extra>"
        )
    figure = go.Figure(
        go.Bar(
            x=ordered[value_column],
            y=ordered[label_column],
            orientation="h",
            marker_color="#22D3EE",
            error_x=error,
            customdata=custom,
            hovertemplate=hover,
        )
    )
    figure.update_layout(**_layout(title, 480, margin=dict(l=16, r=16, t=56, b=16)))
    figure.update_xaxes(
        gridcolor=_GRID,
        title=value_column.replace("_", " "),
        automargin=True,
    )
    figure.update_yaxes(automargin=True)
    return figure


def grouped_class_rates(frame: pd.DataFrame, title: str) -> go.Figure:
    if frame.empty:
        return empty_chart("No class rates are available.", title)
    features = list(frame["feature"].unique())
    figure = go.Figure()
    for class_name, colour in (("Compliant", "#3B82F6"), ("Misconfigured", "#A78BFA")):
        subset = frame[frame["synthetic_class"] == class_name]
        figure.add_bar(
            name=class_name,
            x=features,
            y=subset["rate"],
            marker_color=colour,
            hovertemplate=(
                "%{x}<br>"
                + class_name
                + ": %{y:.1%} of profiles the generator labelled "
                + class_name.lower()
                + "<extra></extra>"
            ),
        )
    figure.update_layout(**_layout(title, 440), barmode="group")
    figure.update_yaxes(
        title="Share of that synthetic class",
        range=[0, 1.08],
        gridcolor=_GRID,
        tickformat=".0%",
        automargin=True,
    )
    figure.update_xaxes(tickangle=-25, automargin=True)
    return figure


def donut(labels: list[str], values: list[int], colours: list[str], title: str) -> go.Figure:
    total = int(sum(values))
    if total <= 0 or not labels:
        return empty_chart("No profiles in this scope.", title)
    figure = go.Figure(
        go.Pie(
            labels=labels,
            values=values,
            hole=0.68,
            sort=False,
            direction="clockwise",
            marker=dict(colors=colours, line=dict(color="#111827", width=2)),
            textinfo="none",
            hovertemplate="%{label}<br>%{value} of " + f"{total}" + " profiles (%{percent})<extra></extra>",
        )
    )
    layout = _layout(title, 360, margin=dict(l=8, r=8, t=48, b=8))
    layout["legend"] = dict(orientation="h", yanchor="top", y=-0.08, x=0)
    layout["annotations"] = [
        dict(
            text=f"<b>{total:,}</b><br><span style='font-size:12px'>profiles</span>",
            x=0.5,
            y=0.5,
            xref="paper",
            yref="paper",
            showarrow=False,
            font=dict(size=18, color=_TEXT, family=_FONT),
        )
    ]
    figure.update_layout(**layout)
    return figure


def horizontal_values(
    labels: list[str],
    values: list[float],
    colours: list[str],
    title: str,
    *,
    x_title: str,
    text: list[str] | None = None,
    height: int = 360,
) -> go.Figure:
    if not labels:
        return empty_chart("Nothing to chart.", title)
    figure = go.Figure(
        go.Bar(
            y=labels,
            x=values,
            orientation="h",
            marker_color=colours,
            text=text if text is not None else [f"{value:.3f}" if isinstance(value, float) else str(value) for value in values],
            textposition="outside",
            cliponaxis=False,
            hovertemplate="%{y}<br>%{x}<extra></extra>",
        )
    )
    figure.update_layout(**_layout(title, height, margin=dict(l=8, r=56, t=48, b=8)))
    figure.update_xaxes(gridcolor=_GRID, title=x_title, automargin=True)
    figure.update_yaxes(autorange="reversed", automargin=True)
    return figure


def roc_curve_figure(fpr, tpr, auc: float, title: str) -> go.Figure:
    figure = go.Figure()
    figure.add_trace(
        go.Scatter(
            x=list(fpr),
            y=list(tpr),
            mode="lines",
            line=dict(color="#22D3EE", width=2),
            name=f"AUC {auc:.3f}",
            hovertemplate="FPR %{x:.3f}<br>TPR %{y:.3f}<extra></extra>",
        )
    )
    figure.add_trace(
        go.Scatter(
            x=[0, 1],
            y=[0, 1],
            mode="lines",
            line=dict(color="#64748B", width=1, dash="dash"),
            name="Chance",
            hoverinfo="skip",
        )
    )
    figure.update_layout(**_layout(title, 380))
    figure.update_xaxes(title="False positive rate", range=[0, 1], gridcolor=_GRID, automargin=True)
    figure.update_yaxes(title="True positive rate", range=[0, 1.02], gridcolor=_GRID, automargin=True)
    return figure


def risk_histogram(scores, title: str) -> go.Figure:
    series = pd.Series(scores)
    if series.empty:
        return empty_chart("No heuristic scores are available.", title)
    figure = go.Figure(
        go.Histogram(
            x=series,
            xbins=dict(start=0, end=100, size=5),
            marker_color="#22D3EE",
            hovertemplate="Score bin %{x}<br>Profiles: %{y}<extra></extra>",
        )
    )
    figure.update_layout(**_layout(title, 340))
    figure.update_xaxes(title="Heuristic risk score (capped at 100)", range=[0, 100], automargin=True)
    figure.update_yaxes(title="Profiles", gridcolor=_GRID, automargin=True)
    return figure
