"""Offline evaluation of VPC fixtures B–E, kept apart from the live EXP-VPC-A baseline.

The script calls evaluate_network and apply_severity on in-memory fixtures.
It does not call AWS, does not create a cloud client, and does not modify the
preserved baseline, the S3 evidence, the detection rules, or the risk weights.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import statistics
import sys
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle
from PIL import Image as PILImage

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.risk_prioritisation import (  # noqa: E402
    CLASS_SCORE_CAPS,
    DEFAULT_WEIGHTS,
    EXPOSURE_COMPONENTS,
    IMPACT_BY_RULE,
    METHODOLOGY_NOTE,
    RESOURCE_BY_RULE,
    WHY_BANDS_DIFFER,
)
from src.aws_security.vpc_experiment import (  # noqa: E402
    EVIDENCE_LABEL,
    GROUP_ID,
    GROUP_NAME,
    OFFLINE_EVIDENCE_LABEL,
    OFFLINE_FIXTURE_IDS,
    VPC_ID,
    aggregate_experiments,
    binary_metrics,
    evaluate_offline_fixture,
    load_json,
)

OUT = Path(__file__).resolve().parent
FIGURES = OUT / "figures"
CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
GROUND = CONTROLLED / "vpc_expected_outcomes.json"
SCOPE = CONTROLLED / "vpc_experiment_scope.json"
LIVE_RUN = CONTROLLED / "vpc_runs" / "EXP-VPC-A" / "20261207T231209Z"
FIXTURE_ROOT = CONTROLLED / "vpc_offline_fixtures"
HASH_MANIFEST = ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv"
S3_MANIFEST = CONTROLLED / "s3_completed_research_hashes.csv"
VPC_A_MANIFEST = CONTROLLED / "vpc_exp_a_evidence_hashes.csv"
RULES = ("VPC-001", "VPC-002", "VPC-003")
LIVE_FILES = (
    "execution_summary.json",
    "actual_rule_outcomes.csv",
    "expected_vs_actual.csv",
    "risk_findings.csv",
    "api_performance.csv",
    "configuration_evidence.json",
    "isolation_verification.json",
)
NAVY = "#1B3A4B"
TEAL = "#1F7A6B"
CRIMSON = "#8C2F39"
GOLD = "#C4A35A"
SLATE = "#5C6B73"
SAND = "#E7E1D6"
PAPER = "#F7F5F2"
RULE_COLOURS = {"VPC-001": NAVY, "VPC-002": TEAL, "VPC-003": CRIMSON}
MS = Decimal("0.001")
OFFLINE_NOTE = (
    "Twelve repeated fixture assessments of one security group across four offline states. "
    "Not twelve independent resources, and not a live AWS sample."
)
LIVE_NOTE = (
    "Three repeated assessments from one live read of one closed security group. "
    "Not three independent resources."
)


def quant(value: Decimal | int | float | str) -> str:
    return str(Decimal(str(value)).quantize(MS, rounding=ROUND_HALF_UP))


def load_decimal_json(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"), parse_float=Decimal)


def digest(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def read_manifest(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def check_manifest(rows: list[dict[str, str]]) -> list[dict[str, str]]:
    checked = []
    for row in rows:
        path = ROOT / row["relative_path"]
        actual, size = digest(path)
        checked.append(
            {
                "relative_path": row["relative_path"],
                "expected_sha256": row["sha256"],
                "actual_sha256": actual,
                "expected_bytes": row["bytes"],
                "actual_bytes": str(size),
                "match": "yes" if actual == row["sha256"] and str(size) == str(row["bytes"]) else "no",
            }
        )
    return checked


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def show_rate(value: float | None, numerator: int, denominator: int) -> str:
    if value is None:
        return "undefined"
    return f"{quant(value)} ({numerator}/{denominator})"


def metric_rows(scope: str, metrics: dict, sample_note: str, pre_registered: int) -> list[dict[str, str]]:
    tp = metrics["true_positives"]
    tn = metrics["true_negatives"]
    fp = metrics["false_positives"]
    fn = metrics["false_negatives"]
    used = metrics["assessments_in_metrics"]
    specs = (
        ("true_positives", tp, tp, 1, "Scanner FAIL and ground truth FAIL"),
        ("true_negatives", tn, tn, 1, "Scanner PASS and ground truth PASS"),
        ("false_positives", fp, fp, 1, "Scanner FAIL and ground truth PASS"),
        ("false_negatives", fn, fn, 1, "Scanner PASS and ground truth FAIL"),
        ("accuracy", metrics["accuracy"], tp + tn, used, "(TP + TN) / comparable assessments"),
        ("precision", metrics["precision"], tp, tp + fp, "TP / (TP + FP). Undefined when no positive prediction was made."),
        ("recall", metrics["recall"], tp, tp + fn, "TP / (TP + FN). Undefined when the ground truth has no positive case."),
        ("f1_score", metrics["f1_score"], "", "", "Harmonic mean of precision and recall. Undefined when either rate is undefined."),
        ("specificity", metrics["specificity"], tn, tn + fp, "TN / (TN + FP)."),
        ("false_positive_rate", metrics["false_positive_rate"], fp, fp + tn, "FP / (FP + TN)."),
        ("false_negative_rate", metrics["false_negative_rate"], fn, fn + tp, "FN / (FN + TP). Undefined when the ground truth has no positive case."),
        ("assessment_coverage", used / pre_registered if pre_registered else None, used, pre_registered, "Comparable assessments divided by the pre-registered assessments in this evidence class."),
    )
    rows = []
    for name, value, numerator, denominator, definition in specs:
        if name in {"true_positives", "true_negatives", "false_positives", "false_negatives"}:
            shown = str(value)
        elif value is None:
            shown = "undefined"
        else:
            shown = quant(value)
        rows.append(
            {
                "evidence_class": scope,
                "metric": name,
                "value": shown,
                "numerator": "" if numerator == "" else str(numerator),
                "denominator": "" if denominator == "" else str(denominator),
                "definition": definition,
                "positive_class": "FAIL",
                "negative_class": "PASS",
                "sample_note": sample_note,
            }
        )
    return rows


def per_rule_rows(scope: str, comparisons: list[dict[str, str]], sample_note: str) -> list[dict[str, str]]:
    rows = []
    for rule_id in RULES:
        subset = [row for row in comparisons if row["rule_id"] == rule_id]
        metrics = binary_metrics(subset)
        tp = metrics["true_positives"]
        tn = metrics["true_negatives"]
        fp = metrics["false_positives"]
        fn = metrics["false_negatives"]
        rows.append(
            {
                "evidence_class": scope,
                "rule_id": rule_id,
                "true_positives": str(tp),
                "true_negatives": str(tn),
                "false_positives": str(fp),
                "false_negatives": str(fn),
                "recall": show_rate(metrics["recall"], tp, tp + fn),
                "precision": show_rate(metrics["precision"], tp, tp + fp),
                "specificity": show_rate(metrics["specificity"], tn, tn + fp),
                "false_negative_rate": show_rate(metrics["false_negative_rate"], fn, fn + tp),
                "agreement": f"{tp + tn}/{tp + tn + fp + fn}",
                "sample_note": sample_note,
            }
        )
    return rows


def describe_times(values: list[Decimal]) -> dict[str, str]:
    ordered = sorted(values)
    midpoint = len(ordered) // 2
    median = ordered[midpoint] if len(ordered) % 2 else (ordered[midpoint - 1] + ordered[midpoint]) / 2
    sd = Decimal(str(statistics.stdev([float(item) for item in values])))
    return {
        "n": str(len(values)),
        "mean": quant(sum(values) / len(values)),
        "median": quant(median),
        "minimum": quant(min(values)),
        "maximum": quant(max(values)),
        "range": quant(max(values) - min(values)),
        "sample_sd": quant(sd),
    }


def formula_for(rule_id: str, exposure: str) -> dict[str, str | int | bool]:
    exposure_key = EXPOSURE_COMPONENTS[exposure]
    impact_key = IMPACT_BY_RULE[rule_id]
    resource_key = RESOURCE_BY_RULE[rule_id]
    parts = {
        exposure_key: int(DEFAULT_WEIGHTS[exposure_key]),
        impact_key: int(DEFAULT_WEIGHTS[impact_key]),
        resource_key: int(DEFAULT_WEIGHTS[resource_key]),
    }
    raw = sum(parts.values())
    cap = int(CLASS_SCORE_CAPS["misconfiguration"])
    return {
        "components": parts,
        "raw_score": raw,
        "cap": cap,
        "cap_applied": raw > cap,
        "score": min(raw, cap),
    }


def read_live() -> dict:
    summary = load_decimal_json(LIVE_RUN / "execution_summary.json")
    configuration = json.loads((LIVE_RUN / "configuration_evidence.json").read_text(encoding="utf-8"))
    isolation = json.loads((LIVE_RUN / "isolation_verification.json").read_text(encoding="utf-8"))
    with (LIVE_RUN / "expected_vs_actual.csv").open(encoding="utf-8", newline="") as handle:
        comparisons = list(csv.DictReader(handle))
    with (LIVE_RUN / "api_performance.csv").open(encoding="utf-8", newline="") as handle:
        calls = list(csv.DictReader(handle))
    with (LIVE_RUN / "risk_findings.csv").open(encoding="utf-8", newline="") as handle:
        risks = list(csv.DictReader(handle))
    return {
        "summary": summary,
        "configuration": configuration,
        "isolation": isolation,
        "comparisons": comparisons,
        "calls": calls,
        "risks": risks,
    }


def write_fixture_files(result: dict) -> Path:
    destination = FIXTURE_ROOT / result["experiment_id"] / "offline-fixture"
    destination.mkdir(parents=True, exist_ok=True)
    summary = {
        "evidence_label": result["evidence_label"],
        "experiment_id": result["experiment_id"],
        "evidence_class": result["evidence_class"],
        "live_aws_evidence": False,
        "aws_call_count": 0,
        "installed_on_aws": False,
        "security_group_id": result["security_group_id"],
        "security_group_name": result["security_group_name"],
        "vpc_id": result["vpc_id"],
        "region": result["region"],
        "inbound_state_expected": result["inbound_state_expected"],
        "inbound_state_observed": result["inbound_state_observed"],
        "outbound_rule_count": 0,
        "valid_for_accuracy": result["valid_for_accuracy"],
        "invalid_reason": result["invalid_reason"],
        "fixture_construction_ms": result["fixture_construction_ms"],
        "rule_evaluation_ms": result["rule_evaluation_ms"],
        "risk_scoring_ms": result["risk_scoring_ms"],
        "end_to_end_local_ms": result["end_to_end_local_ms"],
        "timer_note": result["timer_note"],
        "metrics_calculated": False,
    }
    configuration = {
        "evidence_label": result["evidence_label"],
        "configuration_source": "offline_configuration_fixture",
        "installed_on_aws": False,
        "security_group_id": result["security_group_id"],
        "security_group_name": result["security_group_name"],
        "vpc_id": result["vpc_id"],
        "region": result["region"],
        "inbound_state_observed": result["inbound_state_observed"],
        "inbound_rule_count": len(result["inbound_rules"]),
        "inbound_rules": result["inbound_rules"],
        "outbound_rule_count": 0,
        "identifier_note": (
            "The group id is the identifier the rules would assess. "
            "The fixture was not read from that group and was not installed on it."
        ),
    }
    boundary = {
        "evidence_label": result["evidence_label"],
        "aws_call_count": 0,
        "installed_on_aws": False,
        "isolation_api_called": False,
        "live_baseline_isolation_reused": False,
        "note": (
            "DescribeNetworkInterfaces was not called for this fixture. "
            "The preserved live baseline remains the only API isolation result, and it describes the closed group only."
        ),
    }
    (destination / "execution_summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (destination / "configuration_evidence.json").write_text(json.dumps(configuration, indent=2) + "\n", encoding="utf-8")
    (destination / "fixture_boundary.json").write_text(json.dumps(boundary, indent=2) + "\n", encoding="utf-8")
    write_csv(
        destination / "actual_rule_outcomes.csv",
        ["experiment_id", "rule_id", "assessment_status", "finding_class", "resource"],
        [
            {
                "experiment_id": row["experiment_id"],
                "rule_id": row["rule_id"],
                "assessment_status": row["assessment_status"],
                "finding_class": row["finding_class"],
                "resource": row["resource"],
            }
            for row in result["outcomes"]
        ],
    )
    write_csv(
        destination / "expected_vs_actual.csv",
        [
            "experiment_id",
            "rule_id",
            "expected_status",
            "actual_status",
            "inbound_state_expected",
            "inbound_state_observed",
            "match",
            "classification",
            "exclusion_reason",
        ],
        result["comparisons"],
    )
    write_csv(
        destination / "risk_findings.csv",
        ["experiment_id", "rule_id", "assessment_status", "finding_class", "priority_score", "priority_band", "priority_cap_applied"],
        [
            {
                "experiment_id": row["experiment_id"],
                "rule_id": row["rule_id"],
                "assessment_status": row["assessment_status"],
                "finding_class": row["finding_class"],
                "priority_score": row["priority_score"],
                "priority_band": row["priority_band"],
                "priority_cap_applied": row["priority_cap_applied"],
            }
            for row in result["outcomes"]
        ],
    )
    write_csv(
        destination / "local_processing.csv",
        ["stage", "elapsed_ms", "aws_call_count"],
        [
            {"stage": "fixture_construction", "elapsed_ms": result["fixture_construction_ms"], "aws_call_count": 0},
            {"stage": "rule_evaluation", "elapsed_ms": result["rule_evaluation_ms"], "aws_call_count": 0},
            {"stage": "risk_scoring", "elapsed_ms": result["risk_scoring_ms"], "aws_call_count": 0},
            {"stage": "end_to_end_local", "elapsed_ms": result["end_to_end_local_ms"], "aws_call_count": 0},
        ],
    )
    return destination


def save_figure(figure: plt.Figure, stem: str) -> None:
    FIGURES.mkdir(parents=True, exist_ok=True)
    figure.savefig(FIGURES / f"{stem}.png", dpi=300, bbox_inches="tight", facecolor="white")
    figure.savefig(FIGURES / f"{stem}.svg", bbox_inches="tight", facecolor="white")
    plt.close(figure)


def draw_box(axis, x: float, y: float, width: float, height: float, text: str, face: str) -> None:
    axis.add_patch(
        FancyBboxPatch(
            (x, y),
            width,
            height,
            boxstyle="round,pad=0.02,rounding_size=0.08",
            facecolor=face,
            edgecolor="none",
        )
    )
    axis.text(x + width / 2, y + height / 2, text, ha="center", va="center", fontsize=8, color="white", linespacing=1.35)


def figure_methodology() -> None:
    figure, axis = plt.subplots(figsize=(12.4, 6.2))
    axis.set_xlim(0, 12.4)
    axis.set_ylim(0, 6.2)
    axis.axis("off")
    labels = [
        (0.25, "Registered\nstate"),
        (2.65, "In-memory\nfixture"),
        (5.05, "evaluate_network\nunchanged"),
        (7.45, "apply_severity\nunchanged"),
        (9.85, "Offline\nmetrics"),
    ]
    for x_pos, text in labels:
        draw_box(axis, x_pos, 3.55, 2.15, 1.35, text, NAVY)
    for start in (2.4, 4.8, 7.2, 9.6):
        axis.add_patch(FancyArrowPatch((start, 4.22), (start + 0.25, 4.22), arrowstyle="-|>", mutation_scale=12, color=GOLD, lw=1.4))
    draw_box(axis, 0.25, 1.15, 4.55, 1.35, "Preserved live read\nEXP-VPC-A", TEAL)
    draw_box(axis, 5.55, 1.15, 4.55, 1.35, "Separate baseline\nmetrics and timing", TEAL)
    axis.add_patch(FancyArrowPatch((4.8, 1.82), (5.55, 1.82), arrowstyle="-|>", mutation_scale=12, color=GOLD, lw=1.4))
    axis.text(6.2, 5.35, "Offline fixtures for EXP-VPC-B, C, D and E", ha="center", fontsize=11, color=NAVY)
    axis.text(6.2, 0.55, "The two rows are reported separately. No AWS call is made on the offline path.", ha="center", fontsize=9, color=SLATE)
    figure.tight_layout()
    save_figure(figure, "fig_vpc_methodology")


def figure_heatmap(cells: dict[str, dict[str, dict[str, str]]]) -> None:
    experiments = ("EXP-VPC-A",) + OFFLINE_FIXTURE_IDS
    figure, axis = plt.subplots(figsize=(10.4, 4.8))
    axis.set_xlim(-0.5, len(experiments) - 0.5)
    axis.set_ylim(len(RULES) - 0.5, -0.5)
    for y_pos, rule_id in enumerate(RULES):
        for x_pos, experiment_id in enumerate(experiments):
            cell = cells[experiment_id][rule_id]
            face = TEAL if cell["classification"] == "TN" else NAVY
            axis.add_patch(Rectangle((x_pos - 0.5, y_pos - 0.5), 1, 1, facecolor=face, edgecolor="white", linewidth=2))
            axis.text(x_pos, y_pos, f"{cell['actual_status']}\n{cell['classification']}", ha="center", va="center", color="white", fontsize=9)
    axis.add_patch(Rectangle((-0.5, -0.5), 1, len(RULES), fill=False, edgecolor=GOLD, linewidth=2.6))
    axis.set_xticks(range(len(experiments)))
    axis.set_xticklabels(["EXP-VPC-A\nlive baseline", "EXP-VPC-B\noffline fixture", "EXP-VPC-C\noffline fixture", "EXP-VPC-D\noffline fixture", "EXP-VPC-E\noffline fixture"])
    axis.set_yticks(range(len(RULES)))
    axis.set_yticklabels(RULES)
    axis.tick_params(length=0)
    for spine in axis.spines.values():
        spine.set_visible(False)
    axis.set_title("Outcomes by evidence class. The gold border marks the live baseline.", color=NAVY, pad=12)
    figure.text(0.5, 0.02, "Teal cells are true negatives. Navy cells are true positives. The columns are not pooled.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.24, top=0.86)
    save_figure(figure, "fig_vpc_outcome_heatmap")


def figure_confusion(live_metrics: dict, offline_metrics: dict) -> None:
    figure, axes = plt.subplots(1, 2, figsize=(10.2, 4.8))
    panels = (
        (axes[0], live_metrics, "Live baseline", "Positive-class recall is undefined."),
        (axes[1], offline_metrics, "Offline fixtures", "Twelve repeated fixture assessments."),
    )
    for axis, metrics, title, caption in panels:
        matrix = [
            [metrics["true_positives"], metrics["false_negatives"]],
            [metrics["false_positives"], metrics["true_negatives"]],
        ]
        axis.set_xlim(-0.5, 1.5)
        axis.set_ylim(1.5, -0.5)
        axis.set_xticks([0, 1], ["Scanner FAIL", "Scanner PASS"])
        axis.set_yticks([0, 1], ["Ground truth FAIL", "Ground truth PASS"])
        for y_pos, row in enumerate(matrix):
            for x_pos, value in enumerate(row):
                axis.add_patch(Rectangle((x_pos - 0.5, y_pos - 0.5), 1, 1, facecolor=PAPER, edgecolor=SAND))
                axis.text(x_pos, y_pos, str(value), ha="center", va="center", fontsize=16, color=NAVY)
        axis.set_title(title, color=NAVY)
        axis.text(0.5, -0.28, caption, transform=axis.transAxes, ha="center", fontsize=8, color=SLATE)
    figure.suptitle("Confusion matrices kept in separate evidence classes", color=NAVY, fontsize=12)
    figure.subplots_adjust(bottom=0.22, top=0.82, wspace=0.55)
    save_figure(figure, "fig_vpc_confusion_matrix")


def figure_performance(offline_metrics: dict) -> None:
    labels = ["Accuracy\n12/12", "Precision\n5/5", "Recall\n5/5", "F1", "Specificity\n7/7", "FPR\n0/7", "FNR\n0/5"]
    values = [
        offline_metrics["accuracy"],
        offline_metrics["precision"],
        offline_metrics["recall"],
        offline_metrics["f1_score"],
        offline_metrics["specificity"],
        offline_metrics["false_positive_rate"],
        offline_metrics["false_negative_rate"],
    ]
    figure, axis = plt.subplots(figsize=(10.2, 4.8))
    axis.bar(labels, values, color=[NAVY, NAVY, TEAL, TEAL, GOLD, SAND, CRIMSON], width=0.72)
    axis.set_ylim(0, 1.25)
    axis.set_ylabel("Within-sample rate")
    axis.set_title("Offline fixture classification rates", color=NAVY)
    for index, value in enumerate(values):
        axis.text(index, value + 0.04, quant(value), ha="center", fontsize=8, color=NAVY)
    figure.text(0.5, 0.02, "EXP-VPC-B to EXP-VPC-E only. The live baseline is excluded from these bars. A rate of 1 describes this fixture sample.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.24, top=0.86)
    save_figure(figure, "fig_vpc_classification_performance")


def figure_local_time(fixtures: list[dict]) -> None:
    labels = [item["experiment_id"].replace("EXP-VPC-", "") for item in fixtures]
    values = [float(item["end_to_end_local_ms"]) for item in fixtures]
    figure, axis = plt.subplots(figsize=(8.2, 4.8))
    axis.bar(labels, values, color=TEAL, width=0.62)
    axis.set_ylabel("Local processing (ms)")
    axis.set_title("Offline end-to-end local time", color=NAVY)
    ceiling = max(values) * 1.45 if values else 1
    axis.set_ylim(0, ceiling)
    for index, value in enumerate(values):
        axis.text(index, value + ceiling * 0.03, f"{value:.3f}", ha="center", fontsize=8, color=NAVY)
    figure.text(0.5, 0.02, "One timed call per fixture after one untimed warm-up. This axis is not the live AWS end-to-end scale.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.18, top=0.86)
    save_figure(figure, "fig_vpc_local_processing_time")


def figure_stages(fixtures: list[dict]) -> None:
    labels = [item["experiment_id"].replace("EXP-VPC-", "") for item in fixtures]
    layers = (
        ("fixture_construction_ms", "Fixture construction", SAND),
        ("rule_evaluation_ms", "Rule evaluation", TEAL),
        ("risk_scoring_ms", "Risk scoring", NAVY),
    )
    figure, axis = plt.subplots(figsize=(8.2, 4.8))
    bottoms = [0.0] * len(fixtures)
    for key, label, colour in layers:
        heights = [float(item[key]) for item in fixtures]
        axis.bar(labels, heights, bottom=bottoms, color=colour, label=label, width=0.62)
        bottoms = [base + height for base, height in zip(bottoms, heights)]
    axis.set_ylabel("Local stage time (ms)")
    axis.set_title("Offline stage breakdown", color=NAVY)
    axis.legend(frameon=False, fontsize=8)
    figure.text(0.5, 0.02, "The end-to-end local timer can differ from the sum of rounded stages by the rounding residual.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.18, top=0.86)
    save_figure(figure, "fig_vpc_stage_breakdown")


def figure_live_timing(live: dict) -> None:
    summary = live["summary"]
    figure, axes = plt.subplots(1, 2, figsize=(11.2, 4.8))
    left_labels = ["Authentication", "Collection", "Isolation", "End-to-end"]
    left_values = [
        float(summary["authentication_ms"]),
        float(summary["configuration_collection_ms"]),
        float(summary["isolation_verification_ms"]),
        float(summary["end_to_end_ms"]),
    ]
    axes[0].bar(left_labels, left_values, color=[NAVY, TEAL, GOLD, CRIMSON], width=0.7)
    axes[0].set_ylabel("Milliseconds")
    axes[0].set_title("Runner stages", color=NAVY)
    axes[0].tick_params(axis="x", labelsize=8)
    call_labels = [row["operation"].replace("_", "\n") for row in live["calls"]]
    call_values = [float(row["elapsed_ms"]) for row in live["calls"]]
    axes[1].bar(call_labels, call_values, color=NAVY, width=0.7)
    axes[1].set_title("Recorded API calls", color=NAVY)
    axes[1].tick_params(axis="x", labelsize=8)
    figure.suptitle("Preserved live baseline EXP-VPC-A. One read. Not an offline fixture.", color=NAVY, fontsize=12)
    figure.text(
        0.5,
        0.02,
        f"Rule evaluation {quant(summary['rule_evaluation_ms'])} ms and risk scoring {quant(summary['risk_scoring_ms'])} ms are in the table. They are omitted here because they sit on the axis at this scale.",
        ha="center",
        fontsize=8,
        color=SLATE,
    )
    figure.subplots_adjust(bottom=0.22, top=0.82, wspace=0.25)
    save_figure(figure, "fig_vpc_live_baseline_timing")


def figure_risk(fixtures: list[dict]) -> None:
    figure, axis = plt.subplots(figsize=(10.4, 5.2))
    axis.axhspan(50, 74, color=GOLD, alpha=0.18, zorder=0)
    axis.axhspan(75, 100, color=CRIMSON, alpha=0.12, zorder=0)
    axis.text(4.45, 62, "High 50–74", ha="right", va="center", fontsize=8, color="#7A6230")
    axis.text(4.45, 88, "Critical 75–100", ha="right", va="center", fontsize=8, color=CRIMSON)
    positions = {"EXP-VPC-A": 0, "EXP-VPC-B": 1, "EXP-VPC-C": 2, "EXP-VPC-D": 3, "EXP-VPC-E": 4}
    offsets = {"VPC-001": -0.12, "VPC-002": 0.0, "VPC-003": 0.12}
    seen = set()
    for result in fixtures:
        for row in result["outcomes"]:
            if row["priority_score"] == "":
                continue
            rule_id = row["rule_id"]
            axis.scatter(
                [positions[result["experiment_id"]] + offsets[rule_id]],
                [row["priority_score"]],
                s=70,
                color=RULE_COLOURS[rule_id],
                zorder=3,
                label=None if rule_id in seen else rule_id,
            )
            seen.add(rule_id)
    axis.legend(frameon=False, fontsize=8, loc="upper left")
    axis.set_xticks(range(5), ["A\nlive", "B\nfixture", "C\nfixture", "D\nfixture", "E\nfixture"])
    axis.set_ylim(45, 105)
    axis.set_ylabel("Priority score")
    axis.set_title("Scored FAIL findings. PASS rows are not plotted at zero.", color=NAVY)
    axis.text(0, 48, "not scored", ha="center", fontsize=8, color=SLATE)
    axis.text(4, 48, "not scored", ha="center", fontsize=8, color=SLATE)
    figure.text(0.5, 0.02, "Scores use the unchanged multi-service weights. The production-context weight is absent because the fixture carries no environment.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.18, top=0.86)
    save_figure(figure, "fig_vpc_risk_transition")


def documents(facts: dict) -> tuple[str, str, str, str]:
    offline = facts["offline_metrics_text"]
    live = facts["live_metrics_text"]
    timing = facts["offline_timing"]
    live_time = facts["live_timing"]
    evaluation = f"""# Controlled VPC experimental evaluation

## 1. Design and claim boundary

The evaluation covers one security group, `{GROUP_ID}`, named `{GROUP_NAME}`, in VPC `{VPC_ID}`, region `eu-west-2`. Five configuration states were pre-registered. EXP-VPC-A is a preserved live read of the closed group. EXP-VPC-B, EXP-VPC-C, EXP-VPC-D and EXP-VPC-E are offline configuration fixtures. The fixtures were passed to the existing `evaluate_network` and `apply_severity` functions. Those functions were not reimplemented, and their weights were not changed.

FAIL is the positive class and PASS is the negative class. The offline counts describe twelve repeated fixture assessments. The live counts describe three assessments from one read. Neither set establishes a generalisable detection accuracy for Amazon Web Services, for other security groups, or for rule shapes that were not in the registered fixtures.

The permissive fixtures were not installed on the group. No exploitation was performed. This evaluation did not call AWS. `operator_approved` in the checked-in scope file remains `false`.

## 2. Evidence classes

The live baseline and the offline fixtures are separate evidence classes. Their rows share a group identifier and a rule catalogue, and they do not share a measurement procedure. The live directory is `vpc_runs/EXP-VPC-A/20261207T231209Z`. Its evidence label is the controlled-experiment label. The fixture directories are under `vpc_offline_fixtures/`, and their evidence label states that they are offline fixtures. The existing aggregator reads `vpc_runs` and accepts only the live label, so the fixture files do not enter that aggregation.

A fifteen-row total is not reported. Adding three live assessments to twelve fixture assessments would treat two procedures as one sample.

## 3. Preserved live baseline

The seven live files were read and were not rewritten. Identity status was `authenticated` for `dissertation-scanner`, with `account_matched` true. The account identifier is not stored in the evidence. The region was `eu-west-2`. The group id, group name and VPC id matched the authorised resource. Inbound state was `none` on both the expected and observed fields. The outbound rule count was 0. Filtered `DescribeNetworkInterfaces` returned `interface_count` 0 and `verified` true. `valid_for_accuracy` was true.

| Rule | Actual | Classification | Score | Band |
| --- | --- | --- | --- | --- |
| VPC-001 | PASS | TN | none | not scored |
| VPC-002 | PASS | TN | none | not scored |
| VPC-003 | PASS | TN | none | not scored |

All four recorded API calls have outcome `success`: `get_caller_identity`, `describe_security_groups`, `describe_vpcs` and `describe_network_interfaces`. The end-to-end time in the saved summary is {live_time["end_to_end_ms"]} ms.

## 4. Offline fixtures

Each fixture is one in-memory rule list. EXP-VPC-B is one TCP 22 rule from `0.0.0.0/0`. EXP-VPC-C is one TCP 3389 rule from `0.0.0.0/0`. EXP-VPC-D is one protocol `-1` rule from `0.0.0.0/0`. EXP-VPC-E is an empty inbound list. Every fixture has an outbound count of 0. The registered alternative source `::/0` was not built as a second fixture. The group id on the fixture is the identifier the rules would assess. It is not a claim that the live group contained those rules.

The recorded local interval excludes one untimed warm-up call of the same two functions and excludes file writing. There is no AWS interval in the fixture timer.

| Experiment | Inbound state | VPC-001 | VPC-002 | VPC-003 | Scored findings |
| --- | --- | --- | --- | --- | --- |
| EXP-VPC-B | ssh_world | FAIL, TP, 73 High | PASS, TN | PASS, TN | VPC-001 |
| EXP-VPC-C | rdp_world | PASS, TN | FAIL, TP, 73 High | PASS, TN | VPC-002 |
| EXP-VPC-D | all_traffic_world | FAIL, TP, 73 High | FAIL, TP, 73 High | FAIL, TP, 83 Critical | VPC-001, VPC-002, VPC-003 |
| EXP-VPC-E | none | PASS, TN | PASS, TN | PASS, TN | none |

Protocol `-1` fails VPC-001 and VPC-002 as well as VPC-003 because the audited port predicates treat protocol `-1` as including port 22 and port 3389. The fixture result matches that audited behaviour. Every fixture row was valid for accuracy. No fixture row was excluded.

## 5. Offline classification

`binary_metrics` counted the twelve fixture comparison rows. An independent count of the same rows produced the same totals. The positive class is FAIL.

| Ground truth | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| FAIL | {offline["true_positives"]} | {offline["false_negatives"]} |
| PASS | {offline["false_positives"]} | {offline["true_negatives"]} |

| Metric | Result |
| --- | --- |
| Accuracy | {offline["accuracy"]} |
| Precision | {offline["precision"]} |
| Recall | {offline["recall"]} |
| F1-score | {offline["f1"]} |
| Specificity | {offline["specificity"]} |
| False-positive rate | {offline["false_positive_rate"]} |
| False-negative rate | {offline["false_negative_rate"]} |
| Assessment coverage | {offline["coverage"]} |

Coverage of 12/12 means that every pre-registered fixture assessment entered the binary matrix. It does not mean that twelve resources, or the wider AWS catalogue, were covered. A within-sample rate of 1 is a point description of these twelve constructed rows.

## 6. Per-rule agreement in the offline sample

| Rule | TP | TN | FP | FN | Recall | Specificity |
| --- | --- | --- | --- | --- | --- | --- |
| VPC-001 | {facts["offline_rules"]["VPC-001"]["tp"]} | {facts["offline_rules"]["VPC-001"]["tn"]} | 0 | 0 | {facts["offline_rules"]["VPC-001"]["recall"]} | {facts["offline_rules"]["VPC-001"]["specificity"]} |
| VPC-002 | {facts["offline_rules"]["VPC-002"]["tp"]} | {facts["offline_rules"]["VPC-002"]["tn"]} | 0 | 0 | {facts["offline_rules"]["VPC-002"]["recall"]} | {facts["offline_rules"]["VPC-002"]["specificity"]} |
| VPC-003 | {facts["offline_rules"]["VPC-003"]["tp"]} | {facts["offline_rules"]["VPC-003"]["tn"]} | 0 | 0 | {facts["offline_rules"]["VPC-003"]["recall"]} | {facts["offline_rules"]["VPC-003"]["specificity"]} |

Each offline rule has at least one positive ground-truth case and at least one negative case, so recall and specificity are both defined. VPC-003 has one positive case, the protocol `-1` fixture, and three negative cases.

## 7. Live baseline classification

The live matrix is reported here and is not folded into section 5.

| Ground truth | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| FAIL | {live["true_positives"]} | {live["false_negatives"]} |
| PASS | {live["false_positives"]} | {live["true_negatives"]} |

| Metric | Result |
| --- | --- |
| Accuracy | {live["accuracy"]} |
| Precision | {live["precision"]} |
| Recall | {live["recall"]} |
| F1-score | {live["f1"]} |
| Specificity | {live["specificity"]} |
| False-positive rate | {live["false_positive_rate"]} |
| False-negative rate | {live["false_negative_rate"]} |
| Assessment coverage | {live["coverage"]} |

The live state has no positive ground-truth case. Recall, precision, F1-score and the false-negative rate are therefore undefined. Undefined is a different result from zero. Specificity is defined because all three ground-truth cases are negative, and all three were assessed PASS. Accuracy of 3/3 describes those three negative assessments.

The same undefined positive-class result holds for VPC-001, VPC-002 and VPC-003 individually in the live sample. Each live rule has one true negative and no positive case.

## 8. Local processing time

Local time is the fixture interval covering construction of the rule list, `evaluate_network`, and `apply_severity`. The values below are one observation of each of the four fixtures after one untimed warm-up. Sample standard deviation uses the n−1 divisor across those four different fixtures. It describes dispersion in this set of calls. It is not an inferential interval, and it is not a repeated trial of one fixture.

| Experiment | Construction | Rule evaluation | Risk scoring | End-to-end local | Stage sum | Residual |
| --- | --- | --- | --- | --- | --- | --- |
| EXP-VPC-B | {facts["fixture_rows"][0]["construction"]} | {facts["fixture_rows"][0]["evaluation"]} | {facts["fixture_rows"][0]["scoring"]} | {facts["fixture_rows"][0]["end_to_end"]} | {facts["fixture_rows"][0]["stage_sum"]} | {facts["fixture_rows"][0]["residual"]} |
| EXP-VPC-C | {facts["fixture_rows"][1]["construction"]} | {facts["fixture_rows"][1]["evaluation"]} | {facts["fixture_rows"][1]["scoring"]} | {facts["fixture_rows"][1]["end_to_end"]} | {facts["fixture_rows"][1]["stage_sum"]} | {facts["fixture_rows"][1]["residual"]} |
| EXP-VPC-D | {facts["fixture_rows"][2]["construction"]} | {facts["fixture_rows"][2]["evaluation"]} | {facts["fixture_rows"][2]["scoring"]} | {facts["fixture_rows"][2]["end_to_end"]} | {facts["fixture_rows"][2]["stage_sum"]} | {facts["fixture_rows"][2]["residual"]} |
| EXP-VPC-E | {facts["fixture_rows"][3]["construction"]} | {facts["fixture_rows"][3]["evaluation"]} | {facts["fixture_rows"][3]["scoring"]} | {facts["fixture_rows"][3]["end_to_end"]} | {facts["fixture_rows"][3]["stage_sum"]} | {facts["fixture_rows"][3]["residual"]} |

| Measure | Mean | Median | Minimum | Maximum | Range | Sample SD |
| --- | --- | --- | --- | --- | --- | --- |
| End-to-end local | {timing["end_to_end"]["mean"]} | {timing["end_to_end"]["median"]} | {timing["end_to_end"]["minimum"]} | {timing["end_to_end"]["maximum"]} | {timing["end_to_end"]["range"]} | {timing["end_to_end"]["sample_sd"]} |
| Fixture construction | {timing["construction"]["mean"]} | {timing["construction"]["median"]} | {timing["construction"]["minimum"]} | {timing["construction"]["maximum"]} | {timing["construction"]["range"]} | {timing["construction"]["sample_sd"]} |
| Rule evaluation | {timing["evaluation"]["mean"]} | {timing["evaluation"]["median"]} | {timing["evaluation"]["minimum"]} | {timing["evaluation"]["maximum"]} | {timing["evaluation"]["range"]} | {timing["evaluation"]["sample_sd"]} |
| Risk scoring | {timing["scoring"]["mean"]} | {timing["scoring"]["median"]} | {timing["scoring"]["minimum"]} | {timing["scoring"]["maximum"]} | {timing["scoring"]["range"]} | {timing["scoring"]["sample_sd"]} |

These times are local Python observations. A later run of this generator on another machine, or on the same machine under a different load, can change them by a fraction of a millisecond. The classification counts are the stable result.

## 9. Preserved live timing

The live times below are copied from the saved summary. They were not remeasured. End-to-end time is the runner interval from the start of authentication through risk scoring. Writing the result files is outside that interval. The API duration sum adds the four recorded call durations and is a different measurement.

| Measure | Milliseconds |
| --- | --- |
| Authentication | {live_time["authentication_ms"]} |
| Configuration collection | {live_time["configuration_collection_ms"]} |
| Isolation verification | {live_time["isolation_verification_ms"]} |
| Rule evaluation | {live_time["rule_evaluation_ms"]} |
| Risk scoring | {live_time["risk_scoring_ms"]} |
| End-to-end | {live_time["end_to_end_ms"]} |
| API duration sum | {live_time["api_duration_sum_ms"]} |
| End-to-end minus API sum | {live_time["end_to_end_minus_api_ms"]} |
| End-to-end minus named stages | {live_time["residual_ms"]} |

The four API durations are {facts["api_text"]}. Their sum matches the saved API duration sum. No sample standard deviation is reported for the live read because there is one observation.

The live end-to-end figure and the offline local figure use different scales and different procedures. They are not a before-and-after comparison of the same work.

## 10. Risk scores

A FAIL adds `internet_exposure_confirmed` ({facts["weights"]["exposure"]}), the rule impact, and `resource_compute` ({facts["weights"]["resource"]}). The finding class for a FAIL is `misconfiguration`, whose cap is {facts["weights"]["cap"]}. PASS rows are not scored and are not stored as zero. The fixtures do not set an environment, so the production-context weight is not added.

| Rule | Exposure | Arithmetic | Score | Band | Cap applied |
| --- | --- | --- | --- | --- | --- |
| VPC-001 | internet_ssh | {facts["weights"]["exposure"]} + impact_ssh {facts["weights"]["ssh"]} + {facts["weights"]["resource"]} | 73 | High | no |
| VPC-002 | internet_rdp | {facts["weights"]["exposure"]} + impact_rdp {facts["weights"]["rdp"]} + {facts["weights"]["resource"]} | 73 | High | no |
| VPC-003 | internet_all_ports | {facts["weights"]["exposure"]} + impact_all_ports {facts["weights"]["all_ports"]} + {facts["weights"]["resource"]} | 83 | Critical | no |

The recorded fixture scores match this arithmetic. EXP-VPC-B scores only VPC-001. EXP-VPC-C scores only VPC-002. EXP-VPC-D scores all three. EXP-VPC-E and the live baseline have no scored finding. The bands belong to the multi-service proposal. They are a different scale from the original IAM notebook engine. Agreement with the formula is a check that the saved score follows the configured weights. It is not an external validation of those weights.

## 11. Integrity

SHA-256 checks were taken before any evaluation file was written and again after the figures and documents were written. All {facts["integrity"]["protected_count"]} protected research files matched `protected_hashes_before.csv` on both passes. All {facts["integrity"]["s3_count"]} completed S3 files matched `s3_completed_research_hashes.csv` on both passes. All {facts["integrity"]["live_count"]} preserved EXP-VPC-A files matched `vpc_exp_a_evidence_hashes.csv` on both passes. `operator_approved` remained false. Detection rules and risk weights were read and were not edited.

## 12. Figures

Eight figures are stored in `figures/` as 300 DPI PNG files and as SVG files.

1. `fig_vpc_methodology` separates the offline path from the preserved live read.
2. `fig_vpc_outcome_heatmap` shows every rule outcome, with the live column outlined.
3. `fig_vpc_confusion_matrix` draws the live matrix and the offline matrix side by side.
4. `fig_vpc_classification_performance` shows the offline rates only.
5. `fig_vpc_local_processing_time` shows the four local end-to-end observations.
6. `fig_vpc_stage_breakdown` splits those observations into construction, evaluation and scoring.
7. `fig_vpc_live_baseline_timing` shows the preserved live stages and API calls.
8. `fig_vpc_risk_transition` plots scored FAIL findings and leaves PASS states unplotted at zero.
"""
    critical = f"""# Critical analysis of the controlled VPC evaluation

## What the agreement shows

The offline sample agrees with the pre-registered labels on all twelve rows: five true positives and seven true negatives, with no false positive and no false negative. That agreement is evidence that `evaluate_network` and `apply_severity`, as implemented, assign the audited labels and the configured scores to these four rule lists. EXP-VPC-D is the sharpest check. One protocol `-1` rule from `0.0.0.0/0` is expected to fail all three rules, at 73, 73 and 83. The implementation does that, which confirms the audit note that protocol `-1` includes port 22 and port 3389 for VPC-001 and VPC-002.

The live baseline agrees with its own pre-registered labels as well: three true negatives, no scored finding, zero inbound rules, zero outbound rules, and zero network interfaces at the time of the read. That result exercises authentication, collection, the isolation filter, and the empty-rule path. It does not exercise a permissive rule on the live group.

## What a within-sample rate of 1 does not show

A precision, recall, specificity and accuracy of 1.000 in the offline table is the rate on the rows that were constructed for this evaluation. The rows are dependent. Four lists were written to match four registered states of one group identifier, and three rules were applied to each list. A binomial interval for twelve independent security groups would describe a different study. This dissertation sample is a repeated-measures fixture check.

The live accuracy of 3/3 is likewise a description of three negative assessments. Because the positive ground-truth count is zero, live recall is undefined. Reporting that undefined rate as zero would invent a false-negative performance that the baseline cannot measure.

## Why the evidence classes stay apart

The live read observed an empty group through AWS APIs. The fixtures supply rule dictionaries to the same detection function without an API. Pooling them would credit the detector with live permissive detections that were not collected, and it would credit the fixtures with API and isolation evidence they do not contain. The aggregator pointed at `vpc_runs` sees the live directory only. Pointed at the fixture directory, it sees no accepted live label. That separation is the reporting rule used here.

## What a FAIL means

VPC-001, VPC-002 and VPC-003 assess inbound rule text. A FAIL is a permissive configuration on the fixture. The preserved isolation result says the live group had no attached network interface when it was closed. It does not say what would be reachable if a world-open rule were later installed, and this evaluation did not install one. A scored finding is not evidence that a workload was scanned, reached, or exploited.

## Risk scores

The scores 73 and 83 are sums of proposal weights. The misconfiguration cap of {facts["weights"]["cap"]} does not bind. High on this scale is 50–74 and Critical is 75–100. The IAM notebook scale ends its High band at 69 and starts Critical at 70, so a score of 73 is High here and would be Critical on the notebook scale. The two scales answer different questions and are kept apart. {METHODOLOGY_NOTE} {WHY_BANDS_DIFFER}

## Local time

The fixture times sit between a few hundredths of a millisecond. They measure a warm Python call over a handful of rule dictionaries. They do not measure network delay, pagination, or the cost of `DescribeSecurityGroups`. The preserved live end-to-end time of {live_time["end_to_end_ms"]} ms is mostly authentication and collection. Placing the two timings on one axis would hide the local calls and would imply that the same work had been timed twice.
"""
    limitations = f"""# Research limitations of the VPC evaluation

1. The fifteen assessments refer to one security group. They are repeated observations and constructed variants of that group, not fifteen independent resources. No population accuracy is estimated.

2. The offline positive cases are in-memory fixtures. They show how the detection function labels a supplied rule list. They do not show how `DescribeSecurityGroups` would return a live permissive group, and they do not show collector parsing of an AWS response.

3. The permissive rules were not installed. There is no live true positive. Live recall, precision, F1-score and the false-negative rate remain undefined because the preserved group had no failing ground-truth case.

4. The fixtures use `0.0.0.0/0` only. The registered protocol also allows a single `::/0` source. That IPv6-only shape was not a separate fixture, so agreement on the IPv4 world route is not agreement on the IPv6 route.

5. Prefix lists, security-group references, RFC 1918 ranges, UDP 22, UDP 3389, and partial port ranges such as 1–65535 were not part of the registered states. The rule text already limits those shapes. This sample does not measure them.

6. Isolation evidence is the filtered `DescribeNetworkInterfaces` result from the live read at 2026-12-07T23:12:09Z, which found zero interfaces. The fixtures did not repeat that call. A console related-resources panel remains a different and weaker observation. Zero interfaces at one moment does not describe a later attachment.

7. Outbound rules stay at zero in every registered state. The rules do not treat unrestricted outbound traffic as a vulnerability. This evaluation does not test a non-zero outbound configuration.

8. Local times are single observations after one warm-up. The sample standard deviation across four fixtures is descriptive. It is not a confidence interval and not a benchmark under controlled repetition. A repeated run can change the millisecond figures. The classification counts are the result that the rules determine.

9. The live timing sample has size one. No live standard deviation is calculated. The gap between end-to-end time and the API sum includes local work inside the runner and is not given a network cause.

10. Risk weights are a research proposal. The evaluation checks that recorded scores equal the configured sum. It does not fit the weights to an outcome dataset and does not validate the High or Critical labels against an external severity standard.

11. The multi-service bands and the IAM notebook bands are different instruments. A score of 73 must stay on the multi-service scale when it is quoted from this evaluation.

12. No workload was placed behind the group. A permissive finding does not demonstrate exploitability, exposure of a service, or a successful intrusion.
"""
    guide = f"""# Reproducibility guide for the offline VPC evaluation

## Preconditions

The project root is `E:\\desertation'`. The working directory for the command below is that root. The generator imports the installed project modules from that tree. It does not read AWS credentials and it does not create a boto3 client.

`operator_approved` in `vpc_experiment_scope.json` must be false. The generator stops if that flag is true. The preserved live directory `vpc_runs/EXP-VPC-A/20261207T231209Z` must contain the seven evidence files named in `vpc_exp_a_evidence_hashes.csv`. The 109-file manifest and the 61-file S3 manifest must match the files on disk.

## Command

Set-Location -LiteralPath "E:\\desertation'"

python .\\research_results\\aws_multiservice\\controlled_experiments\\vpc_final_evaluation\\generate_vpc_final_evaluation.py

The command rewrites `vpc_final_evaluation/` and `vpc_offline_fixtures/`. It does not rewrite `vpc_runs`, the S3 evaluation directory, the detection rules, or the risk configuration.

## Counting rules

- Positive class: FAIL. Negative class: PASS.
- True positive: expected FAIL and actual FAIL. True negative: expected PASS and actual PASS. False positive: expected PASS and actual FAIL. False negative: expected FAIL and actual PASS.
- Accuracy = (TP + TN) / (TP + TN + FP + FN).
- Precision = TP / (TP + FP), undefined when TP + FP = 0.
- Recall = TP / (TP + FN), undefined when TP + FN = 0.
- F1 = 2PR / (P + R), undefined when precision or recall is undefined.
- Specificity = TN / (TN + FP), undefined when TN + FP = 0.
- False-positive rate = FP / (FP + TN). False-negative rate = FN / (FN + TP), undefined when the positive ground-truth count is zero.
- Offline coverage uses a denominator of 12. Live coverage uses a denominator of 3.
- Sample standard deviation for the offline times uses the n−1 divisor. The live read has no standard deviation because n = 1.
- An undefined rate stays undefined. It is not replaced by zero.
- Live rows and offline rows are not added.

## What a matching reproduction will show

With the current rules, weights and fixtures, the offline counts are {offline["true_positives"]} true positives, {offline["true_negatives"]} true negatives, {offline["false_positives"]} false positives and {offline["false_negatives"]} false negatives. The live counts are {live["true_positives"]} true positives, {live["true_negatives"]} true negatives, {live["false_positives"]} false positives and {live["false_negatives"]} false negatives. Live recall remains undefined. VPC-001 and VPC-002 offline scores remain 73 High. The VPC-003 offline score remains 83 Critical. PASS rows remain unscored.

The local millisecond table is a fresh measurement. A matching reproduction can print different local times. It should print the same classification counts and the same saved live end-to-end time of {live_time["end_to_end_ms"]} ms, because that live figure is read from the preserved summary rather than measured again.

## Integrity

`vpc_baseline_hash_verification.csv`, `s3_completed_research_verification.csv` and `protected_hash_verification.csv` record the comparisons. A change to a preserved live file, an S3 evidence file, a detection rule, a risk weight, the IAM dataset, the notebook, a trained model, the dashboard, or a published IAM result is outside this procedure.
"""
    return evaluation, critical, limitations, guide


def write_pdf(markdown: str) -> None:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_JUSTIFY
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    font_path = Path(matplotlib.get_data_path()) / "fonts" / "ttf" / "DejaVuSans.ttf"
    bold_path = Path(matplotlib.get_data_path()) / "fonts" / "ttf" / "DejaVuSans-Bold.ttf"
    pdfmetrics.registerFont(TTFont("DejaVu", str(font_path)))
    pdfmetrics.registerFont(TTFont("DejaVuBold", str(bold_path)))
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="BodyJust", fontName="DejaVu", fontSize=9, leading=12.5, alignment=TA_JUSTIFY, textColor=colors.HexColor(NAVY), spaceAfter=8))
    styles.add(ParagraphStyle(name="H1x", fontName="DejaVuBold", fontSize=15, leading=19, textColor=colors.HexColor(NAVY), spaceAfter=10, spaceBefore=4))
    styles.add(ParagraphStyle(name="H2x", fontName="DejaVuBold", fontSize=12, leading=15, textColor=colors.HexColor(NAVY), spaceBefore=10, spaceAfter=6))
    styles.add(ParagraphStyle(name="Caption", fontName="DejaVu", fontSize=8, leading=10, textColor=colors.HexColor(SLATE), spaceBefore=2, spaceAfter=8))
    styles.add(ParagraphStyle(name="Cell", fontName="DejaVu", fontSize=7.5, leading=9, textColor=colors.HexColor(NAVY)))
    styles.add(ParagraphStyle(name="HeadCell", fontName="DejaVuBold", fontSize=7.5, leading=9, textColor=colors.white))

    def escape(text: str) -> str:
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    figure_stems = (
        "fig_vpc_methodology",
        "fig_vpc_outcome_heatmap",
        "fig_vpc_confusion_matrix",
        "fig_vpc_classification_performance",
        "fig_vpc_local_processing_time",
        "fig_vpc_stage_breakdown",
        "fig_vpc_live_baseline_timing",
        "fig_vpc_risk_transition",
    )
    inserted = False
    story = []
    lines = markdown.splitlines()
    index = 0
    while index < len(lines):
        line = lines[index].rstrip()
        if line.startswith("# "):
            story.append(Paragraph(escape(line[2:]), styles["H1x"]))
        elif line.startswith("## "):
            story.append(Paragraph(escape(line[3:]), styles["H2x"]))
            if line.startswith("## 12."):
                inserted = True
                for stem in figure_stems:
                    image_path = FIGURES / f"{stem}.png"
                    with PILImage.open(image_path) as image:
                        width, height = image.size
                    display_w = 16 * cm
                    display_h = display_w * height / width
                    if display_h > 18 * cm:
                        display_h = 18 * cm
                        display_w = display_h * width / height
                    story.append(Spacer(1, 6))
                    story.append(Image(str(image_path), width=display_w, height=display_h))
                    story.append(Paragraph(escape(stem.replace("_", " ")), styles["Caption"]))
        elif line.startswith("| ") and index + 1 < len(lines) and lines[index + 1].startswith("| ---"):
            headers = [cell.strip() for cell in line.strip("|").split("|")]
            index += 2
            data = [[Paragraph(escape(cell), styles["HeadCell"]) for cell in headers]]
            while index < len(lines) and lines[index].startswith("| "):
                cells = [cell.strip() for cell in lines[index].strip("|").split("|")]
                data.append([Paragraph(escape(cell), styles["Cell"]) for cell in cells])
                index += 1
            table = Table(data, repeatRows=1)
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(NAVY)),
                        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor(PAPER)),
                        ("GRID", (0, 0), (-1, -1), 0.3, colors.HexColor(SAND)),
                        ("VALIGN", (0, 0), (-1, -1), "TOP"),
                        ("LEFTPADDING", (0, 0), (-1, -1), 3),
                        ("RIGHTPADDING", (0, 0), (-1, -1), 3),
                        ("TOPPADDING", (0, 0), (-1, -1), 3),
                        ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                    ]
                )
            )
            story.append(table)
            story.append(Spacer(1, 8))
            continue
        elif line.startswith("- "):
            story.append(Paragraph("• " + escape(line[2:]), styles["BodyJust"]))
        elif line.strip():
            story.append(Paragraph(escape(line).replace("`", ""), styles["BodyJust"]))
        index += 1
    if not inserted:
        raise RuntimeError("The PDF figure section was not written.")

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("DejaVu", 8)
        canvas.setFillColor(colors.HexColor(SLATE))
        canvas.drawString(1.6 * cm, 1.1 * cm, "VPC evaluation. Live baseline and offline fixtures are separate. Not a general AWS accuracy claim.")
        canvas.drawRightString(A4[0] - 1.6 * cm, 1.1 * cm, str(doc.page))
        canvas.restoreState()

    document = SimpleDocTemplate(
        str(OUT / "VPC_CONTROLLED_EXPERIMENT_EVALUATION.pdf"),
        pagesize=A4,
        leftMargin=1.7 * cm,
        rightMargin=1.7 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.7 * cm,
        title="Controlled VPC experimental evaluation",
    )
    document.build(story, onFirstPage=footer, onLaterPages=footer)


def assert_language() -> None:
    pattern = re.compile(r"\b(I|me|we|my|our|us)\b", re.IGNORECASE)
    for name in (
        "VPC_CONTROLLED_EXPERIMENT_EVALUATION.md",
        "VPC_CRITICAL_ANALYSIS.md",
        "VPC_RESEARCH_LIMITATIONS.md",
        "VPC_REPRODUCIBILITY_GUIDE.md",
    ):
        text = (OUT / name).read_text(encoding="utf-8")
        found = sorted(set(pattern.findall(text)))
        if found:
            raise RuntimeError(f"{name} contains a first-person form: {found}")


def rate_view(metrics: dict, pre_registered: int) -> dict[str, str]:
    tp = metrics["true_positives"]
    tn = metrics["true_negatives"]
    fp = metrics["false_positives"]
    fn = metrics["false_negatives"]
    used = metrics["assessments_in_metrics"]
    return {
        "true_positives": str(tp),
        "true_negatives": str(tn),
        "false_positives": str(fp),
        "false_negatives": str(fn),
        "accuracy": show_rate(metrics["accuracy"], tp + tn, used),
        "precision": show_rate(metrics["precision"], tp, tp + fp),
        "recall": show_rate(metrics["recall"], tp, tp + fn),
        "f1": "undefined" if metrics["f1_score"] is None else quant(metrics["f1_score"]),
        "specificity": show_rate(metrics["specificity"], tn, tn + fp),
        "false_positive_rate": show_rate(metrics["false_positive_rate"], fp, fp + tn),
        "false_negative_rate": show_rate(metrics["false_negative_rate"], fn, fn + tp),
        "coverage": show_rate(used / pre_registered, used, pre_registered),
    }


def main() -> None:
    scope = load_json(SCOPE)
    if scope.get("operator_approved") is not False:
        raise RuntimeError("operator_approved must stay false.")
    ground = load_json(GROUND)
    before = {
        "protected": check_manifest(read_manifest(HASH_MANIFEST)),
        "s3": check_manifest(read_manifest(S3_MANIFEST)),
        "live": check_manifest(read_manifest(VPC_A_MANIFEST)),
    }
    for name, rows in before.items():
        if any(row["match"] != "yes" for row in rows):
            raise RuntimeError(f"Integrity check failed before writing: {name}")
    if len(before["protected"]) != 109 or len(before["s3"]) != 61 or len(before["live"]) != 7:
        raise RuntimeError("Unexpected manifest length.")

    live = read_live()
    summary = live["summary"]
    if summary.get("evidence_label") != EVIDENCE_LABEL:
        raise RuntimeError("The preserved baseline does not carry the live evidence label.")
    if summary.get("end_to_end_ms") != Decimal("1012.274"):
        raise RuntimeError("The preserved end-to-end time is not 1012.274 ms.")
    if any(row["outcome"] != "success" for row in live["calls"]) or len(live["calls"]) != 4:
        raise RuntimeError("The preserved API record is not four successes.")
    fixtures = [evaluate_offline_fixture(experiment_id, ground) for experiment_id in OFFLINE_FIXTURE_IDS]
    for result in fixtures:
        if not result["valid_for_accuracy"] or result["aws_call_count"] != 0:
            raise RuntimeError(f"{result['experiment_id']} fixture was not valid.")
        for row in result["outcomes"]:
            if row["priority_score"] == "":
                continue
            expected = formula_for(row["rule_id"], row["exposure"])
            if row["priority_score"] != expected["score"] or row["priority_cap_applied"] != "":
                raise RuntimeError(f"Score mismatch for {result['experiment_id']} {row['rule_id']}")
            if dict(row["components"]) != expected["components"]:
                raise RuntimeError(f"Component mismatch for {row['rule_id']}")

    offline_rows = [row for result in fixtures for row in result["comparisons"]]
    offline_metrics = binary_metrics(offline_rows)
    live_metrics = binary_metrics(live["comparisons"])
    independent_tp = sum(row["classification"] == "TP" for row in offline_rows)
    if independent_tp != offline_metrics["true_positives"]:
        raise RuntimeError("Independent offline count disagreed with binary_metrics.")
    if (
        offline_metrics["true_positives"],
        offline_metrics["true_negatives"],
        offline_metrics["false_positives"],
        offline_metrics["false_negatives"],
    ) != (5, 7, 0, 0):
        raise RuntimeError("Offline counts did not match the registered fixture design.")
    if (live_metrics["true_positives"], live_metrics["true_negatives"], live_metrics["recall"]) != (0, 3, None):
        raise RuntimeError("Live baseline counts changed.")
    live_directory_report = aggregate_experiments(CONTROLLED / "vpc_runs", ground)
    if live_directory_report["metrics"]["true_negatives"] != 3 or live_directory_report["metrics"]["true_positives"] != 0:
        raise RuntimeError("The live aggregator did not see the preserved baseline alone.")
    completed = live_directory_report["completed_run_directories"]
    if len(completed) != 1 or "20261207T231209Z" not in completed[0]:
        raise RuntimeError("The live aggregator did not select only the preserved baseline.")

    OUT.mkdir(parents=True, exist_ok=True)
    for result in fixtures:
        write_fixture_files(result)
    fixture_directory_report = aggregate_experiments(FIXTURE_ROOT, ground)
    if fixture_directory_report["metrics_calculated"] or fixture_directory_report["completed_run_directories"]:
        raise RuntimeError("Offline fixtures were accepted by the live evidence aggregator.")

    cells = {}
    cells["EXP-VPC-A"] = {
        row["rule_id"]: {"actual_status": row["actual_status"], "classification": row["classification"]}
        for row in live["comparisons"]
    }
    for result in fixtures:
        cells[result["experiment_id"]] = {
            row["rule_id"]: {"actual_status": row["actual_status"], "classification": row["classification"]}
            for row in result["comparisons"]
        }
    figure_methodology()
    figure_heatmap(cells)
    figure_confusion(live_metrics, offline_metrics)
    figure_performance(offline_metrics)
    figure_local_time(fixtures)
    figure_stages(fixtures)
    figure_live_timing(live)
    figure_risk(fixtures)

    fixture_rows = []
    for result in fixtures:
        construction = Decimal(str(result["fixture_construction_ms"]))
        evaluation = Decimal(str(result["rule_evaluation_ms"]))
        scoring = Decimal(str(result["risk_scoring_ms"]))
        end_to_end = Decimal(str(result["end_to_end_local_ms"]))
        stage_sum = construction + evaluation + scoring
        fixture_rows.append(
            {
                "experiment_id": result["experiment_id"],
                "construction": quant(construction),
                "evaluation": quant(evaluation),
                "scoring": quant(scoring),
                "end_to_end": quant(end_to_end),
                "stage_sum": quant(stage_sum),
                "residual": quant(end_to_end - stage_sum),
            }
        )
    offline_timing = {
        "end_to_end": describe_times([Decimal(row["end_to_end"]) for row in fixture_rows]),
        "construction": describe_times([Decimal(row["construction"]) for row in fixture_rows]),
        "evaluation": describe_times([Decimal(row["evaluation"]) for row in fixture_rows]),
        "scoring": describe_times([Decimal(row["scoring"]) for row in fixture_rows]),
    }
    api_sum = sum(Decimal(row["elapsed_ms"]) for row in live["calls"])
    if api_sum != summary["api_duration_sum_ms"]:
        raise RuntimeError("API durations do not match the saved sum.")
    named = (
        summary["authentication_ms"]
        + summary["configuration_collection_ms"]
        + summary["isolation_verification_ms"]
        + summary["rule_evaluation_ms"]
        + summary["risk_scoring_ms"]
    )
    live_timing = {
        "authentication_ms": quant(summary["authentication_ms"]),
        "configuration_collection_ms": quant(summary["configuration_collection_ms"]),
        "isolation_verification_ms": quant(summary["isolation_verification_ms"]),
        "rule_evaluation_ms": quant(summary["rule_evaluation_ms"]),
        "risk_scoring_ms": quant(summary["risk_scoring_ms"]),
        "end_to_end_ms": quant(summary["end_to_end_ms"]),
        "api_duration_sum_ms": quant(summary["api_duration_sum_ms"]),
        "end_to_end_minus_api_ms": quant(summary["end_to_end_ms"] - summary["api_duration_sum_ms"]),
        "residual_ms": quant(summary["end_to_end_ms"] - named),
    }
    api_text = ", ".join(f"{row['operation']} {quant(row['elapsed_ms'])} ms" for row in live["calls"])
    offline_rule_view = {}
    for row in per_rule_rows("offline_fixtures", offline_rows, OFFLINE_NOTE):
        offline_rule_view[row["rule_id"]] = {
            "tp": row["true_positives"],
            "tn": row["true_negatives"],
            "recall": row["recall"],
            "specificity": row["specificity"],
        }
    facts = {
        "offline_metrics_text": rate_view(offline_metrics, 12),
        "live_metrics_text": rate_view(live_metrics, 3),
        "offline_timing": offline_timing,
        "live_timing": live_timing,
        "fixture_rows": fixture_rows,
        "offline_rules": offline_rule_view,
        "api_text": api_text,
        "weights": {
            "exposure": int(DEFAULT_WEIGHTS["internet_exposure_confirmed"]),
            "ssh": int(DEFAULT_WEIGHTS["impact_ssh"]),
            "rdp": int(DEFAULT_WEIGHTS["impact_rdp"]),
            "all_ports": int(DEFAULT_WEIGHTS["impact_all_ports"]),
            "resource": int(DEFAULT_WEIGHTS["resource_compute"]),
            "cap": int(CLASS_SCORE_CAPS["misconfiguration"]),
        },
        "integrity": {"protected_count": 109, "s3_count": 61, "live_count": 7},
    }
    evaluation, critical, limitations, guide = documents(facts)
    (OUT / "VPC_CONTROLLED_EXPERIMENT_EVALUATION.md").write_text(evaluation, encoding="utf-8")
    (OUT / "VPC_CRITICAL_ANALYSIS.md").write_text(critical, encoding="utf-8")
    (OUT / "VPC_RESEARCH_LIMITATIONS.md").write_text(limitations, encoding="utf-8")
    (OUT / "VPC_REPRODUCIBILITY_GUIDE.md").write_text(guide, encoding="utf-8")
    write_pdf(evaluation)
    assert_language()

    classification = metric_rows("offline_fixtures", offline_metrics, OFFLINE_NOTE, 12) + metric_rows("live_baseline", live_metrics, LIVE_NOTE, 3)
    write_csv(
        OUT / "classification_metrics.csv",
        ["evidence_class", "metric", "value", "numerator", "denominator", "definition", "positive_class", "negative_class", "sample_note"],
        classification,
    )
    write_csv(
        OUT / "per_rule_metrics.csv",
        ["evidence_class", "rule_id", "true_positives", "true_negatives", "false_positives", "false_negatives", "recall", "precision", "specificity", "false_negative_rate", "agreement", "sample_note"],
        per_rule_rows("offline_fixtures", offline_rows, OFFLINE_NOTE) + per_rule_rows("live_baseline", live["comparisons"], LIVE_NOTE),
    )
    confusion_rows = []
    for evidence_class, metrics in (("live_baseline", live_metrics), ("offline_fixtures", offline_metrics)):
        confusion_rows.extend(
            [
                {"evidence_class": evidence_class, "ground_truth": "FAIL", "scanner": "FAIL", "count": metrics["true_positives"], "cell": "TP"},
                {"evidence_class": evidence_class, "ground_truth": "FAIL", "scanner": "PASS", "count": metrics["false_negatives"], "cell": "FN"},
                {"evidence_class": evidence_class, "ground_truth": "PASS", "scanner": "FAIL", "count": metrics["false_positives"], "cell": "FP"},
                {"evidence_class": evidence_class, "ground_truth": "PASS", "scanner": "PASS", "count": metrics["true_negatives"], "cell": "TN"},
            ]
        )
    write_csv(OUT / "confusion_matrix.csv", ["evidence_class", "ground_truth", "scanner", "count", "cell"], confusion_rows)
    combined = []
    for row in live["comparisons"]:
        combined.append({"evidence_class": "live_baseline", **row})
    for row in offline_rows:
        combined.append({"evidence_class": "offline_fixtures", **row})
    write_csv(
        OUT / "combined_expected_vs_actual.csv",
        ["evidence_class", "experiment_id", "rule_id", "expected_status", "actual_status", "inbound_state_expected", "inbound_state_observed", "match", "classification", "exclusion_reason"],
        combined,
    )
    experiment_summary = [
        {
            "evidence_class": "live_baseline",
            "experiment_id": "EXP-VPC-A",
            "inbound_state": summary["inbound_state_observed"],
            "valid_for_accuracy": summary["valid_for_accuracy"],
            "end_to_end_ms": quant(summary["end_to_end_ms"]),
            "time_meaning": "preserved live runner interval",
        }
    ]
    for result, row in zip(fixtures, fixture_rows):
        experiment_summary.append(
            {
                "evidence_class": "offline_configuration_fixture",
                "experiment_id": result["experiment_id"],
                "inbound_state": result["inbound_state_observed"],
                "valid_for_accuracy": result["valid_for_accuracy"],
                "end_to_end_ms": row["end_to_end"],
                "time_meaning": "local fixture interval after one warm-up",
            }
        )
    write_csv(
        OUT / "experiment_summary.csv",
        ["evidence_class", "experiment_id", "inbound_state", "valid_for_accuracy", "end_to_end_ms", "time_meaning"],
        experiment_summary,
    )
    risk_rows = []
    for row in live["risks"]:
        risk_rows.append({"evidence_class": "live_baseline", "experiment_id": row["experiment_id"], **{key: row[key] for key in row if key != "experiment_id"}})
    for result in fixtures:
        for row in result["outcomes"]:
            risk_rows.append(
                {
                    "evidence_class": "offline_configuration_fixture",
                    "experiment_id": row["experiment_id"],
                    "rule_id": row["rule_id"],
                    "assessment_status": row["assessment_status"],
                    "finding_class": row["finding_class"],
                    "priority_score": row["priority_score"],
                    "priority_band": row["priority_band"],
                    "priority_cap_applied": row["priority_cap_applied"],
                }
            )
    write_csv(
        OUT / "risk_prioritisation_results.csv",
        ["evidence_class", "experiment_id", "rule_id", "assessment_status", "finding_class", "priority_score", "priority_band", "priority_cap_applied"],
        risk_rows,
    )
    write_csv(
        OUT / "processing_stage_breakdown.csv",
        ["evidence_class", "experiment_id", "fixture_construction_ms", "rule_evaluation_ms", "risk_scoring_ms", "end_to_end_local_ms", "stage_sum_ms", "residual_ms"],
        [
            {
                "evidence_class": "offline_configuration_fixture",
                "experiment_id": row["experiment_id"],
                "fixture_construction_ms": row["construction"],
                "rule_evaluation_ms": row["evaluation"],
                "risk_scoring_ms": row["scoring"],
                "end_to_end_local_ms": row["end_to_end"],
                "stage_sum_ms": row["stage_sum"],
                "residual_ms": row["residual"],
            }
            for row in fixture_rows
        ],
    )
    timing_rows = []
    for measure, stats in (
        ("end_to_end_local", offline_timing["end_to_end"]),
        ("fixture_construction", offline_timing["construction"]),
        ("rule_evaluation", offline_timing["evaluation"]),
        ("risk_scoring", offline_timing["scoring"]),
    ):
        timing_rows.append({"evidence_class": "offline_fixtures", "measure": measure, **stats})
    timing_rows.append(
        {
            "evidence_class": "live_baseline",
            "measure": "end_to_end",
            "n": "1",
            "mean": live_timing["end_to_end_ms"],
            "median": live_timing["end_to_end_ms"],
            "minimum": live_timing["end_to_end_ms"],
            "maximum": live_timing["end_to_end_ms"],
            "range": "0.000",
            "sample_sd": "",
        }
    )
    write_csv(
        OUT / "detection_time_summary.csv",
        ["evidence_class", "measure", "n", "mean", "median", "minimum", "maximum", "range", "sample_sd"],
        timing_rows,
    )
    write_csv(
        OUT / "live_baseline_api_performance.csv",
        ["source_directory", "call_index", "service", "operation", "outcome", "error_class", "elapsed_ms"],
        [{"source_directory": "vpc_runs/EXP-VPC-A/20261207T231209Z", **row} for row in live["calls"]],
    )

    after = {
        "protected": check_manifest(read_manifest(HASH_MANIFEST)),
        "s3": check_manifest(read_manifest(S3_MANIFEST)),
        "live": check_manifest(read_manifest(VPC_A_MANIFEST)),
    }
    for name in ("protected", "s3", "live"):
        if any(row["match"] != "yes" for row in after[name]) or [row["actual_sha256"] for row in before[name]] != [row["actual_sha256"] for row in after[name]]:
            raise RuntimeError(f"Integrity check failed after writing: {name}")
    write_csv(
        OUT / "protected_hash_verification.csv",
        ["relative_path", "expected_sha256", "actual_sha256", "expected_bytes", "actual_bytes", "match"],
        after["protected"],
    )
    write_csv(
        OUT / "s3_completed_research_verification.csv",
        ["relative_path", "expected_sha256", "actual_sha256", "expected_bytes", "actual_bytes", "match"],
        after["s3"],
    )
    write_csv(
        OUT / "vpc_baseline_hash_verification.csv",
        ["relative_path", "expected_sha256", "actual_sha256", "expected_bytes", "actual_bytes", "match"],
        after["live"],
    )
    inventory = []
    for path in sorted(LIVE_RUN.iterdir()):
        if path.is_file():
            file_hash, size = digest(path)
            inventory.append({"evidence_class": "live_baseline", "relative_path": path.relative_to(ROOT).as_posix(), "sha256": file_hash, "bytes": size})
    for path in sorted(FIXTURE_ROOT.rglob("*")):
        if path.is_file():
            file_hash, size = digest(path)
            inventory.append({"evidence_class": "offline_configuration_fixture", "relative_path": path.relative_to(ROOT).as_posix(), "sha256": file_hash, "bytes": size})
    write_csv(OUT / "evidence_inventory.csv", ["evidence_class", "relative_path", "sha256", "bytes"], inventory)
    stems = (
        "fig_vpc_methodology",
        "fig_vpc_outcome_heatmap",
        "fig_vpc_confusion_matrix",
        "fig_vpc_classification_performance",
        "fig_vpc_local_processing_time",
        "fig_vpc_stage_breakdown",
        "fig_vpc_live_baseline_timing",
        "fig_vpc_risk_transition",
    )
    for stem in stems:
        png = FIGURES / f"{stem}.png"
        svg = FIGURES / f"{stem}.svg"
        if not png.is_file() or not svg.is_file():
            raise RuntimeError(f"Missing figure {stem}")
        with PILImage.open(png) as image:
            dpi = image.info.get("dpi")
            if not dpi or abs(dpi[0] - 300) > 1 or abs(dpi[1] - 300) > 1:
                raise RuntimeError(f"{stem} PNG is not 300 DPI: {dpi}")
    pdf_bytes = (OUT / "VPC_CONTROLLED_EXPERIMENT_EVALUATION.pdf").read_bytes()
    if not pdf_bytes.startswith(b"%PDF-"):
        raise RuntimeError("The evaluation PDF was not written.")
    payload = {
        "operator_approved": False,
        "aws_calls": 0,
        "live_end_to_end_ms": "1012.274",
        "offline_true_positives": offline_metrics["true_positives"],
        "offline_true_negatives": offline_metrics["true_negatives"],
        "offline_false_positives": offline_metrics["false_positives"],
        "offline_false_negatives": offline_metrics["false_negatives"],
        "live_true_positives": live_metrics["true_positives"],
        "live_true_negatives": live_metrics["true_negatives"],
        "live_recall": None,
        "fixture_directory_ignored_by_live_aggregator": fixture_directory_report["metrics_calculated"] is False,
        "protected_hashes_match": True,
        "s3_hashes_match": True,
        "live_baseline_hashes_match": True,
        "weights_changed": False,
        "rules_changed": False,
    }
    (OUT / "evaluation_facts.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    (OUT / "aggregation_status.json").write_text(
        json.dumps(
            {
                "live_runs_directory": {
                    "completed_run_count": len(completed),
                    "true_positives": live_directory_report["metrics"]["true_positives"],
                    "true_negatives": live_directory_report["metrics"]["true_negatives"],
                    "recall": live_directory_report["metrics"]["recall"],
                },
                "offline_fixture_directory_seen_by_live_aggregator": fixture_directory_report["completed_run_directories"],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    if load_json(SCOPE).get("operator_approved") is not False:
        raise RuntimeError("operator_approved changed during the evaluation.")
    print(
        json.dumps(
            {
                "offline_tp": offline_metrics["true_positives"],
                "offline_tn": offline_metrics["true_negatives"],
                "offline_fp": offline_metrics["false_positives"],
                "offline_fn": offline_metrics["false_negatives"],
                "live_tp": live_metrics["true_positives"],
                "live_tn": live_metrics["true_negatives"],
                "live_recall": live_metrics["recall"],
                "local_end_to_end_ms": [row["end_to_end"] for row in fixture_rows],
            }
        )
    )


if __name__ == "__main__":
    main()
