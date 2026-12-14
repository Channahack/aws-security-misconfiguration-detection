"""Build the final EC2 evaluation from preserved evidence.

This script reads saved files. It does not call AWS, does not create or
delete resources, does not rerun the offline timing benchmark, and does
not rewrite the live EXP-EC2-A evidence or the historical fixture results.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import statistics
import sys
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle
from PIL import Image as PILImage

from src.aws_security.risk_prioritisation import (
    CLASS_SCORE_CAPS,
    DEFAULT_WEIGHTS,
    EXPOSURE_COMPONENTS,
    IMPACT_BY_RULE,
    METHODOLOGY_NOTE,
    RESOURCE_BY_RULE,
    WHY_BANDS_DIFFER,
    band_for_score,
)

CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
OUT = CONTROLLED / "ec2_final_evaluation"
FIGURES = OUT / "figures"
PREP = CONTROLLED / "ec2_preparation"
LIVE_RUN = CONTROLLED / "ec2_runs" / "EXP-EC2-A" / "20261208T203209Z"
FIXTURES = CONTROLLED / "ec2_offline_fixtures"
SCOPE = CONTROLLED / "ec2_experiment_scope.json"
INTEGRITY = CONTROLLED / "ec2_research_integrity_manifest.csv"
COMPLETED = CONTROLLED / "ec2_completed_evaluation_hashes.csv"
HASH_MANIFEST = ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv"
S3_MANIFEST = CONTROLLED / "s3_completed_research_hashes.csv"
VPC_A_MANIFEST = CONTROLLED / "vpc_exp_a_evidence_hashes.csv"

NAVY = "#1B3A4B"
TEAL = "#1F6F6A"
GOLD = "#B0893E"
SLATE = "#5C6B73"
PAPER = "#F7F4EE"
SAND = "#E4D9C8"
GREEN = "#2E6B4F"
AMBER = "#C47B2B"
RED = "#8C3A3A"

LIVE_REQUIRED = {
    "valid_for_accuracy": True,
    "aws_call_count": 6,
    "authentication_ms": "638.409",
    "collection_ms": "588.203",
    "verification_ms": "357.179",
    "evaluation_ms": "0.056",
    "scoring_ms": "0.054",
    "end_to_end_ms": "1633.586",
}
LIVE_COUNTS = {"TP": 0, "TN": 3, "FP": 0, "FN": 0}
OFFLINE_COUNTS = {"TP": 11, "TN": 47, "FP": 0, "FN": 0}
FIGURE_STEMS = (
    "fig_ec2_methodology",
    "fig_ec2_live_confusion_matrix",
    "fig_ec2_offline_confusion_matrix",
    "fig_ec2_per_rule_performance",
    "fig_ec2_live_detection_time",
    "fig_ec2_offline_processing_time",
    "fig_ec2_risk_prioritisation",
    "fig_ec2_assessment_coverage",
)


def require(condition: bool, message: str) -> None:
    if not condition:
        raise RuntimeError(message)


def digest(path: Path) -> tuple[str, int]:
    data = path.read_bytes()
    return hashlib.sha256(data).hexdigest(), len(data)


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def literal(text: str, name: str) -> str:
    match = re.search(rf'"{name}": (true|false|[0-9.]+)', text)
    require(match is not None, f"Missing recorded field {name}")
    return match.group(1)


def rate(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "undefined"
    return f"{numerator / denominator:.3f} ({numerator}/{denominator})"


def check_manifest(path: Path, expected_count: int | None = None) -> list[dict[str, str]]:
    rows = read_csv(path)
    if expected_count is not None:
        require(len(rows) == expected_count, f"{path.name} has {len(rows)} rows, expected {expected_count}.")
    checked = []
    for row in rows:
        file_path = ROOT / row["relative_path"]
        actual, size = digest(file_path)
        match = actual == row["sha256"] and size == int(row["bytes"])
        checked.append(
            {
                "category": row.get("category", ""),
                "relative_path": row["relative_path"],
                "expected_sha256": row["sha256"],
                "actual_sha256": actual,
                "expected_bytes": row["bytes"],
                "actual_bytes": str(size),
                "match": "yes" if match else "no",
            }
        )
        require(match, f"Integrity mismatch: {row['relative_path']}")
    return checked


def load_facts() -> dict:
    scope = json.loads(SCOPE.read_text(encoding="utf-8"))
    require(scope.get("operator_approved") is False, "EC2 scope operator_approved is not false.")
    require(scope.get("live_execution_authorised") is False, "EC2 scope live_execution_authorised is not false.")
    require(scope.get("instance_ids") == [], "EC2 scope instance_ids is not empty.")

    summary_text = (LIVE_RUN / "execution_summary.json").read_text(encoding="utf-8")
    for name, expected in LIVE_REQUIRED.items():
        if isinstance(expected, bool):
            require(literal(summary_text, name) == ("true" if expected else "false"), f"Live {name} differs from the preserved summary.")
        elif isinstance(expected, int):
            require(literal(summary_text, name) == str(expected), f"Live {name} differs from the preserved summary.")
        else:
            require(literal(summary_text, name) == expected, f"Live {name} differs from the preserved summary.")
    summary = json.loads(summary_text)
    require(summary["experiment_id"] == "EXP-EC2-A", "Live experiment id is not EXP-EC2-A.")
    require(summary["identity"]["user_name"] == "dissertation-scanner", "Live identity is not the scanner user.")
    require(summary["identity"]["account_matched"] is True, "Live account match flag is not true.")

    live_rows = read_csv(LIVE_RUN / "expected_vs_actual.csv")
    live_counts = {label: 0 for label in ("TP", "TN", "FP", "FN")}
    for row in live_rows:
        require(row["metrics_inclusion"] == "binary", "A live row is not a binary assessment.")
        require(row["classification"] in live_counts, "A live classification is not binary.")
        live_counts[row["classification"]] += 1
    require(live_counts == LIVE_COUNTS, f"Live confusion counts are {live_counts}.")
    calls = read_csv(LIVE_RUN / "api_performance.csv")
    require(len(calls) == 6, "Live API performance does not contain six calls.")
    require(all(row["outcome"] == "success" for row in calls), "A live API call was not successful.")
    configuration = json.loads((LIVE_RUN / "configuration_evidence.json").read_text(encoding="utf-8"))
    require(configuration["security_group"]["inbound_rule_count"] == 0, "Live inbound rule count is not zero.")
    require(configuration["security_group"]["outbound_rule_count"] == 0, "Live outbound rule count is not zero.")
    require(configuration["instance"]["public_ipv4"] is None, "Live public IPv4 was not absent.")
    require(configuration["problems"] == [], "Live configuration problems are not empty.")

    stage_sum = sum(Decimal(LIVE_REQUIRED[name]) for name in ("authentication_ms", "collection_ms", "verification_ms", "evaluation_ms", "scoring_ms"))
    end_to_end = Decimal(LIVE_REQUIRED["end_to_end_ms"])
    residual = end_to_end - stage_sum
    require(residual == Decimal("49.685"), f"Live residual is {residual}, not 49.685.")
    call_sum = sum((Decimal(row["elapsed_ms"]) for row in calls), Decimal("0"))

    expected = json.loads((PREP / "ec2_expected_outcomes.json").read_text(encoding="utf-8"))
    specifications = json.loads((PREP / "ec2_fixture_specifications.json").read_text(encoding="utf-8"))
    fixture_dirs = {path.name for path in FIXTURES.iterdir() if path.is_dir()}
    expected_ids = {item["case_id"] for item in expected["cases"]}
    specification_ids = {item["case_id"] for item in specifications["cases"]}
    require(len(fixture_dirs) == 27, f"Fixture directory count is {len(fixture_dirs)}.")
    require(fixture_dirs == expected_ids == specification_ids, "Fixture, expected and specification case ids differ.")

    compared = read_csv(PREP / "ec2_expected_vs_actual.csv")
    require(len(compared) == 82, f"Offline assessment count is {len(compared)}.")
    require({row["case_id"] for row in compared} == fixture_dirs, "Offline comparison cases differ from the fixtures.")
    inclusion = {"binary": 0, "excluded": 0}
    offline_counts = {label: 0 for label in ("TP", "TN", "FP", "FN")}
    reasons: dict[str, int] = {}
    for row in compared:
        require(row["metrics_inclusion"] in inclusion, "Unexpected offline inclusion label.")
        inclusion[row["metrics_inclusion"]] += 1
        if row["metrics_inclusion"] == "binary":
            require(row["classification"] in offline_counts, "Unexpected offline classification.")
            offline_counts[row["classification"]] += 1
        else:
            reasons[row["exclusion_reason"]] = reasons.get(row["exclusion_reason"], 0) + 1
    require(inclusion == {"binary": 58, "excluded": 24}, f"Offline coverage is {inclusion}.")
    require(offline_counts == OFFLINE_COUNTS, f"Offline confusion counts are {offline_counts}.")
    require(reasons == {"UNKNOWN": 10, "ERROR": 10, "NOT_APPLICABLE": 4}, f"Offline exclusion reasons are {reasons}.")

    stored_metrics = {row["metric"]: row["value"] for row in read_csv(PREP / "ec2_classification_metrics.csv")}
    for metric, expected_value in (
        ("true_positives", "11"),
        ("true_negatives", "47"),
        ("false_positives", "0"),
        ("false_negatives", "0"),
    ):
        require(stored_metrics[metric] == expected_value, f"Stored offline {metric} is not {expected_value}.")

    per_rule = read_csv(PREP / "ec2_per_rule_metrics.csv")
    require([row["rule_id"] for row in per_rule] == ["EC2-001", "EC2-002", "EC2-003"], "Per-rule order differs.")
    require(sum(int(row["true_positives"]) for row in per_rule) == 11, "Per-rule true positives do not sum to 11.")
    require(sum(int(row["true_negatives"]) for row in per_rule) == 47, "Per-rule true negatives do not sum to 47.")
    require(sum(int(row["false_positives"]) for row in per_rule) == 0, "Per-rule false positives are not zero.")
    require(sum(int(row["false_negatives"]) for row in per_rule) == 0, "Per-rule false negatives are not zero.")

    timings = read_csv(PREP / "ec2_local_processing_times.csv")
    require(len(timings) == 27, "Offline timing table does not contain 27 cases.")
    require(all(row["warmup_iterations"] == "5" and row["measured_iterations"] == "30" for row in timings), "Timing iteration counts differ.")
    means = [Decimal(row["mean_ms"]) for row in timings]

    risk_rows = read_csv(PREP / "ec2_risk_findings.csv")
    explained = []
    for row in risk_rows:
        rule_id = row["rule_id"]
        impact_key = IMPACT_BY_RULE[rule_id]
        resource_key = RESOURCE_BY_RULE[rule_id]
        exposure_key = EXPOSURE_COMPONENTS.get(row["exposure"], "")
        impact = DEFAULT_WEIGHTS[impact_key]
        resource = DEFAULT_WEIGHTS[resource_key]
        exposure = DEFAULT_WEIGHTS[exposure_key] if exposure_key else 0
        score = impact + resource + exposure
        cap = CLASS_SCORE_CAPS[row["finding_class"]]
        require(str(score) == row["priority_score"], f"{row['case_id']} {rule_id} score {row['priority_score']} is not {score}.")
        require(band_for_score(score) == row["priority_band"], f"{row['case_id']} {rule_id} band differs.")
        require(score <= cap, f"{row['case_id']} {rule_id} exceeds its class cap.")
        explained.append(
            {
                "evidence_class": "offline_fixture",
                "case_id": row["case_id"],
                "rule_id": rule_id,
                "resource_id": row["resource_id"],
                "finding_class": row["finding_class"],
                "impact_component": impact_key,
                "impact_points": str(impact),
                "resource_component": resource_key,
                "resource_points": str(resource),
                "exposure_component": exposure_key,
                "exposure_points": str(exposure),
                "priority_score": row["priority_score"],
                "priority_band": row["priority_band"],
                "class_cap": str(cap),
                "cap_binds": "no" if score < cap else "yes",
                "stored_score_matches_components": "yes",
            }
        )
    distinctive = {(row["rule_id"], row["priority_score"], row["priority_band"], row["finding_class"]) for row in explained}
    require(
        distinctive
        == {
            ("EC2-001", "33", "Medium", "misconfiguration"),
            ("EC2-002", "30", "Medium", "misconfiguration"),
            ("EC2-003", "23", "Low", "contextual_indicator"),
        },
        f"Distinctive risk results differ: {sorted(distinctive)}",
    )
    live_risk = (LIVE_RUN / "risk_findings.csv").read_text(encoding="utf-8").strip().splitlines()
    require(len(live_risk) == 1, "Live risk findings are not header-only.")

    return {
        "live_counts": live_counts,
        "offline_counts": offline_counts,
        "coverage": {"assessments": 82, "binary_included": 58, "excluded": 24},
        "exclusion_reasons": reasons,
        "per_rule": per_rule,
        "timings": timings,
        "means": means,
        "calls": calls,
        "call_sum_ms": f"{call_sum:.3f}",
        "residual_ms": f"{residual:.3f}",
        "stage_sum_ms": f"{stage_sum:.3f}",
        "configuration": configuration,
        "risk_rows": explained,
        "stored_metrics": stored_metrics,
        "summary": summary,
    }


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
            boxstyle="round,pad=0.012,rounding_size=0.06",
            facecolor=face,
            edgecolor="none",
        )
    )
    axis.text(x + width / 2, y + height / 2, text, ha="center", va="center", fontsize=7.4, color="white", linespacing=1.25)


def figure_methodology() -> None:
    figure, axis = plt.subplots(figsize=(12.6, 6.6))
    axis.set_xlim(0, 12.6)
    axis.set_ylim(0, 6.6)
    axis.axis("off")
    axis.text(0.2, 6.15, "Live AWS evidence", color=NAVY, fontsize=11, fontweight="bold")
    live = (
        (0.2, "Closed scope\nand registered\nground truth"),
        (2.7, "Read-only\ncollection\nEXP-EC2-A"),
        (5.2, "Unchanged\ndetection rules"),
        (7.7, "Unchanged\nrisk scoring"),
        (10.2, "Live metrics\nkept separate"),
    )
    for x_pos, text in live:
        draw_box(axis, x_pos, 4.45, 2.2, 1.35, text, NAVY)
    for start in (2.4, 4.9, 7.4, 9.9):
        axis.add_patch(FancyArrowPatch((start, 5.12), (start + 0.3, 5.12), arrowstyle="-|>", mutation_scale=11, color=GOLD, lw=1.3))
    axis.text(0.2, 3.15, "Offline fixture evidence", color=TEAL, fontsize=11, fontweight="bold")
    offline = (
        (0.2, "27 constructed\nfixtures"),
        (2.7, "Local rule\nevaluation"),
        (5.2, "Binary FP/FN\nretained"),
        (7.7, "Non-binary rows\nexcluded"),
        (10.2, "Offline metrics\nkept separate"),
    )
    for x_pos, text in offline:
        draw_box(axis, x_pos, 1.45, 2.2, 1.35, text, TEAL)
    for start in (2.4, 4.9, 7.4, 9.9):
        axis.add_patch(FancyArrowPatch((start, 2.12), (start + 0.3, 2.12), arrowstyle="-|>", mutation_scale=11, color=GOLD, lw=1.3))
    axis.text(
        6.3,
        0.45,
        "Validity depends on identity, collection and ground-truth agreement. It does not depend on whether the detector label matches.",
        ha="center",
        fontsize=8,
        color=SLATE,
    )
    figure.tight_layout()
    save_figure(figure, "fig_ec2_methodology")


def figure_confusion(counts: dict[str, int], stem: str, title: str, caption: str) -> None:
    figure, axis = plt.subplots(figsize=(7.4, 5.6))
    matrix = [
        ("TP", counts["TP"], 0, 0),
        ("FN", counts["FN"], 1, 0),
        ("FP", counts["FP"], 0, 1),
        ("TN", counts["TN"], 1, 1),
    ]
    faces = {"TP": TEAL, "FN": RED, "FP": AMBER, "TN": GREEN}
    axis.set_xlim(-0.5, 1.5)
    axis.set_ylim(1.5, -0.5)
    for label, value, x_pos, y_pos in matrix:
        face = PAPER if value == 0 else faces[label]
        ink = SLATE if value == 0 else "white"
        axis.add_patch(Rectangle((x_pos - 0.5, y_pos - 0.5), 1, 1, facecolor=face, edgecolor="white", linewidth=3))
        axis.text(x_pos, y_pos + 0.08, str(value), ha="center", va="center", fontsize=22, color=ink)
        axis.text(x_pos, y_pos + 0.28, label, ha="center", va="center", fontsize=8, color=ink)
    axis.set_xticks([0, 1], ["Scanner FAIL", "Scanner PASS"])
    axis.set_yticks([0, 1], ["Ground truth FAIL", "Ground truth PASS"])
    axis.tick_params(length=0, labelsize=9)
    for spine in axis.spines.values():
        spine.set_visible(False)
    axis.set_title(title, color=NAVY, pad=12)
    figure.text(0.5, 0.04, caption, ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, top=0.86)
    save_figure(figure, stem)


def figure_per_rule(per_rule: list[dict[str, str]]) -> None:
    figure, axis = plt.subplots(figsize=(10.2, 5.4))
    labels = ["True positives", "True negatives", "False positives", "False negatives"]
    keys = ["true_positives", "true_negatives", "false_positives", "false_negatives"]
    colors = [TEAL, GREEN, AMBER, RED]
    positions = list(range(len(per_rule)))
    width = 0.18
    for offset, (label, key, color) in enumerate(zip(labels, keys, colors)):
        values = [int(row[key]) for row in per_rule]
        bars = axis.bar([pos + (offset - 1.5) * width for pos in positions], values, width=width, label=label, color=color)
        for bar, value in zip(bars, values):
            axis.text(bar.get_x() + bar.get_width() / 2, value + 0.25, str(value), ha="center", va="bottom", fontsize=8, color=NAVY)
    axis.set_xticks(positions, [row["rule_id"] for row in per_rule])
    axis.set_ylabel("Assessments")
    axis.set_ylim(0, 21)
    axis.legend(frameon=False, ncol=4, loc="upper right")
    axis.set_title("Offline fixture classification by rule", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(
        0.5,
        0.01,
        "Offline fixture evidence only. The live baseline contributes one true negative to each rule and is not added to these bars.",
        ha="center",
        fontsize=8,
        color=SLATE,
    )
    figure.subplots_adjust(bottom=0.16, top=0.86)
    save_figure(figure, "fig_ec2_per_rule_performance")


def figure_live_time(residual_ms: str) -> None:
    labels = [
        "Authentication",
        "Collection",
        "Configuration verification",
        "Rule evaluation",
        "Risk scoring",
        "Unassigned residual",
    ]
    values = [638.409, 588.203, 357.179, 0.056, 0.054, float(residual_ms)]
    colors = [NAVY, TEAL, "#3D5A73", GREEN, SLATE, GOLD]
    figure, axis = plt.subplots(figsize=(10.4, 5.6))
    positions = list(range(len(labels)))
    bars = axis.barh(positions, values, color=colors)
    axis.set_yticks(positions, labels)
    axis.invert_yaxis()
    axis.set_xlabel("Recorded milliseconds")
    for bar, value in zip(bars, values):
        axis.text(value + 12, bar.get_y() + bar.get_height() / 2, f"{value:.3f}", va="center", fontsize=8, color=NAVY)
    axis.set_xlim(0, 820)
    axis.set_title("Live AWS detection-time breakdown, EXP-EC2-A (n = 1)", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(
        0.5,
        0.02,
        "Live AWS evidence. End-to-end time is 1633.586 ms. The residual is the recorded end-to-end time minus the five recorded stages.",
        ha="center",
        fontsize=8,
        color=SLATE,
    )
    figure.subplots_adjust(bottom=0.16, left=0.28, top=0.88)
    save_figure(figure, "fig_ec2_live_detection_time")


def figure_offline_time(timings: list[dict[str, str]]) -> None:
    labels = [row["case_id"].replace("EXP-", "") for row in timings]
    values = [float(row["mean_ms"]) for row in timings]
    figure, axis = plt.subplots(figsize=(11.2, 6.4))
    positions = list(range(len(labels)))
    axis.barh(positions, values, color=TEAL)
    axis.set_yticks(positions, labels, fontsize=7)
    axis.invert_yaxis()
    axis.set_xlabel("Mean local processing time (ms)")
    axis.set_title("Offline processing-time comparison across 27 fixtures", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(
        0.5,
        0.015,
        "Offline fixture evidence. Each bar is the recorded mean of 30 local iterations after 5 warm-up iterations. These values are not AWS API latency.",
        ha="center",
        fontsize=8,
        color=SLATE,
    )
    figure.subplots_adjust(bottom=0.12, left=0.16, top=0.9)
    save_figure(figure, "fig_ec2_offline_processing_time")


def figure_risk() -> None:
    labels = ["EC2-001 optional IMDSv2", "EC2-002 unencrypted EBS", "EC2-003 public-address indicator"]
    impact = [25, 20, 5]
    resource = [8, 10, 8]
    exposure = [0, 0, 10]
    bands = ["Medium", "Medium", "Low"]
    figure, axis = plt.subplots(figsize=(10.4, 5.2))
    positions = list(range(3))
    axis.barh(positions, impact, color=NAVY, label="Impact")
    axis.barh(positions, resource, left=impact, color=TEAL, label="Resource type")
    left = [a + b for a, b in zip(impact, resource)]
    axis.barh(positions, exposure, left=left, color=GOLD, label="Contextual exposure")
    for index, total in enumerate((33, 30, 23)):
        axis.text(total + 0.6, index, f"{total}  {bands[index]}", va="center", color=NAVY, fontsize=9)
    axis.set_yticks(positions, labels)
    axis.invert_yaxis()
    axis.set_xlim(0, 46)
    axis.set_xlabel("Priority score")
    axis.legend(frameon=False, loc="lower right")
    axis.set_title("Recorded EC2 risk scores and their components", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(
        0.5,
        0.02,
        "Offline fixture evidence. Scores follow the research proposal. The contextual cap of 24 does not bind at 23. No external severity validation is claimed.",
        ha="center",
        fontsize=8,
        color=SLATE,
    )
    figure.subplots_adjust(bottom=0.18, left=0.32, top=0.86)
    save_figure(figure, "fig_ec2_risk_prioritisation")


def figure_coverage(reasons: dict[str, int]) -> None:
    figure, axes = plt.subplots(1, 2, figsize=(11.2, 5.2))
    included = [3, 58]
    excluded = [0, 24]
    positions = [0, 1]
    axes[0].bar(positions, included, color=TEAL, label="Binary assessments")
    axes[0].bar(positions, excluded, bottom=included, color=SAND, label="Excluded non-binary")
    axes[0].set_xticks(positions, ["Live AWS\nEXP-EC2-A", "Offline fixtures"])
    axes[0].set_ylabel("Assessments")
    axes[0].legend(frameon=False)
    axes[0].set_title("Coverage by evidence class", color=NAVY)
    for index, (binary, left_out) in enumerate(zip(included, excluded)):
        axes[0].text(index, binary + left_out + 1.2, f"{binary + left_out}", ha="center", color=NAVY, fontsize=8)
    reason_labels = ["UNKNOWN", "ERROR", "NOT_APPLICABLE"]
    axes[1].bar(reason_labels, [reasons[label] for label in reason_labels], color=[SLATE, RED, GOLD])
    axes[1].set_ylabel("Excluded assessments")
    axes[1].set_title("Stored offline exclusion reasons", color=NAVY)
    for axis in axes:
        axis.spines["top"].set_visible(False)
        axis.spines["right"].set_visible(False)
    figure.text(
        0.5,
        0.02,
        "The two evidence classes are not pooled. Exclusion reasons are the tokens stored in the historical offline comparison file.",
        ha="center",
        fontsize=8,
        color=SLATE,
    )
    figure.subplots_adjust(bottom=0.16, top=0.84, wspace=0.28)
    save_figure(figure, "fig_ec2_assessment_coverage")


def build_tables(facts: dict) -> dict[str, list[dict]]:
    live = facts["live_counts"]
    offline = facts["offline_counts"]
    live_metrics = [
        {"metric": "evidence_class", "value": "live_aws", "status": "EXP-EC2-A"},
        {"metric": "valid_for_accuracy", "value": "true", "status": "recorded"},
        {"metric": "assessments", "value": "3", "status": "binary"},
        {"metric": "true_positives", "value": str(live["TP"]), "status": "count"},
        {"metric": "true_negatives", "value": str(live["TN"]), "status": "count"},
        {"metric": "false_positives", "value": str(live["FP"]), "status": "count"},
        {"metric": "false_negatives", "value": str(live["FN"]), "status": "count"},
        {"metric": "accuracy", "value": rate(live["TP"] + live["TN"], 3), "status": "defined"},
        {"metric": "precision", "value": rate(live["TP"], live["TP"] + live["FP"]), "status": "undefined"},
        {"metric": "recall", "value": rate(live["TP"], live["TP"] + live["FN"]), "status": "undefined"},
        {"metric": "f1_score", "value": "undefined", "status": "undefined"},
        {"metric": "specificity", "value": rate(live["TN"], live["TN"] + live["FP"]), "status": "defined"},
        {"metric": "false_positive_rate", "value": rate(live["FP"], live["FP"] + live["TN"]), "status": "defined"},
        {"metric": "false_negative_rate", "value": rate(live["FN"], live["FN"] + live["TP"]), "status": "undefined"},
        {"metric": "aws_api_calls", "value": "6", "status": "recorded"},
    ]
    offline_metrics = [
        {"metric": "evidence_class", "value": "offline_fixture", "status": "27 constructed fixtures"},
        {"metric": "assessments", "value": "82", "status": "all rule assessments"},
        {"metric": "binary_assessments", "value": "58", "status": "included"},
        {"metric": "excluded_assessments", "value": "24", "status": "non-binary"},
        {"metric": "true_positives", "value": "11", "status": "count"},
        {"metric": "true_negatives", "value": "47", "status": "count"},
        {"metric": "false_positives", "value": "0", "status": "count"},
        {"metric": "false_negatives", "value": "0", "status": "count"},
        {"metric": "accuracy", "value": rate(58, 58), "status": "defined"},
        {"metric": "precision", "value": rate(11, 11), "status": "defined"},
        {"metric": "recall", "value": rate(11, 11), "status": "defined"},
        {"metric": "f1_score", "value": rate(11, 11), "status": "defined"},
        {"metric": "specificity", "value": rate(47, 47), "status": "defined"},
        {"metric": "false_positive_rate", "value": rate(0, 47), "status": "defined"},
        {"metric": "false_negative_rate", "value": rate(0, 11), "status": "defined"},
    ]
    per_rule = []
    for row in facts["per_rule"]:
        tp = int(row["true_positives"])
        tn = int(row["true_negatives"])
        fp = int(row["false_positives"])
        fn = int(row["false_negatives"])
        per_rule.append(
            {
                "evidence_class": "offline_fixture",
                "rule_id": row["rule_id"],
                "true_positives": str(tp),
                "true_negatives": str(tn),
                "false_positives": str(fp),
                "false_negatives": str(fn),
                "recall": row["recall"],
                "specificity": row["specificity"],
                "false_positive_rate": rate(fp, fp + tn),
                "false_negative_rate": rate(fn, fn + tp),
            }
        )
    for rule_id in ("EC2-001", "EC2-002", "EC2-003"):
        per_rule.append(
            {
                "evidence_class": "live_aws",
                "rule_id": rule_id,
                "true_positives": "0",
                "true_negatives": "1",
                "false_positives": "0",
                "false_negatives": "0",
                "recall": "undefined",
                "specificity": rate(1, 1),
                "false_positive_rate": rate(0, 1),
                "false_negative_rate": "undefined",
            }
        )
    coverage = [
        {
            "evidence_class": "live_aws",
            "assessments": "3",
            "binary_included": "3",
            "excluded": "0",
            "exclusion_reason": "",
            "exclusion_count": "0",
        }
    ]
    for reason, count in (("UNKNOWN", 10), ("ERROR", 10), ("NOT_APPLICABLE", 4)):
        coverage.append(
            {
                "evidence_class": "offline_fixture",
                "assessments": "82",
                "binary_included": "58",
                "excluded": "24",
                "exclusion_reason": reason,
                "exclusion_count": str(count),
            }
        )
    timing = []
    for measure, value, note in (
        ("authentication", LIVE_REQUIRED["authentication_ms"], "Recorded live stage. Includes more than the STS call duration."),
        ("collection", LIVE_REQUIRED["collection_ms"], "Recorded live stage. Not the arithmetic sum of the six call rows."),
        ("configuration_verification", LIVE_REQUIRED["verification_ms"], "Recorded live stage."),
        ("rule_evaluation", LIVE_REQUIRED["evaluation_ms"], "Recorded live stage."),
        ("risk_scoring", LIVE_REQUIRED["scoring_ms"], "Recorded live stage. No FAIL finding was scored."),
        ("end_to_end", LIVE_REQUIRED["end_to_end_ms"], "Recorded live end-to-end time."),
        ("unassigned_residual", facts["residual_ms"], "End-to-end minus the five recorded stages. Not a separately instrumented stage."),
        ("sum_of_six_api_call_durations", facts["call_sum_ms"], "Sum of the six recorded call durations. A different interval from the stage timers."),
    ):
        timing.append(
            {
                "evidence_class": "live_aws",
                "measure": measure,
                "n": "1",
                "value_ms": value,
                "minimum_ms": value,
                "median_ms": value,
                "maximum_ms": value,
                "note": note,
            }
        )
    mean_values = [float(row["mean_ms"]) for row in facts["timings"]]
    timing.append(
        {
            "evidence_class": "offline_fixture",
            "measure": "case_mean_end_to_end_local",
            "n": "27",
            "value_ms": f"{statistics.fmean(mean_values):.3f}",
            "minimum_ms": f"{min(mean_values):.3f}",
            "median_ms": f"{statistics.median(mean_values):.3f}",
            "maximum_ms": f"{max(mean_values):.3f}",
            "note": "Summary of the 27 recorded case means. Not a new benchmark and not AWS latency.",
        }
    )
    for row in facts["timings"]:
        timing.append(
            {
                "evidence_class": "offline_fixture",
                "measure": row["case_id"],
                "n": "30",
                "value_ms": row["mean_ms"],
                "minimum_ms": row["minimum_ms"],
                "median_ms": row["median_ms"],
                "maximum_ms": row["maximum_ms"],
                "note": "Recorded local mean after 5 warm-up iterations. Sample SD is in the historical timing file.",
            }
        )
    return {
        "live_metrics": live_metrics,
        "offline_metrics": offline_metrics,
        "per_rule": per_rule,
        "coverage": coverage,
        "timing": timing,
    }


def inventory_rows() -> list[dict[str, str]]:
    rows = []

    def add(evidence_class: str, path: Path) -> None:
        file_hash, size = digest(path)
        rows.append(
            {
                "evidence_class": evidence_class,
                "relative_path": path.relative_to(ROOT).as_posix(),
                "sha256": file_hash,
                "bytes": str(size),
            }
        )

    for path in sorted(LIVE_RUN.iterdir()):
        if path.is_file():
            add("live_aws", path)
    for path in sorted(FIXTURES.rglob("*")):
        if path.is_file():
            add("offline_fixture", path)
    for path in sorted(PREP.iterdir()):
        if path.suffix == ".py" or not path.is_file():
            continue
        add("offline_recorded_result", path)
    add("integrity_manifest", INTEGRITY)
    return rows


def documents(facts: dict) -> dict[str, str]:
    configuration = facts["configuration"]
    deviation = configuration["protocol_deviation"]
    unverified = configuration["not_verified_by_scanner"]
    unverified_text = " ".join(f"({index}) {item}" for index, item in enumerate(unverified, start=1))
    group = configuration["security_group"]
    instance = configuration["instance"]
    evaluation = f"""# Controlled EC2 experimental evaluation

This evaluation reports the preserved live AWS read EXP-EC2-A and the preserved offline EC2 fixtures as separate evidence classes. The counts below were checked against the saved files before they were copied into this directory. Live and offline rows are not added into one accuracy figure. A rate whose denominator is zero is reported as undefined.

## 1. Evidence and design

EXP-EC2-A is the only live EC2 case. The preserved execution summary records `valid_for_accuracy` as true, six successful AWS API calls, and an end-to-end time of 1633.586 ms. The caller authenticated as `dissertation-scanner` in `eu-west-2`, and the saved summary records that the account matched the account supplied for that run. The account number is not repeated here.

The instance recorded by that read is `i-0e1a4f1e57494a259` (`dissertation-ec2-security-lab`), in VPC `vpc-07a1eb52264a86536`, with security group `sg-02abcab7b91af7dd5`. Metadata tokens were required, the hop limit was 1, public IPv4 was absent, and no IPv6 addresses were recorded. The attached volume `vol-088ff2cfa994d8432` was an 8 GiB gp3 volume with encryption collected as true. The security group had {group['inbound_rule_count']} inbound rules and {group['outbound_rule_count']} outbound rules.

The subnet condition is an operator-documented deviation, not a scanner observation of the route table: {deviation}

The scanner did not independently verify every configuration property named in the protocol. The preserved list is: {unverified_text}

The offline evidence consists of 27 constructed fixtures. Those fixtures produced 82 rule assessments. Fifty-eight assessments have binary ground truth and a binary detector label. Twenty-four assessments are excluded because the stored comparison marks them UNKNOWN (10), ERROR (10), or NOT_APPLICABLE (4). The positive class is FAIL and the negative class is PASS.

## 2. Live classification

The live comparison file contains three true negatives and no other binary outcome.

| Metric | Value | Status |
| --- | --- | --- |
| True positives | 0 | count |
| True negatives | 3 | count |
| False positives | 0 | count |
| False negatives | 0 | count |
| Accuracy | 1.000 (3/3) | defined |
| Specificity | 1.000 (3/3) | defined |
| False-positive rate | 0.000 (0/3) | defined |
| Precision | undefined | no predicted positive |
| Recall | undefined | no ground-truth positive |
| F1 | undefined | precision and recall are undefined |
| False-negative rate | undefined | no ground-truth positive |

Accuracy is defined because every live assessment has a negative ground-truth label and a negative prediction. Recall is undefined because the live experiment contains no positive misconfiguration. Precision is undefined because the live detector produced no positive prediction. Neither undefined rate is replaced by zero or by a percentage.

No positive misconfiguration was deployed for the live read. The three PASS results describe this baseline only. The live risk file contains a header and no scored finding, which is consistent with scoring being applied to FAIL findings.

## 3. Offline classification

The preserved offline metric file records 11 true positives, 47 true negatives, 0 false positives and 0 false negatives. The same counts are obtained by recounting `ec2_expected_vs_actual.csv`. The per-rule file attributes them as EC2-001 (2, 17, 0, 0), EC2-002 (3, 15, 0, 0) and EC2-003 (6, 15, 0, 0).

| Metric | Value | Status |
| --- | --- | --- |
| Fixtures | 27 | constructed |
| Assessments | 82 | all rules |
| Binary assessments | 58 | included |
| Excluded assessments | 24 | non-binary |
| True positives | 11 | count |
| True negatives | 47 | count |
| False positives | 0 | count |
| False negatives | 0 | count |
| Accuracy | 1.000 (58/58) | defined |
| Precision | 1.000 (11/11) | defined |
| Recall | 1.000 (11/11) | defined |
| F1 | 1.000 (11/11) | defined |
| Specificity | 1.000 (47/47) | defined |
| False-positive rate | 0.000 (0/47) | defined |
| False-negative rate | 0.000 (0/11) | defined |

Every offline rate in this table has a non-zero denominator, so a recorded zero is a defined rate on these fixtures. It is not an estimate for another account, another region, or a live positive case. The fixtures are repeated constructed configurations. They are not independent EC2 instances.

The historical comparison file stores the exclusion reason as the status token itself. The corrected classifier now supplies an explicit sentence for a non-binary assessment. The historical file was not regenerated, so this evaluation quotes the stored tokens.

## 4. Risk prioritisation

FAIL findings in the preserved offline risk file take one of three scores. The components were recomputed from the published weight table and matched every stored row.

| Rule | Class | Components | Score | Band | Cap |
| --- | --- | --- | --- | --- | --- |
| EC2-001 | misconfiguration | impact_ec2_imds 25 + resource_compute 8 | 33 | Medium | 100, does not bind |
| EC2-002 | misconfiguration | impact_ec2_ebs 20 + resource_data 10 | 30 | Medium | 100, does not bind |
| EC2-003 | contextual_indicator | impact_ec2_public_ip 5 + resource_compute 8 + internet_exposure_contextual 10 | 23 | Low | 24, does not bind |

The bands are Informational 0–9, Low 10–24, Medium 25–49, High 50–74 and Critical 75–100. EC2-001 and EC2-002 are security misconfigurations: optional instance-metadata tokens, and an unencrypted EBS volume. EC2-003 is a contextual exposure indicator. A public IPv4 or global IPv6 address contributes the contextual exposure weight of 10. The class cap of 24 prevents that indicator from entering the Medium band. The stored score of 23 is below the cap, so the cap does not change the total.

A contextual indicator is not a confirmed exposure path and it is not evidence that an exploit is possible. The live baseline had no public IPv4 address, so EC2-003 was PASS and was not scored. The fixtures do not set a production-context weight. PASS rows are not scored.

{METHODOLOGY_NOTE} {WHY_BANDS_DIFFER} No claim of externally validated severity is made.

The stored offline rows are EXP-EC2-B and the EC2-001 row of EXP-EC2-O at 33 Medium; EXP-EC2-F, EXP-EC2-G and the EC2-002 row of EXP-EC2-O at 30 Medium; and EXP-EC2-L, EXP-EC2-M, EXP-EC2-N, EXP-EC2-U, EXP-EC2-X and the EC2-003 row of EXP-EC2-O at 23 Low. Repeated fixtures that share a score are repeated observations of the same rule and weight, not independent severity estimates.

## 5. Detection time

The live stage times, in milliseconds, are authentication 638.409, collection 588.203, configuration verification 357.179, rule evaluation 0.056 and risk scoring 0.054. Their sum is {facts['stage_sum_ms']}. The recorded end-to-end time is 1633.586. The difference, {facts['residual_ms']} ms, is reported as an unassigned residual. It is not given a new operational name.

The six successful calls are `sts:GetCallerIdentity`, `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVpcs` and `ec2:DescribeNetworkInterfaces`. The sum of their recorded durations is {facts['call_sum_ms']} ms. That sum is a different interval from the stage timers. The STS duration in the call table is not the authentication stage time.

Each offline case discarded 5 warm-up iterations and retained 30 measured iterations. The recorded case-mean local times range from {min(facts['means']):.3f} ms to {max(facts['means']):.3f} ms. Those means describe local Python evaluation of constructed fixtures. They do not describe AWS API latency, and they are not subtracted from or divided into the live end-to-end time.

The historical timing benchmark was not rerun for this evaluation.

## 6. Corrections retained without rewriting history

An earlier runner treated a detector label other than PASS as a reason to mark a live baseline invalid. That rule is corrected. Validity now depends on authentication, authorisation, collection of the named instance, availability of the ground-truth fields, and agreement between the observed configuration and the registered secure baseline. A binary disagreement on a valid run remains a false positive or a false negative. The preserved EXP-EC2-A files were not rewritten. They remain valid because the three recorded labels are PASS, which satisfies both the retired rule and the corrected rule. The earlier account is `EC2_METHODOLOGICAL_VALIDITY_CORRECTION.md`.

The offline generator previously stopped, before writing aggregate metrics, when any detector outcome disagreed with a fixture label. Binary disagreements are now classified as false positives or false negatives and do not stop generation. A resource-set mismatch remains a schema error. A matching label with a different finding class or priority score remains a configuration error. Either of those errors still stops generation before timing files are written. Non-binary disagreements keep an explicit exclusion reason and stay out of the rates. The generator was not executed against the historical fixtures, because execution would replace the recorded timing samples. Isolated tests inject incorrect predictions and check that those predictions enter the metrics. The saved fixtures still agree with the detector, which is why the preserved counts contain no false positive and no false negative.

## 7. Limits of the claim

One live baseline was evaluated. No positive misconfiguration was deployed in that live experiment, so live recall is undefined. Positive detection evidence comes from the constructed fixtures. Agreement on all 58 comparable fixture assessments does not establish real-world generalisation. The subnet had an internet-gateway route in the operator-documented condition, while public IPv4 assignment was disabled and the security group had no inbound or outbound rules. Several configuration properties were not independently verified by the scanner. The risk scores are a research proposal. Cleanup of the instance and volume is operator-provided evidence, and billing, Elastic IP, NAT gateway and load-balancer absence were not part of that verification.

## 8. Figures

Figure. EC2 experimental methodology. The live AWS path and the offline fixture path stay in separate rows, and the detector label does not decide validity.

Figure. Live baseline confusion matrix for EXP-EC2-A. Three true negatives are shown. Precision, recall, F1 and the false-negative rate are undefined.

Figure. Offline fixture confusion matrix. Eleven true positives and 47 true negatives are shown. Twenty-four non-binary assessments are outside this matrix.

Figure. Per-rule classification performance on the offline fixtures. Live true negatives are not added to the bars.

Figure. Live detection-time processing breakdown. The residual is the difference between the recorded end-to-end time and the five recorded stages.

Figure. Offline processing-time comparison. The bars are recorded local means and are not AWS latency.

Figure. Risk prioritisation comparison. Optional IMDSv2 enforcement scores 33 Medium, an unencrypted EBS volume scores 30 Medium, and the public-address indicator scores 23 Low.

Figure. Assessment coverage and excluded outcomes. Live and offline coverage are shown separately, with the stored exclusion tokens.

PNG files are 300 DPI. Matching SVG files are in the same figures directory.
"""
    critical = f"""# Critical analysis of the controlled EC2 evaluation

## Internal and external validity

The live read has a narrow internal claim. The preserved summary records a successful authentication as `dissertation-scanner`, six successful read-only calls, collection of instance `{instance['instance_id']}`, and agreement between the observed configuration and the registered secure baseline. `valid_for_accuracy` is true on that record. The external claim is much smaller. The read is one instance, in one region, at one time. It cannot support a statement about EC2 configurations in general.

## The corrected validity rule

The retired live rule made validity depend on the detector returning PASS for all three baseline rules. A false positive on an otherwise valid secure baseline would have been excluded from accuracy. That is a selection rule, not a measurement of the detector. The corrected rule keeps identity, authorisation, collection and configuration agreement, and it leaves a binary disagreement inside the confusion matrix. The preserved EXP-EC2-A directory does not demonstrate the defect in its numbers, because its three labels are true negatives. It remains usable as a negative baseline. It does not show how the corrected rule behaves on a live false positive. That behaviour is covered by regression tests, not by another AWS read.

A public address on the live baseline would still make the run invalid, because the registered ground truth for EXP-EC2-A is a secure configuration. That exclusion is a failed experimental condition. It is not a false positive. A counted false positive requires the configuration to match the registered ground truth while the detector returns FAIL.

## The corrected generator

Stopping the offline report because a prediction was wrong would have published metrics only when the detector agreed with the fixtures. The correction removes that stop for binary disagreements and keeps a stop for schema and configuration defects. Those two failures answer different questions. A schema error means the fixture and the detector did not even refer to the same resources. A configuration error means the label matched but the finding class or the score did not match the registered expectation. An incorrect binary label means the experiment ran and the detector was wrong.

The historical metric files were left in place. Regenerating them would have replaced the timing samples even though the current fixtures still agree with the detector. The agreement was checked by evaluating the fixtures in tests, without writing timing files. The published offline counts therefore remain the original counts: 11 true positives, 47 true negatives, and no false result among the 58 binary assessments.

## What the confusion matrices can support

The live matrix supports a statement about three negative assessments on one baseline. It does not support sensitivity, precision, or a false-negative rate. Reporting any of those as zero or as a percentage would invent a positive case that was not deployed.

The offline matrix supports a statement about the hand-specified fixtures. The 11 true positives are the positive detection evidence in this evaluation. They were constructed so that the rule specification would fail. Agreement on the design set is expected to be high. It is evidence that the implementation matches the specification on those rows. It is not evidence that the same rules would separate secure and insecure instances in a population that was not used to write the fixtures.

The 24 excluded rows are part of the method. UNKNOWN, ERROR and NOT_APPLICABLE are not treated as PASS and are not treated as FAIL. Coverage is 58 of 82 binary comparisons. An evaluation that quoted only the binary accuracy and omitted the exclusions would overstate how much of the fixture set entered the matrix.

## Misconfiguration and contextual indication

EC2-001 scores 33 because the impact weight for optional metadata tokens is 25 and the compute-resource weight is 8. EC2-002 scores 30 because the unencrypted-volume impact weight is 20 and the data-resource weight is 10. Both are in the Medium band, which runs from 25 to 49. Both are classed as misconfigurations, with a cap of 100 that does not change either score.

EC2-003 scores 23 because the public-address impact weight is 5, the compute-resource weight is 8, and the contextual exposure weight is 10. The finding class is `contextual_indicator`. The cap of 24 would have reduced a larger total, but 23 is already below it. The Low band runs from 10 to 24. The score says that a public address is worth recording and is not, on this scale, in the same band as optional metadata tokens or an unencrypted volume.

That ordering is a proposal. It was not fitted to incident data, and it was not checked against an external severity taxonomy. The same number must not be read as a probability of compromise. A public address can be unused, restricted somewhere the scanner did not look, or paired with a path the three rules do not test. The live group had no inbound and no outbound rules, which is a different fact from the address indicator. The fixtures that score 23 do so because an address was present in the constructed instance, not because reachability was demonstrated.

## The network condition that the scanner did not collect

The preserved deviation states: {deviation} Public IPv4 on the instance was null, and the group rule counts were zero. The route itself is outside the scanner's calls. `ec2:DescribeRouteTables` was not used. The evaluation can say that the recorded instance had no public address and that the recorded group had no rules. It cannot say that the scanner verified the absence of an internet route. The operator-documented route is therefore a limit on the network interpretation of the baseline, not a detected EC2-003 finding.

The same limit applies to the image name, the CPU credit specification, the absence of user data, and the KMS alias. The volume encryption flag and the key identifier returned by `DescribeVolumes` were collected. The alias `aws/ebs` was not resolved, because no KMS call was made.

## Time

The live figure of 1633.586 ms answers how long this one read-only run took, including authentication and EC2 API time. The offline means, all below a tenth of a millisecond, answer how long local evaluation of a fixture took on the machine that recorded them. Putting those numbers on one axis would look like a performance improvement. It would be a change of subject. The residual of {facts['residual_ms']} ms is disclosed so that the stage bars are not mistaken for a partition of the end-to-end time.

## Cleanup evidence

The cleanup document is labelled as operator-provided CLI evidence. It reports the research instance as terminated, the recorded volume as not found, and no network interface left on the research security group. This evaluation does not treat that document as a command log produced by the analysis environment. Billing, Elastic IP addresses, NAT gateways and load balancers were outside the operator's reported checks. The research security group, VPC, S3 bucket and read-only scanner identity were retained. The checked-in scope remains closed.
"""
    limitations = f"""# Research limitations of the controlled EC2 evaluation

## One live baseline

Only EXP-EC2-A was executed as a live EC2 read. The result is one authenticated observation of one named instance. No second live instance, no repeat of the same read, and no live variation of the configuration entered the accuracy table.

## No live positive case

No positive misconfiguration was deployed in the live EC2 experiment. EC2-001, EC2-002 and EC2-003 were all PASS. Live precision, recall, F1 and the false-negative rate are undefined. They are not reported as zero and they are not reported as a percentage.

## Positive evidence is offline

The 11 true positives come from constructed offline fixtures. A fixture states the configuration the detector should see. It does not show that an equivalent instance was launched, that the AWS API returned that configuration, or that an attacker could use it.

## Observed agreement is not generalisation

The offline binary matrix contains no false positive and no false negative. Perfect observed classification on these 58 assessments does not establish real-world generalisation. The rows were specified from the same rules that the detector implements. A later instance population could produce disagreements that this design set does not contain.

## Subnet route, address assignment and security-group rules

The selected subnet contained an internet-gateway route. That route is operator-documented. Public IPv4 assignment was disabled, and the recorded public IPv4 value is null. The security group had no inbound rules and no outbound rules. The baseline is therefore not described as an instance with no possible network path. It is described as an instance whose recorded address and recorded group rules matched the secure ground truth, with a route condition the scanner did not collect.

## Properties the scanner did not verify

The preserved evidence lists properties that were not independently verified by the scanner: {unverified_text} Encryption of the attached volume was collected. The KMS alias was not.

## Outcome-dependent validity

The live runner previously could mark a run invalid because a baseline rule was not PASS. That outcome-dependent rule has been corrected. The historical EXP-EC2-A files were not rewritten, because their labels were already PASS. The correction is visible in the current code and in regression tests. It is not visible as a changed historical confusion matrix.

## Offline generator behaviour

The offline generator previously stopped before writing metrics when a detector outcome disagreed with an expected fixture label. Binary disagreements are now retained as false positives or false negatives. Schema errors and invalid configuration comparisons still stop generation, and they are not labelled as false predictions. Non-binary assessments retain explicit exclusion reasons, and coverage is reported. The historical timing files and historical metric files were not regenerated.

## Severity is not externally validated

The scores 33 Medium, 30 Medium and 23 Low follow the published research weights and bands. They were not fitted to the IAM notebook data and they were not checked against an external severity taxonomy. The evaluation does not claim confirmed exploitability for any finding. The public-address result remains a contextual indicator under a cap of 24.

## Live latency and local processing time

The live times include AWS API latency for one run. The offline times are local processing times for constructed fixtures, with no AWS call. The two series answer different questions and are not combined into a speed-up.

## Cleanup and billing

Instance termination, volume absence and the empty network-interface count are operator-provided results. Billing verification remains outstanding. The operator report also does not confirm the absence of an Elastic IP address, a NAT gateway, or a load balancer. The research security group, the research VPC, the research S3 bucket and the read-only scanner identity were retained. The analysis environment made no AWS API call while producing this evaluation, and it did not create, modify or delete an AWS resource.
"""
    guide = """# Reproducibility guide for the EC2 evaluation

## Scope that must stay closed

`ec2_experiment_scope.json` keeps `operator_approved` false, `live_execution_authorised` false, and `instance_ids` empty. Those values do not authorise a live read. This evaluation does not supply the confirmation phrase and does not supply an account id. A closed scope is a precondition of the generation script. If the scope is open, the script stops before writing.

## What is read

The generation script reads the preserved EXP-EC2-A directory `ec2_runs/EXP-EC2-A/20261208T203209Z/`, the offline comparison, metric, timing and risk files in `ec2_preparation/`, the fixture directories, and the published weight table. It checks the SHA-256 integrity manifest created before the generator correction. It also checks the 109-file protected-research manifest, the 61-file S3 manifest, and the 7-file VPC-A manifest, because those paths are part of the integrity manifest.

## What is not run

The script does not call AWS and does not create a session. It does not call `measure_case`. It does not call the offline generator's `main`. Running that `main` would evaluate the fixtures and then replace `timing_samples.json` even when the labels still match. The recorded timing benchmark therefore stays the historical one.

Detection rules, risk weights, severity bands, fixture files and expected labels are inputs. The script compares stored risk scores with the weight table and stops if they differ. It does not change the table.

## Command

From the repository root, with the existing project environment:

`python research_results/aws_multiservice/controlled_experiments/ec2_final_evaluation/generate_ec2_final_evaluation.py`

A matching run prints the verified counts and writes this directory again. Figure and PDF bytes can differ across machines and library versions. The classification counts must not differ. The script raises if a preserved count, hash, scope flag, or risk component disagrees with the checks in this guide.

## Counts a matching run must obtain

Live EXP-EC2-A: valid for accuracy, true positives 0, true negatives 3, false positives 0, false negatives 0, AWS API calls 6. Stage times 638.409, 588.203, 357.179, 0.056 and 0.054 ms. End-to-end time 1633.586 ms. Residual 49.685 ms.

Offline fixtures: 27 fixtures, 82 assessments, 58 binary assessments, 24 exclusions, true positives 11, true negatives 47, false positives 0, false negatives 0.

Risk rows: 33 Medium, 30 Medium and 23 Low, with the components recorded in `risk_prioritisation_results.csv`.

Undefined live rates remain the string `undefined`.

## Tests

The offline-generator regression tests construct false positives, false negatives, a resource-set mismatch, a score mismatch and a non-binary result. They do not write fixture timing files. The full suite is:

`python -m pytest -q --tb=line`

That suite also checks the protected-research hashes, the S3 hashes, the VPC-A hashes, the seven live EC2 hashes, the integrity manifest, and `ec2_completed_evaluation_hashes.csv`.

## Integrity files

`ec2_research_integrity_manifest.csv` freezes the research evidence that this evaluation must not change. It deliberately excludes `run_ec2_offline_evaluation.py`, because that file is the corrected generator, and it excludes this evaluation directory, because this directory is the new product.

`ec2_completed_evaluation_hashes.csv` is written beside this directory after the evaluation files exist. It covers the files inside `ec2_final_evaluation/` and does not cover itself. A later change to a figure, a table, or a sentence should change that manifest only through a deliberate regeneration.

## Out of scope

CloudTrail collection and dashboard integration are not started by this script. No AWS resource is created, modified, or deleted.
"""
    return {
        "EC2_CONTROLLED_EXPERIMENT_EVALUATION.md": evaluation,
        "EC2_CRITICAL_ANALYSIS.md": critical,
        "EC2_RESEARCH_LIMITATIONS.md": limitations,
        "EC2_REPRODUCIBILITY_GUIDE.md": guide,
    }


def assert_language() -> None:
    pattern = re.compile(r"\b(I|me|we|my|our|us)\b", re.IGNORECASE)
    banned = ("100%", "100 percent")
    for name in (
        "EC2_CONTROLLED_EXPERIMENT_EVALUATION.md",
        "EC2_CRITICAL_ANALYSIS.md",
        "EC2_RESEARCH_LIMITATIONS.md",
        "EC2_REPRODUCIBILITY_GUIDE.md",
    ):
        text = (OUT / name).read_text(encoding="utf-8")
        cleaned = re.sub(r"\bi-[0-9a-fA-F]+\b", "instance", text)
        found = sorted(set(pattern.findall(cleaned)))
        require(not found, f"{name} contains a first-person form: {found}")
        for token in banned:
            require(token not in text, f"{name} contains {token}")
    evaluation = (OUT / "EC2_CONTROLLED_EXPERIMENT_EVALUATION.md").read_text(encoding="utf-8")
    require(evaluation.count("undefined") >= 4, "The evaluation does not report the undefined live rates.")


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
    styles.add(ParagraphStyle(name="BodyJust", fontName="DejaVu", fontSize=9, leading=12.4, alignment=TA_JUSTIFY, textColor=colors.HexColor(NAVY), spaceAfter=8))
    styles.add(ParagraphStyle(name="H1x", fontName="DejaVuBold", fontSize=15, leading=19, textColor=colors.HexColor(NAVY), spaceAfter=10, spaceBefore=2))
    styles.add(ParagraphStyle(name="H2x", fontName="DejaVuBold", fontSize=12, leading=15, textColor=colors.HexColor(NAVY), spaceBefore=10, spaceAfter=6))
    styles.add(ParagraphStyle(name="Caption", fontName="DejaVu", fontSize=8, leading=10.5, textColor=colors.HexColor(SLATE), spaceBefore=2, spaceAfter=10))
    styles.add(ParagraphStyle(name="Cell", fontName="DejaVu", fontSize=7.5, leading=9.4, textColor=colors.HexColor(NAVY)))
    styles.add(ParagraphStyle(name="HeadCell", fontName="DejaVuBold", fontSize=7.5, leading=9.4, textColor=colors.white))

    def escape(text: str) -> str:
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

    story = []
    lines = markdown.splitlines()
    index = 0
    figure_index = 0
    while index < len(lines):
        line = lines[index].rstrip()
        if line.startswith("# "):
            story.append(Paragraph(escape(line[2:]), styles["H1x"]))
        elif line.startswith("## "):
            story.append(Paragraph(escape(line[3:]), styles["H2x"]))
        elif line.startswith("| ") and index + 1 < len(lines) and lines[index + 1].startswith("| ---"):
            headers = [cell.strip() for cell in line.strip("|").split("|")]
            index += 2
            data = [[Paragraph(escape(cell), styles["HeadCell"]) for cell in headers]]
            while index < len(lines) and lines[index].startswith("| "):
                cells = [cell.strip() for cell in lines[index].strip("|").split("|")]
                data.append([Paragraph(escape(cell), styles["Cell"]) for cell in cells])
                index += 1
            if len(headers) == 3:
                widths = [3.6 * cm, 8.4 * cm, 4.6 * cm]
            elif len(headers) == 6:
                widths = [1.7 * cm, 2.8 * cm, 6.4 * cm, 1.4 * cm, 1.6 * cm, 3.3 * cm]
            else:
                widths = [17.2 * cm / len(headers)] * len(headers)
            table = Table(data, repeatRows=1, colWidths=widths)
            table.setStyle(
                TableStyle(
                    [
                        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(NAVY)),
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
        elif line.startswith("Figure. "):
            require(figure_index < len(FIGURE_STEMS), "The PDF contains more figure captions than figures.")
            image_path = FIGURES / f"{FIGURE_STEMS[figure_index]}.png"
            figure_index += 1
            with PILImage.open(image_path) as image:
                width, height = image.size
            display_w = 16.4 * cm
            display_h = display_w * height / width
            if display_h > 16 * cm:
                display_h = 16 * cm
                display_w = display_h * width / height
            story.append(Spacer(1, 4))
            story.append(Image(str(image_path), width=display_w, height=display_h))
            story.append(Paragraph(escape(line[8:]), styles["Caption"]))
        elif line.startswith("- "):
            story.append(Paragraph("• " + escape(line[2:]), styles["BodyJust"]))
        elif line.strip():
            story.append(Paragraph(escape(line).replace("`", ""), styles["BodyJust"]))
        index += 1
    require(figure_index == len(FIGURE_STEMS), "The PDF did not place every figure.")

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("DejaVu", 8)
        canvas.setFillColor(colors.HexColor(SLATE))
        canvas.drawString(1.6 * cm, 1.05 * cm, "EC2 evaluation. Live AWS evidence and offline fixtures are separate.")
        canvas.drawRightString(A4[0] - 1.6 * cm, 1.05 * cm, str(doc.page))
        canvas.restoreState()

    document = SimpleDocTemplate(
        str(OUT / "EC2_CONTROLLED_EXPERIMENT_EVALUATION.pdf"),
        pagesize=A4,
        leftMargin=1.7 * cm,
        rightMargin=1.7 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title="Controlled EC2 experimental evaluation",
    )
    document.build(story, onFirstPage=footer, onLaterPages=footer)


def write_completed_hashes() -> None:
    rows = []
    for path in sorted(OUT.rglob("*")):
        if path.is_file():
            file_hash, size = digest(path)
            rows.append({"relative_path": path.relative_to(ROOT).as_posix(), "sha256": file_hash, "bytes": str(size)})
    write_csv(COMPLETED, ["relative_path", "sha256", "bytes"], rows)


def main() -> None:
    require(not COMPLETED.exists() or COMPLETED.parent == CONTROLLED, "Completed hash path is unexpected.")
    before = check_manifest(INTEGRITY)
    check_manifest(HASH_MANIFEST, 109)
    check_manifest(S3_MANIFEST, 61)
    check_manifest(VPC_A_MANIFEST, 7)
    facts = load_facts()
    plt.rcParams.update({"font.family": "DejaVu Sans", "axes.unicode_minus": False, "figure.facecolor": "white"})
    figure_methodology()
    figure_confusion(
        facts["live_counts"],
        "fig_ec2_live_confusion_matrix",
        "Live AWS confusion matrix, EXP-EC2-A",
        "Live AWS evidence. n = 3 binary assessments. No positive ground-truth case was deployed.",
    )
    figure_confusion(
        facts["offline_counts"],
        "fig_ec2_offline_confusion_matrix",
        "Offline fixture confusion matrix",
        "Offline fixture evidence. 58 binary assessments. 24 non-binary assessments are excluded.",
    )
    figure_per_rule(facts["per_rule"])
    figure_live_time(facts["residual_ms"])
    figure_offline_time(facts["timings"])
    figure_risk()
    figure_coverage(facts["exclusion_reasons"])

    tables = build_tables(facts)
    write_csv(OUT / "live_classification_metrics.csv", ["metric", "value", "status"], tables["live_metrics"])
    write_csv(OUT / "offline_classification_metrics.csv", ["metric", "value", "status"], tables["offline_metrics"])
    write_csv(
        OUT / "per_rule_metrics.csv",
        ["evidence_class", "rule_id", "true_positives", "true_negatives", "false_positives", "false_negatives", "recall", "specificity", "false_positive_rate", "false_negative_rate"],
        tables["per_rule"],
    )
    write_csv(
        OUT / "assessment_coverage.csv",
        ["evidence_class", "assessments", "binary_included", "excluded", "exclusion_reason", "exclusion_count"],
        tables["coverage"],
    )
    write_csv(
        OUT / "detection_time_summary.csv",
        ["evidence_class", "measure", "n", "value_ms", "minimum_ms", "median_ms", "maximum_ms", "note"],
        tables["timing"],
    )
    live_unscored = []
    for rule_id, resource_id in (
        ("EC2-001", "i-0e1a4f1e57494a259"),
        ("EC2-002", "vol-088ff2cfa994d8432"),
        ("EC2-003", "i-0e1a4f1e57494a259"),
    ):
        live_unscored.append(
            {
                "evidence_class": "live_aws",
                "case_id": "EXP-EC2-A",
                "rule_id": rule_id,
                "resource_id": resource_id,
                "finding_class": "none",
                "impact_component": "",
                "impact_points": "",
                "resource_component": "",
                "resource_points": "",
                "exposure_component": "",
                "exposure_points": "",
                "priority_score": "",
                "priority_band": "not_scored",
                "class_cap": "",
                "cap_binds": "",
                "stored_score_matches_components": "not_scored",
            }
        )
    write_csv(
        OUT / "risk_prioritisation_results.csv",
        list(live_unscored[0].keys()),
        live_unscored + facts["risk_rows"],
    )
    texts = documents(facts)
    for name, text in texts.items():
        (OUT / name).write_text(text, encoding="utf-8")
    assert_language()
    write_pdf(texts["EC2_CONTROLLED_EXPERIMENT_EVALUATION.md"])
    pdf_bytes = (OUT / "EC2_CONTROLLED_EXPERIMENT_EVALUATION.pdf").read_bytes()
    require(pdf_bytes.startswith(b"%PDF-"), "The evaluation PDF was not written.")
    for stem in FIGURE_STEMS:
        png = FIGURES / f"{stem}.png"
        svg = FIGURES / f"{stem}.svg"
        require(png.is_file() and svg.is_file(), f"Missing figure {stem}")
        with PILImage.open(png) as image:
            dpi = image.info.get("dpi")
            require(bool(dpi) and abs(dpi[0] - 300) <= 1 and abs(dpi[1] - 300) <= 1, f"{stem} PNG is not 300 DPI: {dpi}")
    after = check_manifest(INTEGRITY)
    require([row["actual_sha256"] for row in before] == [row["actual_sha256"] for row in after], "Integrity manifest changed while writing the evaluation.")
    write_csv(
        OUT / "protected_hash_verification.csv",
        ["category", "relative_path", "expected_sha256", "actual_sha256", "expected_bytes", "actual_bytes", "match"],
        after,
    )
    write_csv(OUT / "evidence_inventory.csv", ["evidence_class", "relative_path", "sha256", "bytes"], inventory_rows())
    manifest_hash, manifest_bytes = digest(INTEGRITY)
    payload = {
        "evidence_classes_pooled": False,
        "aws_calls_made_by_this_evaluation": 0,
        "aws_resources_changed": False,
        "historical_timing_benchmark_rerun": False,
        "operator_approved": False,
        "live_execution_authorised": False,
        "scope_instance_ids_empty": True,
        "live_experiment": "EXP-EC2-A",
        "live_valid_for_accuracy": True,
        "live_true_positives": 0,
        "live_true_negatives": 3,
        "live_false_positives": 0,
        "live_false_negatives": 0,
        "live_aws_api_calls": 6,
        "live_authentication_ms": "638.409",
        "live_collection_ms": "588.203",
        "live_configuration_verification_ms": "357.179",
        "live_rule_evaluation_ms": "0.056",
        "live_risk_scoring_ms": "0.054",
        "live_end_to_end_ms": "1633.586",
        "live_unassigned_residual_ms": facts["residual_ms"],
        "live_accuracy": "1.000 (3/3)",
        "live_precision": "undefined",
        "live_recall": "undefined",
        "live_f1_score": "undefined",
        "live_false_negative_rate": "undefined",
        "offline_fixtures": 27,
        "offline_assessments": 82,
        "offline_binary_assessments": 58,
        "offline_excluded_assessments": 24,
        "offline_true_positives": 11,
        "offline_true_negatives": 47,
        "offline_false_positives": 0,
        "offline_false_negatives": 0,
        "offline_accuracy": "1.000 (58/58)",
        "risk_scores": [
            {"rule_id": "EC2-001", "score": 33, "band": "Medium", "finding_class": "misconfiguration"},
            {"rule_id": "EC2-002", "score": 30, "band": "Medium", "finding_class": "misconfiguration"},
            {"rule_id": "EC2-003", "score": 23, "band": "Low", "finding_class": "contextual_indicator"},
        ],
        "integrity_manifest_sha256": manifest_hash,
        "integrity_manifest_bytes": manifest_bytes,
        "integrity_files_checked": len(after),
        "protected_hashes_match": True,
    }
    (OUT / "evaluation_facts.json").write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    write_completed_hashes()
    print(json.dumps({key: payload[key] for key in ("live_true_negatives", "offline_true_positives", "offline_binary_assessments", "integrity_files_checked", "aws_calls_made_by_this_evaluation")}))


if __name__ == "__main__":
    main()
