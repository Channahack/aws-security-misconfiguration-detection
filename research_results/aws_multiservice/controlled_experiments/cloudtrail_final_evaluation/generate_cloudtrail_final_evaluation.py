"""Build the final CloudTrail evaluation from preserved evidence.

This script reads saved files. It does not call AWS, does not create or
change a trail, does not rerun the offline timing benchmark, and does not
rewrite the live EXP-CT-LIVE evidence or the historical fixture results.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from decimal import Decimal
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch, Rectangle
from PIL import Image as PILImage

ROOT = Path(__file__).resolve().parents[4]
CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
OUT = CONTROLLED / "cloudtrail_final_evaluation"
FIGURES = OUT / "figures"
PREP = CONTROLLED / "cloudtrail_preparation"
LIVE_RUN = CONTROLLED / "cloudtrail_runs" / "EXP-CT-LIVE" / "20261210T034819Z"
SCOPE = CONTROLLED / "cloudtrail_experiment_scope.json"
GROUND = PREP / "cloudtrail_live_ground_truth.json"
COMPLETED = CONTROLLED / "cloudtrail_completed_evaluation_hashes.csv"
HASH_MANIFEST = ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv"
S3_MANIFEST = CONTROLLED / "s3_completed_research_hashes.csv"
VPC_A_MANIFEST = CONTROLLED / "vpc_exp_a_evidence_hashes.csv"
VPC_MANIFEST = CONTROLLED / "vpc_completed_evaluation_hashes.csv"
EC2_INTEGRITY = CONTROLLED / "ec2_research_integrity_manifest.csv"
EC2_COMPLETED = CONTROLLED / "ec2_completed_evaluation_hashes.csv"
BEFORE = OUT / "live_evidence_sha256_before.csv"

NAVY = "#1B3A4B"
TEAL = "#1F6F6A"
GOLD = "#B0893E"
SLATE = "#5C6B73"
PAPER = "#F7F4EE"
SAND = "#E4D9C8"
GREEN = "#2E6B4F"
AMBER = "#C47B2B"
RED = "#8C3A3A"

LIVE_FILES = (
    "actual_rule_outcomes.csv",
    "api_performance.csv",
    "configuration_evidence.json",
    "execution_summary.json",
    "expected_vs_actual.csv",
    "risk_findings.csv",
)
FIGURE_STEMS = (
    "fig_ct_methodology",
    "fig_ct_live_confusion_matrix",
    "fig_ct_offline_confusion_matrix",
    "fig_ct_per_rule_performance",
    "fig_ct_live_detection_time",
    "fig_ct_api_performance",
    "fig_ct_risk_prioritisation",
    "fig_ct_assessment_coverage",
)
METHODOLOGY_NOTE = (
    "These weights are a transparent research proposal for the multi-service rule findings. "
    "They are not the dissertation IAM notebook risk engine, they were not fitted to the IAM dataset, "
    "and they are not an externally validated severity scale."
)
WHY_BANDS_DIFFER = (
    "The notebook IAM engine scores one user profile with weights 30, 25, 20, 20, 10, 10, 10 and 5, "
    "and bands Low 0-19, Medium 20-39, High 40-69 and Critical 70-100. "
    "The multi-service scale scores a single rule finding from exposure, permission breadth, resource type and impact, "
    "then caps the total by finding class: contextual_indicator 24, control_gap 49, permission_indicator 74, misconfiguration 100. "
    "Its bands are Informational 0-9, Low 10-24, Medium 25-49, High 50-74 and Critical 75-100. "
    "The scales differ because they answer different questions and were not fitted to the same labelled rows."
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


def number(raw: str, key: str) -> str:
    found = re.search(rf'"{key}":\s*(-?\d+(?:\.\d+)?)', raw)
    require(found is not None, f"Missing {key}")
    return found.group(1)


def rate(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "undefined"
    return f"{numerator / denominator:.3f} ({numerator}/{denominator})"


def check_manifest(path: Path, expected_count: int) -> list[dict[str, str]]:
    rows = read_csv(path)
    require(len(rows) == expected_count, f"{path.name} has {len(rows)} rows, expected {expected_count}")
    verified = []
    for row in rows:
        file_path = ROOT / row["relative_path"]
        file_hash, size = digest(file_path)
        require(file_hash == row["sha256"], row["relative_path"])
        require(size == int(row["bytes"]), row["relative_path"])
        verified.append({"manifest": path.name, "relative_path": row["relative_path"], "sha256": file_hash, "bytes": str(size), "status": "matched"})
    return verified


def snapshot_live_evidence() -> list[dict[str, str]]:
    rows = []
    for name in LIVE_FILES:
        file_hash, size = digest(LIVE_RUN / name)
        rows.append({"relative_path": (LIVE_RUN / name).relative_to(ROOT).as_posix(), "sha256": file_hash, "bytes": str(size)})
    write_csv(BEFORE, ["relative_path", "sha256", "bytes"], rows)
    return rows


def require_live_unchanged(before: list[dict[str, str]]) -> None:
    for row in before:
        file_hash, size = digest(ROOT / row["relative_path"])
        require(file_hash == row["sha256"] and size == int(row["bytes"]), row["relative_path"])


def load_facts() -> dict:
    raw = (LIVE_RUN / "execution_summary.json").read_text(encoding="utf-8")
    summary = json.loads(raw)
    require(summary["valid_for_accuracy"] is True, "Live run is not valid for accuracy.")
    require(summary["identity"]["status"] == "authenticated", "Identity status was not authenticated.")
    require(summary["identity"]["user_name"] == "dissertation-scanner", "Scanner identity differs.")
    require(summary["identity"]["account_matched"] is True, "Account did not match.")
    require(summary["home_region_restriction"] == "eu-west-2", "Home-region restriction is not eu-west-2.")
    require(summary["aws_call_count"] == 3, "API call count is not 3.")
    require(summary["started_at"] == "2026-12-10T03:48:19Z", "Start time differs.")
    require(summary["offline_fixtures_combined"] is False, "Live summary pools offline fixtures.")
    coverage = summary["assessment_coverage"]
    require(coverage["assessments"] == 3 and coverage["binary_included"] == 2 and coverage["excluded"] == 1, "Live coverage differs.")
    require(
        [coverage["true_positives"], coverage["true_negatives"], coverage["false_positives"], coverage["false_negatives"]] == [2, 0, 0, 0],
        "Live confusion counts differ.",
    )
    stages = {
        "authentication_ms": "420.008",
        "collection_ms": "348.956",
        "verification_ms": "0.003",
        "evaluation_ms": "0.060",
        "scoring_ms": "0.064",
        "end_to_end_ms": "774.088",
    }
    for key, expected in stages.items():
        require(Decimal(number(raw, key)) == Decimal(expected), f"{key} differs from the preserved summary.")
    residual = Decimal(stages["end_to_end_ms"]) - sum(Decimal(stages[key]) for key in stages if key != "end_to_end_ms")
    require(residual == Decimal("4.997"), f"Residual is {residual}.")
    calls = read_csv(LIVE_RUN / "api_performance.csv")
    require(len(calls) == 3 and all(row["outcome"] == "success" for row in calls), "API rows differ.")
    require([row["operation"] for row in calls] == ["get_caller_identity", "list_trails", "describe_trails"], "API operation set differs.")
    require(sum(Decimal(row["elapsed_ms"]) for row in calls) == Decimal("672.851"), "API duration differs.")
    require(all(row["operation"] != "get_trail_status" for row in calls), "GetTrailStatus was called.")
    configuration = json.loads((LIVE_RUN / "configuration_evidence.json").read_text(encoding="utf-8"))
    require(configuration["account_level_complete"] is True and configuration["trails"] == [] and configuration["problems"] == [], "Configuration evidence differs.")
    comparisons = read_csv(LIVE_RUN / "expected_vs_actual.csv")
    require(len(comparisons) == 3, "Comparison row count differs.")
    outcomes = read_csv(LIVE_RUN / "actual_rule_outcomes.csv")
    require([row["assessment_status"] for row in outcomes] == ["FAIL", "FAIL", "NOT_APPLICABLE"], "Live statuses differ.")
    risks = read_csv(LIVE_RUN / "risk_findings.csv")
    require([(row["rule_id"], row["priority_score"], row["priority_band"]) for row in risks] == [("CT-001", "31", "Medium"), ("CT-002", "21", "Low")], "Live risk rows differ.")

    offline_metrics = read_csv(PREP / "cloudtrail_classification_metrics.csv")
    offline_values = {row["metric"]: row["value"] for row in offline_metrics}
    require(offline_values["true_positives"] == "12" and offline_values["true_negatives"] == "27", "Offline counts differ.")
    require(offline_values["false_positives"] == "0" and offline_values["false_negatives"] == "0", "Offline errors differ.")
    coverage_row = read_csv(PREP / "cloudtrail_assessment_coverage.csv")[0]
    require([coverage_row[key] for key in ("assessments", "binary_included", "excluded")] == ["69", "39", "30"], "Offline coverage differs.")
    reasons = {row["exclusion_reason"]: int(row["count"]) for row in read_csv(PREP / "cloudtrail_exclusion_reasons.csv")}
    require(reasons["UNKNOWN is excluded from the binary confusion matrix"] == 22, "UNKNOWN count differs.")
    require(reasons["ERROR is excluded from the binary confusion matrix"] == 7, "ERROR count differs.")
    require(reasons["NOT_APPLICABLE is excluded from the binary confusion matrix"] == 1, "Offline NOT_APPLICABLE count differs.")
    per_rule = read_csv(PREP / "cloudtrail_per_rule_metrics.csv")
    require([row["rule_id"] for row in per_rule] == ["CT-001", "CT-002", "CT-003"], "Offline rule order differs.")
    timings = read_csv(PREP / "cloudtrail_local_processing_times.csv")
    require(len(timings) == 21, "Offline fixture count differs.")
    require(all(row["warmup_iterations"] == "5" and row["measured_iterations"] == "30" for row in timings), "Timing protocol differs.")
    means = [Decimal(row["mean_ms"]) for row in timings]
    require(min(means) == Decimal("0.029") and max(means) == Decimal("0.053"), "Offline timing range differs.")
    offline_risk = read_csv(PREP / "cloudtrail_risk_findings.csv")
    validation_rows = [row for row in offline_risk if row["rule_id"] == "CT-003"]
    require(validation_rows and all(row["priority_score"] == "18" and row["priority_band"] == "Low" for row in validation_rows), "Offline CT-003 score differs.")
    scope = json.loads(SCOPE.read_text(encoding="utf-8"))
    require(scope["operator_approved"] is False and scope["live_execution_authorised"] is False, "Approval flags are not false.")
    ground = json.loads(GROUND.read_text(encoding="utf-8"))
    require(ground["ground_truth_ready"] is True and ground["ready_for_execution"] is False, "Ground-truth readiness flags differ.")
    require(ground["derived_from_detector"] is False and ground["cli_inventory"]["fully_independent_validation"] is False, "Independence flags differ.")
    transcript = json.loads((ROOT / ground["cli_inventory"]["transcript"]).read_text(encoding="utf-8-sig"))
    require(transcript == {"Trails": []} and "NextToken" not in transcript, "CLI transcript differs.")
    return {
        "stages": stages,
        "residual_ms": f"{residual:.3f}",
        "calls": calls,
        "per_rule": per_rule,
        "timings": timings,
        "timing_min_ms": f"{min(means):.3f}",
        "timing_max_ms": f"{max(means):.3f}",
        "reasons": {"UNKNOWN": 22, "ERROR": 7, "NOT_APPLICABLE": 1},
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
            boxstyle="round,pad=0.012,rounding_size=0.05",
            facecolor=face,
            edgecolor="none",
        )
    )
    axis.text(x + width / 2, y + height / 2, text, ha="center", va="center", fontsize=7.1, color="white", linespacing=1.2)


def figure_methodology() -> None:
    figure, axis = plt.subplots(figsize=(12.8, 7.2))
    axis.set_xlim(0, 12.8)
    axis.set_ylim(0, 7.2)
    axis.axis("off")
    axis.text(0.15, 6.75, "Live evidence, after the account-inventory correction", color=NAVY, fontsize=11, fontweight="bold")
    live = (
        (0.15, "Manual CLI\nListTrails\nregistered first"),
        (2.7, "Boto3 ListTrails\nall pages,\neu-west-2"),
        (5.25, "DescribeTrails\nregional\nconfiguration"),
        (7.8, "Unchanged\nrules and\nrisk scores"),
        (10.35, "Live metrics\nkept separate"),
    )
    for x_pos, text in live:
        draw_box(axis, x_pos, 4.85, 2.3, 1.55, text, NAVY)
    for start in (2.45, 5.0, 7.55, 10.1):
        axis.add_patch(FancyArrowPatch((start, 5.62), (start + 0.25, 5.62), arrowstyle="-|>", mutation_scale=11, color=GOLD, lw=1.3))
    axis.text(0.15, 3.55, "Offline fixture evidence", color=TEAL, fontsize=11, fontweight="bold")
    offline = (
        (0.15, "21 constructed\nfixtures"),
        (2.7, "Local rule\nevaluation"),
        (5.25, "Binary FP/FN\nretained"),
        (7.8, "Non-binary rows\nexcluded"),
        (10.35, "Offline metrics\nkept separate"),
    )
    for x_pos, text in offline:
        draw_box(axis, x_pos, 1.65, 2.3, 1.55, text, TEAL)
    for start in (2.45, 5.0, 7.55, 10.1):
        axis.add_patch(FancyArrowPatch((start, 2.42), (start + 0.25, 2.42), arrowstyle="-|>", mutation_scale=11, color=GOLD, lw=1.3))
    axis.text(
        6.4,
        0.55,
        "The London console is regional evidence. DescribeTrails alone is not the account inventory.\nThe CLI transcript and the Boto3 read share one identity and one API. The two evidence classes are not pooled.",
        ha="center",
        fontsize=8,
        color=SLATE,
    )
    figure.tight_layout()
    save_figure(figure, "fig_ct_methodology")


def figure_confusion(counts: dict[str, int], stem: str, title: str, caption: str) -> None:
    figure, axis = plt.subplots(figsize=(7.6, 5.8))
    matrix = [("TP", counts["TP"], 0, 0), ("FN", counts["FN"], 1, 0), ("FP", counts["FP"], 0, 1), ("TN", counts["TN"], 1, 1)]
    faces = {"TP": TEAL, "FN": RED, "FP": AMBER, "TN": GREEN}
    axis.set_xlim(-0.5, 1.5)
    axis.set_ylim(1.5, -0.5)
    for label, value, x_pos, y_pos in matrix:
        face = PAPER if value == 0 else faces[label]
        ink = SLATE if value == 0 else "white"
        axis.add_patch(Rectangle((x_pos - 0.5, y_pos - 0.5), 1, 1, facecolor=face, edgecolor="white", linewidth=3))
        axis.text(x_pos, y_pos - 0.02, str(value), ha="center", va="center", fontsize=22, color=ink)
        axis.text(x_pos, y_pos + 0.28, label, ha="center", va="center", fontsize=8, color=ink)
    axis.set_xticks([0, 1], ["Detector FAIL", "Detector PASS"])
    axis.set_yticks([0, 1], ["Registered FAIL", "Registered PASS"])
    axis.tick_params(length=0, labelsize=9)
    for spine in axis.spines.values():
        spine.set_visible(False)
    axis.set_title(title, color=NAVY, pad=12)
    figure.text(0.5, 0.03, caption, ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, top=0.86)
    save_figure(figure, stem)


def figure_per_rule(per_rule: list[dict[str, str]]) -> None:
    figure, axes = plt.subplots(1, 2, figsize=(11.4, 5.4))
    live_labels = ["CT-001", "CT-002", "CT-003"]
    live_tp = [1, 1, 0]
    axes[0].bar(live_labels, live_tp, color=TEAL)
    axes[0].set_ylim(0, 3)
    axes[0].set_ylabel("True positives")
    axes[0].set_title("Live AWS, one observation", color=NAVY)
    axes[0].text(2, 0.15, "Excluded", ha="center", color=SLATE, fontsize=8)
    labels = ["True positives", "True negatives", "False positives", "False negatives"]
    keys = ["true_positives", "true_negatives", "false_positives", "false_negatives"]
    colors = [TEAL, GREEN, AMBER, RED]
    positions = list(range(len(per_rule)))
    width = 0.18
    for offset, (label, key, color) in enumerate(zip(labels, keys, colors)):
        values = [int(row[key]) for row in per_rule]
        bars = axes[1].bar([pos + (offset - 1.5) * width for pos in positions], values, width=width, label=label, color=color)
        for bar, value in zip(bars, values):
            axes[1].text(bar.get_x() + bar.get_width() / 2, value + 0.15, str(value), ha="center", va="bottom", fontsize=7, color=NAVY)
    axes[1].set_xticks(positions, [row["rule_id"] for row in per_rule])
    axes[1].set_ylim(0, 16)
    axes[1].legend(frameon=False, fontsize=7, ncol=2)
    axes[1].set_title("Offline fixtures, kept separate", color=NAVY)
    for axis in axes:
        axis.spines["top"].set_visible(False)
        axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.02, "FAIL is the positive class. Live specificity is undefined because the live denominator of true negatives plus false positives is zero.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, top=0.84, wspace=0.28)
    save_figure(figure, "fig_ct_per_rule_performance")


def figure_live_time(residual_ms: str) -> None:
    labels = ["Authentication", "Collection", "Configuration verification", "Rule evaluation", "Risk scoring", "Unassigned residual"]
    values = [420.008, 348.956, 0.003, 0.060, 0.064, float(residual_ms)]
    colors = [NAVY, TEAL, "#3D5A73", GREEN, SLATE, GOLD]
    figure, axis = plt.subplots(figsize=(10.4, 5.6))
    positions = list(range(len(labels)))
    bars = axis.barh(positions, values, color=colors)
    axis.set_yticks(positions, labels)
    axis.invert_yaxis()
    axis.set_xlabel("Recorded milliseconds")
    for bar, value in zip(bars, values):
        axis.text(value + 8, bar.get_y() + bar.get_height() / 2, f"{value:.3f}", va="center", fontsize=8, color=NAVY)
    axis.set_xlim(0, 560)
    axis.set_title("Live detection-time breakdown, EXP-CT-LIVE (n = 1)", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.02, "Live AWS evidence. End-to-end time is 774.088 ms. The residual is that total minus the five recorded stages. One observation supports no significance claim.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, left=0.28, top=0.88)
    save_figure(figure, "fig_ct_live_detection_time")


def figure_api(calls: list[dict[str, str]]) -> None:
    labels = ["STS GetCallerIdentity", "CloudTrail ListTrails", "CloudTrail DescribeTrails", "CloudTrail GetTrailStatus"]
    values = [float(calls[0]["elapsed_ms"]), float(calls[1]["elapsed_ms"]), float(calls[2]["elapsed_ms"]), 0.0]
    colors = [NAVY, TEAL, "#3D5A73", SAND]
    figure, axis = plt.subplots(figsize=(10.2, 5.2))
    positions = list(range(4))
    bars = axis.barh(positions, values, color=colors)
    axis.set_yticks(positions, labels)
    axis.invert_yaxis()
    axis.set_xlabel("Recorded milliseconds")
    for bar, value, note in zip(bars, values, ("323.936", "306.036", "42.879", "Not called")):
        axis.text(max(value, 0) + 6, bar.get_y() + bar.get_height() / 2, note, va="center", fontsize=8, color=NAVY)
    axis.set_xlim(0, 460)
    axis.set_title("Live AWS API durations, EXP-CT-LIVE", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.02, "Three successful calls total 672.851 ms. GetTrailStatus was unnecessary because the account inventory contained no trail.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, left=0.30, top=0.88)
    save_figure(figure, "fig_ct_api_performance")


def figure_risk() -> None:
    labels = ["CT-001 absent trail", "CT-002 region coverage", "CT-003 validation disabled\n(offline fixtures only)"]
    impact = [25, 15, 12]
    resource = [6, 6, 6]
    bands = ["Medium", "Low", "Low"]
    totals = [31, 21, 18]
    figure, axis = plt.subplots(figsize=(10.6, 5.2))
    positions = list(range(3))
    axis.barh(positions, impact, color=NAVY, label="Impact")
    axis.barh(positions, resource, left=impact, color=TEAL, label="Audit resource")
    for index, total in enumerate(totals):
        axis.text(total + 0.5, index, f"{total}  {bands[index]}", va="center", color=NAVY, fontsize=9)
    axis.set_yticks(positions, labels)
    axis.invert_yaxis()
    axis.set_xlim(0, 42)
    axis.set_xlabel("Priority score")
    axis.legend(frameon=False, loc="lower right")
    axis.set_title("CloudTrail control-gap scores", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.02, "Live CT-003 is NOT_APPLICABLE and has no score. The control-gap cap of 49 does not bind. No external severity validation is claimed.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, left=0.32, top=0.86)
    save_figure(figure, "fig_ct_risk_prioritisation")


def figure_coverage() -> None:
    figure, axes = plt.subplots(1, 2, figsize=(11.2, 5.2))
    included = [2, 39]
    excluded = [1, 30]
    positions = [0, 1]
    axes[0].bar(positions, included, color=TEAL, label="Binary assessments")
    axes[0].bar(positions, excluded, bottom=included, color=SAND, label="Excluded non-binary")
    axes[0].set_xticks(positions, ["Live AWS\nEXP-CT-LIVE", "Offline fixtures"])
    axes[0].set_ylabel("Assessments")
    axes[0].legend(frameon=False)
    axes[0].set_title("Coverage by evidence class", color=NAVY)
    for index, (binary, left_out) in enumerate(zip(included, excluded)):
        axes[0].text(index, binary + left_out + 1.2, str(binary + left_out), ha="center", color=NAVY, fontsize=8)
    axes[0].set_ylim(0, 80)
    reason_labels = ["UNKNOWN", "ERROR", "NOT_APPLICABLE"]
    live_reasons = [0, 0, 1]
    offline_reasons = [22, 7, 1]
    width = 0.36
    axes[1].bar([pos - width / 2 for pos in range(3)], live_reasons, width=width, color=NAVY, label="Live AWS")
    axes[1].bar([pos + width / 2 for pos in range(3)], offline_reasons, width=width, color=TEAL, label="Offline fixtures")
    axes[1].set_xticks(range(3), reason_labels)
    axes[1].set_ylabel("Excluded assessments")
    axes[1].legend(frameon=False)
    axes[1].set_title("Exclusion reasons, not pooled", color=NAVY)
    for axis in axes:
        axis.spines["top"].set_visible(False)
        axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.02, "Live coverage is 2/3. Offline coverage is 39/69. Adding the matrices would mix one account observation with constructed fixtures.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, top=0.84, wspace=0.28)
    save_figure(figure, "fig_ct_assessment_coverage")


def build_tables(facts: dict) -> dict[str, list[dict]]:
    live_metrics = [
        {"metric": "evidence_class", "value": "live_aws", "status": "EXP-CT-LIVE"},
        {"metric": "valid_for_accuracy", "value": "true", "status": "recorded"},
        {"metric": "assessments", "value": "3", "status": "all"},
        {"metric": "binary_assessments", "value": "2", "status": "included"},
        {"metric": "excluded_assessments", "value": "1", "status": "NOT_APPLICABLE"},
        {"metric": "true_positives", "value": "2", "status": "count"},
        {"metric": "true_negatives", "value": "0", "status": "count"},
        {"metric": "false_positives", "value": "0", "status": "count"},
        {"metric": "false_negatives", "value": "0", "status": "count"},
        {"metric": "accuracy", "value": rate(2, 2), "status": "defined"},
        {"metric": "precision", "value": rate(2, 2), "status": "defined"},
        {"metric": "recall", "value": rate(2, 2), "status": "defined"},
        {"metric": "f1_score", "value": "1.000", "status": "defined"},
        {"metric": "specificity", "value": "undefined", "status": "undefined"},
        {"metric": "false_positive_rate", "value": "undefined", "status": "undefined"},
        {"metric": "false_negative_rate", "value": rate(0, 2), "status": "defined"},
        {"metric": "assessment_coverage", "value": "0.667 (2/3)", "status": "66.67 percent"},
        {"metric": "aws_api_calls", "value": "3", "status": "all successful"},
    ]
    offline_metrics = [
        {"metric": "evidence_class", "value": "offline_fixture", "status": "21 constructed fixtures"},
        {"metric": "assessments", "value": "69", "status": "all"},
        {"metric": "binary_assessments", "value": "39", "status": "included"},
        {"metric": "excluded_assessments", "value": "30", "status": "non-binary"},
        {"metric": "unknown_excluded", "value": "22", "status": "excluded"},
        {"metric": "error_excluded", "value": "7", "status": "excluded"},
        {"metric": "not_applicable_excluded", "value": "1", "status": "excluded"},
        {"metric": "true_positives", "value": "12", "status": "count"},
        {"metric": "true_negatives", "value": "27", "status": "count"},
        {"metric": "false_positives", "value": "0", "status": "count"},
        {"metric": "false_negatives", "value": "0", "status": "count"},
        {"metric": "accuracy", "value": rate(39, 39), "status": "defined"},
        {"metric": "precision", "value": rate(12, 12), "status": "defined"},
        {"metric": "recall", "value": rate(12, 12), "status": "defined"},
        {"metric": "f1_score", "value": "1.000", "status": "defined"},
        {"metric": "specificity", "value": rate(27, 27), "status": "defined"},
        {"metric": "false_positive_rate", "value": rate(0, 27), "status": "defined"},
        {"metric": "false_negative_rate", "value": rate(0, 12), "status": "defined"},
        {"metric": "assessment_coverage", "value": "0.565 (39/69)", "status": "56.52 percent"},
    ]
    per_rule = [
        {"evidence_class": "live_aws", "rule_id": "CT-001", "true_positives": "1", "true_negatives": "0", "false_positives": "0", "false_negatives": "0", "precision": rate(1, 1), "recall": rate(1, 1), "specificity": "undefined", "false_positive_rate": "undefined", "false_negative_rate": rate(0, 1)},
        {"evidence_class": "live_aws", "rule_id": "CT-002", "true_positives": "1", "true_negatives": "0", "false_positives": "0", "false_negatives": "0", "precision": rate(1, 1), "recall": rate(1, 1), "specificity": "undefined", "false_positive_rate": "undefined", "false_negative_rate": rate(0, 1)},
        {"evidence_class": "live_aws", "rule_id": "CT-003", "true_positives": "0", "true_negatives": "0", "false_positives": "0", "false_negatives": "0", "precision": "undefined", "recall": "undefined", "specificity": "undefined", "false_positive_rate": "undefined", "false_negative_rate": "undefined"},
    ]
    for row in facts["per_rule"]:
        per_rule.append(
            {
                "evidence_class": "offline_fixture",
                "rule_id": row["rule_id"],
                "true_positives": row["true_positives"],
                "true_negatives": row["true_negatives"],
                "false_positives": row["false_positives"],
                "false_negatives": row["false_negatives"],
                "precision": row["precision"],
                "recall": row["recall"],
                "specificity": row["specificity"],
                "false_positive_rate": row["false_positive_rate"],
                "false_negative_rate": row["false_negative_rate"],
            }
        )
    detection = [
        {"evidence_class": "live_aws", "stage": "authentication", "milliseconds": facts["stages"]["authentication_ms"], "note": "n = 1"},
        {"evidence_class": "live_aws", "stage": "collection", "milliseconds": facts["stages"]["collection_ms"], "note": "includes the three API calls"},
        {"evidence_class": "live_aws", "stage": "configuration_verification", "milliseconds": facts["stages"]["verification_ms"], "note": "local comparison"},
        {"evidence_class": "live_aws", "stage": "rule_evaluation", "milliseconds": facts["stages"]["evaluation_ms"], "note": "local"},
        {"evidence_class": "live_aws", "stage": "risk_scoring", "milliseconds": facts["stages"]["scoring_ms"], "note": "local"},
        {"evidence_class": "live_aws", "stage": "unassigned_residual", "milliseconds": facts["residual_ms"], "note": "end-to-end minus the five stages"},
        {"evidence_class": "live_aws", "stage": "end_to_end", "milliseconds": facts["stages"]["end_to_end_ms"], "note": "one observation"},
        {"evidence_class": "offline_fixture", "stage": "local_mean_minimum", "milliseconds": facts["timing_min_ms"], "note": "30 measured iterations after 5 warm-up; not AWS latency"},
        {"evidence_class": "offline_fixture", "stage": "local_mean_maximum", "milliseconds": facts["timing_max_ms"], "note": "30 measured iterations after 5 warm-up; not AWS latency"},
    ]
    api_rows = [
        {"operation": "sts:GetCallerIdentity", "outcome": "success", "elapsed_ms": "323.936", "note": "identity check"},
        {"operation": "cloudtrail:ListTrails", "outcome": "success", "elapsed_ms": "306.036", "note": "account inventory"},
        {"operation": "cloudtrail:DescribeTrails", "outcome": "success", "elapsed_ms": "42.879", "note": "regional configuration, including shadow trails"},
        {"operation": "cloudtrail:GetTrailStatus", "outcome": "not_called", "elapsed_ms": "", "note": "no trail existed, so no home region required a status read"},
        {"operation": "total_successful_calls", "outcome": "3", "elapsed_ms": "672.851", "note": "sum of the three successful durations"},
    ]
    risk_rows = [
        {"evidence_class": "live_aws", "rule_id": "CT-001", "components": "impact_trail_absent 25 + resource_audit 6", "priority_score": "31", "priority_band": "Medium", "finding_class": "control_gap", "cap": "control_gap 49 does not bind"},
        {"evidence_class": "live_aws", "rule_id": "CT-002", "components": "impact_trail_region 15 + resource_audit 6", "priority_score": "21", "priority_band": "Low", "finding_class": "control_gap", "cap": "control_gap 49 does not bind"},
        {"evidence_class": "live_aws", "rule_id": "CT-003", "components": "not scored", "priority_score": "", "priority_band": "not_scored", "finding_class": "none", "cap": "NOT_APPLICABLE"},
        {"evidence_class": "offline_fixture", "rule_id": "CT-003", "components": "impact_trail_validation 12 + resource_audit 6", "priority_score": "18", "priority_band": "Low", "finding_class": "control_gap", "cap": "control_gap 49 does not bind"},
    ]
    return {"live_metrics": live_metrics, "offline_metrics": offline_metrics, "per_rule": per_rule, "detection": detection, "api": api_rows, "risk": risk_rows}


def inventory_rows() -> list[dict[str, str]]:
    rows = []

    def add(evidence_class: str, path: Path, audience: str) -> None:
        file_hash, size = digest(path)
        rows.append(
            {
                "evidence_class": evidence_class,
                "relative_path": path.relative_to(ROOT).as_posix(),
                "sha256": file_hash,
                "bytes": str(size),
                "supervisor_package": audience,
            }
        )

    for name in LIVE_FILES:
        add("live_aws", LIVE_RUN / name, "yes")
    add("manual_cli", ROOT / "evidence" / "CloudTrail" / "EXP_CT_LIVE_02_Account_Inventory.json", "yes")
    add("ground_truth", GROUND, "yes")
    add("console_private", ROOT / "evidence" / "CloudTrail" / "EXP_CT_LIVE_01_Trail_Inventory.png", "no")
    add("console_private_original", ROOT / "evidence" / "CloudTrailCloudTrail" / "EXP_CT_LIVE_01_Trail_Inventory.png", "no")
    add("console_redacted", ROOT / "evidence" / "CloudTrail" / "EXP_CT_LIVE_01_Trail_Inventory_redacted.png", "yes")
    for name in (
        "cloudtrail_classification_metrics.csv",
        "cloudtrail_per_rule_metrics.csv",
        "cloudtrail_assessment_coverage.csv",
        "cloudtrail_exclusion_reasons.csv",
        "cloudtrail_local_processing_times.csv",
        "cloudtrail_risk_findings.csv",
    ):
        add("offline_fixture", PREP / name, "yes")
    return rows


def documents() -> dict[str, str]:
    evaluation = f"""# Controlled CloudTrail experimental evaluation

EXP-CT-LIVE is one read-only observation of one account in eu-west-2, begun at 2026-12-10T03:48:19Z and finished at 2026-12-10T03:48:20Z. The preserved summary records `valid_for_accuracy` as true, authentication as `dissertation-scanner`, and `account_matched` as true. The account number is not repeated. The home-region restriction recorded on the summary is eu-west-2. The offline results come from 21 constructed fixtures. The two evidence classes are reported separately and are not pooled.

Figure. Corrected collection and evaluation path. The account inventory is a finished ListTrails pagination. DescribeTrails supplies regional configuration. Offline fixtures remain on a separate row and are not pooled with the live observation.

## Registered comparison

The positive class is FAIL, a missing or non-logging control. The manual CLI transcript contained an empty `Trails` array and no `NextToken`. Expected labels were registered from that transcript and the written rules before the Boto3 detector ran. The detector then returned the same three statuses.

| Rule | Registered status | Detector status | Classification | Metrics |
| --- | --- | --- | --- | --- |
| CT-001 | FAIL | FAIL | TP | binary |
| CT-002 | FAIL | FAIL | TP | binary |
| CT-003 | NOT_APPLICABLE | NOT_APPLICABLE | excluded | excluded |

CT-003 has no priority score. Absence of a configured trail is not treated as absence of CloudTrail event history.

## Live classification

Three assessments were produced. Two are binary and one is excluded, so assessment coverage is 0.667 (2/3), reported as 66.67 percent. The binary counts are 2 true positives, 0 true negatives, 0 false positives and 0 false negatives.

| Metric | Value | Status |
| --- | --- | --- |
| Accuracy | 1.000 (2/2) | defined |
| Precision | 1.000 (2/2) | defined |
| Recall | 1.000 (2/2) | defined |
| F1 | 1.000 | defined |
| False-negative rate | 0.000 (0/2) | defined |
| Specificity | undefined | no negative-class denominator |
| False-positive rate | undefined | no negative-class denominator |

Specificity and the false-positive rate need a denominator of true negatives plus false positives. That denominator is zero. The undefined rates are not zero. These figures describe agreement with the registered labels on this account at this time. They do not estimate CloudTrail detection accuracy in general. The CLI transcript and the detector used the same IAM identity and the same `ListTrails` API, so the comparison is not fully independent ground-truth validation.

Figure. Live confusion matrix for EXP-CT-LIVE. Both binary cells that contain a count are true positives. The true-negative cell is empty, so specificity is undefined.

## Offline classification

The preserved offline table contains 69 assessments from 21 fixtures. Thirty-nine are binary and 30 are excluded: 22 UNKNOWN, 7 ERROR and 1 NOT_APPLICABLE. Coverage is 0.565 (39/69), reported as 56.52 percent. The binary counts are 12 true positives, 27 true negatives, 0 false positives and 0 false negatives. Accuracy, precision, recall and specificity are each 1.000 on their applicable denominators. The false-positive rate is 0.000 (0/27) and the false-negative rate is 0.000 (0/12). Per-rule binary counts are CT-001 4/9/0/0, CT-002 4/6/0/0 and CT-003 4/12/0/0 for true positives, true negatives, false positives and false negatives. Fixture agreement shows that the implementation matches the specification on those constructed rows. It does not generalise to another account.

Figure. Offline confusion matrix. Twelve true positives and 27 true negatives form the binary matrix. Thirty non-binary assessments remain outside it.

Figure. Per-rule counts. The left panel is the single live observation. The right panel is the offline fixture corpus. The panels are not added together.

## Detection time

The preserved live stages are authentication 420.008 ms, collection 348.956 ms, configuration verification 0.003 ms, rule evaluation 0.060 ms and risk scoring 0.064 ms. Their sum is 769.091 ms. End-to-end time is 774.088 ms, leaving an unassigned residual of 4.997 ms. Rule evaluation and scoring are local Python time. Authentication and collection include network and service time. One observation cannot support a claim of statistical significance.

The three successful API durations are STS `GetCallerIdentity` 323.936 ms, CloudTrail `ListTrails` 306.036 ms and CloudTrail `DescribeTrails` 42.879 ms. Their sum is 672.851 ms. `GetTrailStatus` was not called. The account inventory contained no trail, so there was no home region for which a logging-status read was required. A trail homed outside eu-west-2 would still have left logging status unread under the existing restriction.

The preserved offline timing file records 5 warm-up iterations and 30 measured iterations for each of the 21 fixtures. Mean local processing time ranges from 0.029 ms to 0.053 ms. Those samples were not rerun. They are not AWS API latency and they are not placed on the same axis as the live collection time.

Figure. Live stage times for the single EXP-CT-LIVE observation, including the 4.997 ms residual.

Figure. Live API durations. The fourth bar is `GetTrailStatus`, which was not called because the inventory was empty.

## Risk prioritisation

A control gap is a missing or weakened control in the recorded configuration. It is not labelled as a confirmed exposure and it is not labelled as an exploitable vulnerability. The finding class `control_gap` adds an impact component and the audit-resource component, then applies the class cap of 49.

| Rule | Evidence | Components | Score | Band |
| --- | --- | --- | --- | --- |
| CT-001 | Live | impact 25 + audit resource 6 | 31 | Medium |
| CT-002 | Live | impact 15 + audit resource 6 | 21 | Low |
| CT-003 | Live | not scored | none | not scored |
| CT-003 | Offline, validation disabled | impact 12 + audit resource 6 | 18 | Low |

Bands on this scale are Informational 0-9, Low 10-24, Medium 25-49, High 50-74 and Critical 75-100. The cap of 49 stops a CloudTrail control gap from entering High or Critical. It does not bind at 31, 21 or 18. {METHODOLOGY_NOTE} {WHY_BANDS_DIFFER} No claim of externally validated severity is made.

Figure. Component scores for the three scored CloudTrail control gaps. Live CT-003 remains unscored.

## Coverage

Figure. Binary and excluded assessments by evidence class, with exclusion reasons shown separately. Live coverage is 66.67 percent. Offline coverage is 56.52 percent.

## Boundary of the claim

The live result supports a narrow statement: on this account, at this time, the corrected collector read a finished empty account inventory, the unchanged rules labelled that absence as specified, and the unchanged scorer produced 31 Medium and 21 Low. It does not support a statement about CloudTrail configurations in general, about a secure trail, or about event history, event selectors, log objects or digest files.
"""
    critical = """# Critical analysis of the CloudTrail experiment

## What the live result can support

The preserved EXP-CT-LIVE summary is internally consistent. The caller authenticated as `dissertation-scanner`, the account matched the account supplied for that run, three read-only calls succeeded, the collected trail list was empty and complete, and the three detector statuses matched the labels registered before the run. `valid_for_accuracy` is true on that record. Both binary rows are true positives. The third row is NOT_APPLICABLE and is excluded. Specificity is undefined because no registered PASS was available to form a negative class.

## What it cannot support

The external claim is much smaller. The read is one account, in eu-west-2, at one time. No secure live trail was present, and no trail was created or modified in order to manufacture one. A perfect result on two absence labels does not estimate how the detector would behave when a trail is logging, when validation is disabled, or when a single-region trail is homed in another Region. Those configurations exist only in the offline fixtures.

The manual CLI inventory and the Boto3 detector shared `dissertation-scanner` and `ListTrails`. Agreement shows that the automated collector reproduced the saved transcript and that the rules matched the pre-registered labels. It does not show that a different principal, a different client, or a different account would have returned the same list. It is not fully independent ground-truth validation.

The original collector treated one `DescribeTrails` response as an account-wide inventory. That was broader than the API. The correction requires a finished `ListTrails` pagination before absence can be scored. The preserved live calls show that the corrected path was the one executed: `ListTrails`, then `DescribeTrails`, and no `GetTrailStatus`. The London console screenshot remains regional evidence. By itself it could not have justified the absence labels.

CloudShell was unavailable while account verification was in progress, and the only CLI profile was `dissertation-base`. The manual transcript therefore used the existing MFA-authenticated scanner identity. That constraint is a limit on independence, not a second source of account truth.

## Scores and time

The scores 31 Medium and 21 Low follow the published weights. They were not fitted to incidents and they were not checked against an external taxonomy. The control-gap cap of 49 does not bind. Local rule evaluation took 0.060 ms and scoring took 0.064 ms. Almost all of the 774.088 ms end-to-end time sits in authentication and collection. Offline means of 0.029 ms to 0.053 ms measure repeated local evaluation of constructed sections. They are not service latency, and one live observation is not a distribution.

## Separation

Live counts and offline counts answer different questions and remain in different tables. Adding 2 true positives to 12 true positives would produce a number with no single population. No such pooled accuracy is reported.
"""
    limitations = """# Research limitations of the CloudTrail evaluation

1. The original account-completeness defect treated a successful `DescribeTrails` response as an account-wide inventory. `DescribeTrails` returns trails associated with the current Region, plus shadow trails when requested. A single-region trail that logs only elsewhere is absent from that response. The correction uses paginated `ListTrails` as the account inventory and does not mark the inventory complete after a partial or failed page.

2. The Europe (London) console observation showed no trails. That page is regional. It was not sufficient, by itself, for an account-wide absence finding.

3. AWS CloudShell was unavailable because account verification was in progress. `aws configure list-profiles` returned only `dissertation-base`. No separate operator profile was available.

4. The manually executed CLI inventory and the automated Boto3 detector shared the same IAM identity and the same underlying `ListTrails` API. Expected labels were registered before detector execution. The comparison is not fully independent ground-truth validation.

5. One live account was assessed at one point in time. No secure live CloudTrail configuration was evaluated. No trail was created, modified or deleted.

6. Absence of configured trails does not establish absence of CloudTrail event history. The console can still show recent management events when no trail is delivering logs.

7. Event selectors, delivered log objects and digest files were not inspected. `IsLogging` was not read because no trail existed. For a trail homed outside eu-west-2, cross-region logging status remains unread and is not interpreted as disabled logging.

8. Offline fixture agreement does not establish generalisation. The fixtures were specified from the same rules the detector implements. UNKNOWN, ERROR and NOT_APPLICABLE rows are excluded rather than converted into PASS.

9. Risk scores are research-defined heuristics. They are not the IAM notebook engine, they were not fitted to incident data, and they are not an externally validated severity scale. The control-gap cap is part of that proposal.

10. Live and offline evidence are not pooled. A dry-run plan is not a measurement. No claim of statistical significance is made from one live observation. Combined multi-service evaluation and dashboard integration are outside this evaluation.
"""
    guide = """# Reproducibility guide for the CloudTrail evaluation

This evaluation is regenerated from saved files. The commands below do not call AWS, do not create a trail, and do not rerun the historical timing benchmark.

## Preserved inputs

The live evidence is the six files under `research_results/aws_multiservice/controlled_experiments/cloudtrail_runs/EXP-CT-LIVE/20261210T034819Z/`. Their hashes are recorded in `live_evidence_sha256_before.csv` before the evaluation outputs are written. The manual transcript is `evidence/CloudTrail/EXP_CT_LIVE_02_Account_Inventory.json`. The London screenshot used for supervisor material is the redacted file `evidence/CloudTrail/EXP_CT_LIVE_01_Trail_Inventory_redacted.png`. The unredacted screenshots remain private research evidence and are marked out of the supervisor package in `evidence_inventory.csv`.

`operator_approved` and `live_execution_authorised` in `cloudtrail_experiment_scope.json` are false. Leave them false. The registered ground truth is ready for comparison and does not authorise another live read.

## Regeneration

From the repository root:

```text
python research_results/aws_multiservice/controlled_experiments/cloudtrail_final_evaluation/generate_cloudtrail_final_evaluation.py
```

The script checks the IAM, S3, VPC and EC2 protected manifests, checks the six live files, reads the preserved offline tables, writes the figures, tables and narrative, and writes `cloudtrail_completed_evaluation_hashes.csv`. It refuses if a preserved count or hash differs.

The full test suite, which also makes no AWS call, is:

```text
python -m pytest -q
```

## What is deliberately not repeated

The offline timing samples remain the recorded 5 warm-up and 30 measured iterations. Running `run_cloudtrail_offline_evaluation.py` would replace those local samples and is not part of this regeneration. The live command is not repeated here. A later live read would be a new observation and would require a new authorisation, a new ground-truth check, and a new evidence directory.
"""
    return {
        "CLOUDTRAIL_CONTROLLED_EXPERIMENT_EVALUATION.md": evaluation,
        "CLOUDTRAIL_CRITICAL_ANALYSIS.md": critical,
        "CLOUDTRAIL_RESEARCH_LIMITATIONS.md": limitations,
        "CLOUDTRAIL_REPRODUCIBILITY_GUIDE.md": guide,
    }


def assert_language() -> None:
    pattern = re.compile(r"\b(I|me|we|my|our|us)\b")
    for name in documents():
        text = (OUT / name).read_text(encoding="utf-8")
        found = sorted(set(pattern.findall(text)))
        require(not found, f"{name} contains a first-person form: {found}")
        require("100%" not in text, f"{name} uses an unquantified percentage token.")
    evaluation = (OUT / "CLOUDTRAIL_CONTROLLED_EXPERIMENT_EVALUATION.md").read_text(encoding="utf-8")
    require(evaluation.count("Figure. ") == len(FIGURE_STEMS), "Figure captions do not match the figure set.")
    require("undefined" in evaluation, "Undefined live rates are missing.")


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
            widths = [16.8 * cm / len(headers)] * len(headers)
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
            if display_h > 15.5 * cm:
                display_h = 15.5 * cm
                display_w = display_h * width / height
            story.append(Spacer(1, 4))
            story.append(Image(str(image_path), width=display_w, height=display_h))
            story.append(Paragraph(escape(line[8:]), styles["Caption"]))
        elif line.startswith("- "):
            story.append(Paragraph("• " + escape(line[2:]), styles["BodyJust"]))
        elif line.startswith("```"):
            index += 1
            while index < len(lines) and not lines[index].startswith("```"):
                story.append(Paragraph(escape(lines[index]), styles["Caption"]))
                index += 1
        elif line.strip():
            story.append(Paragraph(escape(line).replace("`", ""), styles["BodyJust"]))
        index += 1
    require(figure_index == len(FIGURE_STEMS), "The PDF did not place every figure.")

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("DejaVu", 8)
        canvas.setFillColor(colors.HexColor(SLATE))
        canvas.drawString(1.6 * cm, 1.05 * cm, "CloudTrail evaluation. Live AWS evidence and offline fixtures are separate.")
        canvas.drawRightString(A4[0] - 1.6 * cm, 1.05 * cm, str(doc.page))
        canvas.restoreState()

    document = SimpleDocTemplate(
        str(OUT / "CLOUDTRAIL_CONTROLLED_EXPERIMENT_EVALUATION.pdf"),
        pagesize=A4,
        leftMargin=1.7 * cm,
        rightMargin=1.7 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title="Controlled CloudTrail experimental evaluation",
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
    OUT.mkdir(parents=True, exist_ok=True)
    before = snapshot_live_evidence()
    protected = []
    protected.extend(check_manifest(HASH_MANIFEST, 109))
    protected.extend(check_manifest(S3_MANIFEST, 61))
    protected.extend(check_manifest(VPC_A_MANIFEST, 7))
    protected.extend(check_manifest(VPC_MANIFEST, 65))
    protected.extend(check_manifest(EC2_INTEGRITY, 330))
    protected.extend(check_manifest(EC2_COMPLETED, 31))
    facts = load_facts()
    plt.rcParams.update({"font.family": "DejaVu Sans", "axes.unicode_minus": False, "figure.facecolor": "white"})
    figure_methodology()
    figure_confusion(
        {"TP": 2, "TN": 0, "FP": 0, "FN": 0},
        "fig_ct_live_confusion_matrix",
        "Live confusion matrix, EXP-CT-LIVE",
        "Live AWS evidence. Two binary assessments, both true positives. One NOT_APPLICABLE row is excluded. Specificity is undefined.",
    )
    figure_confusion(
        {"TP": 12, "TN": 27, "FP": 0, "FN": 0},
        "fig_ct_offline_confusion_matrix",
        "Offline fixture confusion matrix",
        "Offline fixture evidence. Thirty-nine binary assessments. Thirty non-binary assessments are excluded and are not added to the live matrix.",
    )
    figure_per_rule(facts["per_rule"])
    figure_live_time(facts["residual_ms"])
    figure_api(facts["calls"])
    figure_risk()
    figure_coverage()
    tables = build_tables(facts)
    write_csv(OUT / "live_classification_metrics.csv", ["metric", "value", "status"], tables["live_metrics"])
    write_csv(OUT / "offline_classification_metrics.csv", ["metric", "value", "status"], tables["offline_metrics"])
    write_csv(
        OUT / "per_rule_metrics.csv",
        ["evidence_class", "rule_id", "true_positives", "true_negatives", "false_positives", "false_negatives", "precision", "recall", "specificity", "false_positive_rate", "false_negative_rate"],
        tables["per_rule"],
    )
    write_csv(
        OUT / "assessment_coverage.csv",
        ["evidence_class", "assessments", "binary_included", "excluded", "coverage", "unknown", "error", "not_applicable"],
        [
            {"evidence_class": "live_aws", "assessments": "3", "binary_included": "2", "excluded": "1", "coverage": "0.667 (2/3)", "unknown": "0", "error": "0", "not_applicable": "1"},
            {"evidence_class": "offline_fixture", "assessments": "69", "binary_included": "39", "excluded": "30", "coverage": "0.565 (39/69)", "unknown": "22", "error": "7", "not_applicable": "1"},
        ],
    )
    write_csv(OUT / "detection_time_summary.csv", ["evidence_class", "stage", "milliseconds", "note"], tables["detection"])
    write_csv(OUT / "api_performance_summary.csv", ["operation", "outcome", "elapsed_ms", "note"], tables["api"])
    write_csv(
        OUT / "risk_prioritisation_results.csv",
        ["evidence_class", "rule_id", "components", "priority_score", "priority_band", "finding_class", "cap"],
        tables["risk"],
    )
    evidence = inventory_rows()
    write_csv(OUT / "evidence_inventory.csv", ["evidence_class", "relative_path", "sha256", "bytes", "supervisor_package"], evidence)
    require(all(row["supervisor_package"] == "no" for row in evidence if "Trail_Inventory.png" in row["relative_path"] and "redacted" not in row["relative_path"]), "Unredacted screenshot was marked for the supervisor package.")
    write_csv(OUT / "protected_hash_verification.csv", ["manifest", "relative_path", "sha256", "bytes", "status"], protected)
    facts_out = {
        "live_valid_for_accuracy": True,
        "live_binary_assessments": 2,
        "live_excluded_assessments": 1,
        "live_counts": {"TP": 2, "TN": 0, "FP": 0, "FN": 0},
        "live_specificity": "undefined",
        "live_false_positive_rate": "undefined",
        "live_coverage": "0.667 (2/3)",
        "offline_fixtures": 21,
        "offline_assessments": 69,
        "offline_binary": 39,
        "offline_excluded": 30,
        "offline_counts": {"TP": 12, "TN": 27, "FP": 0, "FN": 0},
        "offline_coverage": "0.565 (39/69)",
        "residual_ms": facts["residual_ms"],
        "api_total_ms": "672.851",
        "get_trail_status_called": False,
        "approval_flags_false": True,
        "pooled_accuracy": None,
        "aws_calls_made_by_this_script": 0,
    }
    (OUT / "evaluation_facts.json").write_text(json.dumps(facts_out, indent=2) + "\n", encoding="utf-8")
    written = documents()
    for name, text in written.items():
        (OUT / name).write_text(text, encoding="utf-8")
    assert_language()
    write_pdf(written["CLOUDTRAIL_CONTROLLED_EXPERIMENT_EVALUATION.md"])
    require_live_unchanged(before)
    scope = json.loads(SCOPE.read_text(encoding="utf-8"))
    require(scope["operator_approved"] is False and scope["live_execution_authorised"] is False, "Flags changed during generation.")
    write_completed_hashes()
    print(f"Wrote {OUT.relative_to(ROOT).as_posix()}")
    print(f"Protected rows matched: {len(protected)}")
    print("Live evidence hashes unchanged. Approval flags false. No AWS call.")


if __name__ == "__main__":
    main()
