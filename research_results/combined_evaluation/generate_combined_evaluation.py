"""Build the combined multi-service evaluation from preserved evidence.

The script reads saved files. It does not call AWS, does not retrain a model,
does not rerun a timing benchmark, does not edit a historical result, and
does not change the Streamlit application.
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
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from PIL import Image as PILImage

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "research_results" / "combined_evaluation"
FIGURES = OUT / "figures"
CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
HASH_MANIFEST = ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv"
S3_MANIFEST = CONTROLLED / "s3_completed_research_hashes.csv"
VPC_A_MANIFEST = CONTROLLED / "vpc_exp_a_evidence_hashes.csv"
VPC_MANIFEST = CONTROLLED / "vpc_completed_evaluation_hashes.csv"
EC2_INTEGRITY = CONTROLLED / "ec2_research_integrity_manifest.csv"
EC2_COMPLETED = CONTROLLED / "ec2_completed_evaluation_hashes.csv"
CT_COMPLETED = CONTROLLED / "cloudtrail_completed_evaluation_hashes.csv"
CT_LIVE_BEFORE = CONTROLLED / "cloudtrail_final_evaluation" / "live_evidence_sha256_before.csv"
IAM_PROTECTED = ROOT / "research_results" / "final_evaluation" / "protected_file_hashes.csv"
ORG_BEFORE = ROOT / "documentation" / "protected_hashes_before_organisation.csv"
ORG_AFTER = ROOT / "documentation" / "protected_hashes_after_organisation.csv"
PRE_CONSOLIDATION = OUT / "pre_consolidation_sha256.csv"
COMPLETED = OUT / "combined_evaluation_sha256.csv"

NAVY = "#1B3A4B"
TEAL = "#1F6F6A"
GOLD = "#B0893E"
SLATE = "#5C6B73"
PAPER = "#F7F4EE"
SAND = "#E4D9C8"
GREEN = "#2E6B4F"
AMBER = "#C47B2B"
RED = "#8C3A3A"

FIGURE_STEMS = (
    "fig_combined_architecture",
    "fig_combined_methodology",
    "fig_combined_rule_coverage",
    "fig_combined_iam_heldout",
    "fig_combined_iam_cv_heldout",
    "fig_combined_iam_errors",
    "fig_combined_live_outcomes",
    "fig_combined_offline_outcomes",
    "fig_combined_coverage",
    "fig_combined_live_time",
    "fig_combined_stage_breakdown",
    "fig_combined_risk",
)

OBJECTIVES = (
    (
        "OBJ-1",
        "Realistic objective",
        "Identify selected AWS security misconfigurations.",
        "Partially achieved",
    ),
    (
        "OBJ-2",
        "Realistic objective",
        "Develop an automated rule-based detection framework.",
        "Partially achieved",
    ),
    (
        "OBJ-3",
        "Realistic objective",
        "Prioritise findings using contextual security factors.",
        "Partially achieved",
    ),
    (
        "OBJ-4",
        "Realistic objective",
        "Evaluate detection performance and risk-prioritisation effectiveness.",
        "Partially achieved",
    ),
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


def rate(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "undefined"
    return f"{numerator / denominator:.3f} ({numerator}/{denominator})"


def metric_status(value: str) -> str:
    return "undefined" if value == "undefined" else "defined"


def check_manifest(path: Path, expected_count: int | None = None) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    rows = read_csv(path)
    if expected_count is not None:
        require(len(rows) == expected_count, f"{path.name} has {len(rows)} rows, expected {expected_count}")
    matched = []
    mismatched = []
    for row in rows:
        relative = row["relative_path"]
        file_path = ROOT / relative
        if not file_path.is_file():
            mismatched.append({"manifest": path.name, "relative_path": relative, "status": "missing", "sha256": row.get("sha256", ""), "bytes": row.get("bytes", "")})
            continue
        file_hash, size = digest(file_path)
        status = "matched" if file_hash == row["sha256"] and size == int(row["bytes"]) else "mismatch"
        record = {"manifest": path.name, "relative_path": relative, "sha256": file_hash, "bytes": str(size), "status": status}
        if status == "matched":
            matched.append(record)
        else:
            mismatched.append(record)
    return matched, mismatched


def flags_are_false() -> list[dict[str, str]]:
    scopes = {
        "s3_experiment_scope.json": ("operator_approved",),
        "vpc_experiment_scope.json": ("operator_approved",),
        "ec2_experiment_scope.json": ("operator_approved", "live_execution_authorised"),
        "cloudtrail_experiment_scope.json": ("operator_approved", "live_execution_authorised"),
        "proposed_live_scope.json": ("operator_approved",),
        "timing_benchmark_scope.json": ("operator_approved",),
    }
    rows = []
    for name, keys in scopes.items():
        folder = CONTROLLED if name.endswith("experiment_scope.json") else ROOT / "research_results" / "aws_multiservice"
        payload = json.loads((folder / name).read_text(encoding="utf-8"))
        for key in keys:
            require(payload[key] is False, f"{name} {key} is not false")
            rows.append({"scope": name, "flag": key, "value": "false"})
    return rows


def load_facts() -> dict:
    performance = read_csv(ROOT / "research_results" / "final_evaluation" / "model_performance_comparison.csv")
    cv = read_csv(ROOT / "research_results" / "final_evaluation" / "cross_validation_comparison.csv")
    baseline = read_csv(ROOT / "research_results" / "risk_evaluation" / "rule_based_baseline_comparison.csv")
    metadata = {row["key"]: row["value"] for row in read_csv(ROOT / "research_results" / "final_evaluation" / "run_metadata.csv")}
    require(metadata["summary_total"] == "1000", "Dataset size differs.")
    require(metadata["train_rows"] == "800" and metadata["test_rows"] == "200", "Split differs.")
    require(metadata["summary_compliant"] == "700" and metadata["summary_misconfigured"] == "300", "Dataset class counts differ.")
    require(metadata["test_positives"] == "60" and metadata["train_positives"] == "240", "Class split differs.")
    require(metadata["balanced_selection_model"] == "Random Forest", "Selected model differs.")
    require(metadata["balanced_selection_basis"] == "measured_cv", "Selection basis differs.")
    require(len(performance) == 4, "Model count differs.")
    by_model = {row["model"]: row for row in performance}
    require(by_model["Random Forest"]["n_test"] == "200" and by_model["Random Forest"]["n_positive"] == "60" and by_model["Random Forest"]["n_negative"] == "140", "Held-out distribution differs.")
    cv_by = {row["model"]: row for row in cv}
    require(Decimal(cv_by["Random Forest"]["mean_f1"]) > Decimal(cv_by["Gradient Boosting"]["mean_f1"]), "Training CV F1 no longer selects Random Forest.")
    require(Decimal(by_model["Gradient Boosting"]["accuracy"]) > Decimal(by_model["Random Forest"]["accuracy"]), "Held-out accuracy order differs.")
    require(Decimal(by_model["Gradient Boosting"]["f1_score"]) > Decimal(by_model["Random Forest"]["f1_score"]), "Held-out F1 order differs.")
    rule = next(row for row in baseline if row["model"] == "Rule-based baseline")
    require(rule["true_positives"] == "31" and rule["false_negatives"] == "29" and rule["false_positives"] == "0", "Rule baseline counts differ.")

    s3_rows = []
    for experiment, stamp in (
        ("EXP-S3-A", "20261207T004303Z"),
        ("EXP-S3-B", "20261207T005014Z"),
        ("EXP-S3-C", "20261207T010635Z"),
    ):
        s3_rows.extend(read_csv(CONTROLLED / "runs" / experiment / stamp / "expected_vs_actual.csv"))
    require(sum(row["classification"] == "TP" for row in s3_rows) == 2, "S3 true positives differ.")
    require(sum(row["classification"] == "TN" for row in s3_rows) == 7, "S3 true negatives differ.")
    require(all(row["classification"] in {"TP", "TN"} for row in s3_rows) and len(s3_rows) == 9, "S3 assessment set differs.")
    s3_summary = json.loads((CONTROLLED / "runs" / "EXP-S3-A" / "20261207T004303Z" / "execution_summary.json").read_text(encoding="utf-8"))
    require(Decimal(str(s3_summary["end_to_end_ms"])) == Decimal("1528.840"), "S3-A duration differs.")
    s3_b = json.loads((CONTROLLED / "runs" / "EXP-S3-B" / "20261207T005014Z" / "execution_summary.json").read_text(encoding="utf-8"))
    s3_c = json.loads((CONTROLLED / "runs" / "EXP-S3-C" / "20261207T010635Z" / "execution_summary.json").read_text(encoding="utf-8"))
    require(Decimal(str(s3_b["end_to_end_ms"])) == Decimal("1473.575"), "S3-B duration differs.")
    require(Decimal(str(s3_c["end_to_end_ms"])) == Decimal("2909.882"), "S3-C duration differs.")

    vpc = json.loads((CONTROLLED / "vpc_runs" / "EXP-VPC-A" / "20261207T231209Z" / "execution_summary.json").read_text(encoding="utf-8"))
    require(Decimal(str(vpc["end_to_end_ms"])) == Decimal("1012.274"), "VPC duration differs.")
    vpc_compare = read_csv(CONTROLLED / "vpc_runs" / "EXP-VPC-A" / "20261207T231209Z" / "expected_vs_actual.csv")
    require([row["classification"] for row in vpc_compare] == ["TN", "TN", "TN"], "VPC live classifications differ.")
    vpc_metrics = read_csv(CONTROLLED / "vpc_final_evaluation" / "classification_metrics.csv")
    offline_vpc = {row["metric"]: row for row in vpc_metrics if row["evidence_class"] == "offline_fixtures"}
    require(offline_vpc["true_positives"]["value"] == "5" and offline_vpc["true_negatives"]["value"] == "7", "VPC offline counts differ.")
    require(offline_vpc["assessment_coverage"]["numerator"] == "12", "VPC offline coverage differs.")

    ec2 = json.loads((CONTROLLED / "ec2_runs" / "EXP-EC2-A" / "20261208T203209Z" / "execution_summary.json").read_text(encoding="utf-8"))
    require(Decimal(str(ec2["end_to_end_ms"])) == Decimal("1633.586"), "EC2 duration differs.")
    ec2_compare = read_csv(CONTROLLED / "ec2_runs" / "EXP-EC2-A" / "20261208T203209Z" / "expected_vs_actual.csv")
    require([row["classification"] for row in ec2_compare] == ["TN", "TN", "TN"], "EC2 live classifications differ.")
    ec2_offline = {row["metric"]: row["value"] for row in read_csv(CONTROLLED / "ec2_final_evaluation" / "offline_classification_metrics.csv")}
    require(ec2_offline["assessments"] == "82" and ec2_offline["binary_assessments"] == "58" and ec2_offline["true_positives"] == "11" and ec2_offline["true_negatives"] == "47", "EC2 offline counts differ.")

    ct = json.loads((CONTROLLED / "cloudtrail_runs" / "EXP-CT-LIVE" / "20261210T034819Z" / "execution_summary.json").read_text(encoding="utf-8"))
    require(ct["valid_for_accuracy"] is True and ct["assessment_coverage"]["assessments"] == 3, "CloudTrail coverage differs.")
    require(ct["assessment_coverage"]["binary_included"] == 2 and ct["assessment_coverage"]["true_positives"] == 2, "CloudTrail counts differ.")
    require(Decimal(str(ct["end_to_end_ms"])) == Decimal("774.088"), "CloudTrail duration differs.")

    ranking = read_csv(ROOT / "research_results" / "final_evaluation" / "risk_prioritisation_metrics.csv")
    heuristic_10 = next(row for row in ranking if row["ranking_method"] == "heuristic_risk_score" and row["k"] == "10")
    require(heuristic_10["precision_at_k"] == "1.0" and heuristic_10["population_size"] == "200", "Heuristic ranking differs.")
    bands = read_csv(ROOT / "research_results" / "final_evaluation" / "risk_prioritisation_results.csv")
    band_counts = {row["risk_level"]: row["n_profiles"] for row in bands if row["model"] == "Random Forest"}
    require(band_counts == {"Low": "93", "Medium": "81", "High": "22", "Critical": "4"}, "Held-out band counts differ.")
    latency = {row["detector"]: row for row in read_csv(ROOT / "research_results" / "detection_time_evaluation" / "accuracy_efficiency_comparison.csv")}
    require(latency["Random Forest"]["selected_on_training_cv_f1"] == "True", "Latency table selection flag differs.")
    return {
        "performance": by_model,
        "cv": cv_by,
        "rule": rule,
        "s3": {"A": s3_summary, "B": s3_b, "C": s3_c},
        "vpc": vpc,
        "ec2": ec2,
        "ct": ct,
        "latency": latency,
        "band_counts": band_counts,
    }


def save_figure(figure: plt.Figure, stem: str) -> None:
    FIGURES.mkdir(parents=True, exist_ok=True)
    figure.savefig(FIGURES / f"{stem}.png", dpi=300, bbox_inches="tight", facecolor="white")
    figure.savefig(FIGURES / f"{stem}.svg", bbox_inches="tight", facecolor="white")
    plt.close(figure)


def draw_box(axis, x: float, y: float, width: float, height: float, text: str, face: str, size: float = 7.2) -> None:
    axis.add_patch(FancyBboxPatch((x, y), width, height, boxstyle="round,pad=0.012,rounding_size=0.05", facecolor=face, edgecolor="none"))
    axis.text(x + width / 2, y + height / 2, text, ha="center", va="center", fontsize=size, color="white", linespacing=1.2)


def figure_architecture() -> None:
    figure, axis = plt.subplots(figsize=(12.4, 7.0))
    axis.set_xlim(0, 12.4)
    axis.set_ylim(0, 7.0)
    axis.axis("off")
    axis.text(0.2, 6.55, "Preserved evidence paths", color=NAVY, fontsize=12, fontweight="bold")
    draw_box(axis, 0.25, 4.85, 3.5, 1.25, "Synthetic IAM profiles\n1,000 labelled rows\nSaved models", NAVY)
    draw_box(axis, 4.45, 4.85, 3.5, 1.25, "Read-only AWS collection\nS3, VPC, EC2, CloudTrail\nSaved live runs", TEAL)
    draw_box(axis, 8.65, 4.85, 3.5, 1.25, "Constructed fixtures\nVPC, EC2, CloudTrail\nLocal evaluation", "#3D5A73")
    draw_box(axis, 0.25, 2.85, 3.5, 1.25, "Held-out classification\nand IAM heuristic\nranking", NAVY)
    draw_box(axis, 4.45, 2.85, 3.5, 1.25, "Fifteen configuration rules\nSeparate multi-service\nheuristic", TEAL)
    draw_box(axis, 8.65, 2.85, 3.5, 1.25, "Reports and this\ncombined evaluation\nNo live monitor", GOLD)
    for start, end in (((2.0, 4.85), (2.0, 4.15)), ((6.2, 4.85), (6.2, 4.15)), ((10.4, 4.85), (10.4, 4.15))):
        axis.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=11, color=GOLD, lw=1.2))
    axis.text(6.2, 1.55, "The three evidence paths stay separate.\nIAM held-out accuracy is not live IAM rule accuracy.\nFixture agreement is not a pooled AWS detection rate.", ha="center", va="center", fontsize=8.5, color=SLATE)
    axis.text(6.2, 0.45, "The Streamlit application currently presents the IAM study. It is not changed by this evaluation.", ha="center", fontsize=8, color=SLATE)
    figure.tight_layout()
    save_figure(figure, "fig_combined_architecture")


def figure_methodology() -> None:
    figure, axis = plt.subplots(figsize=(12.6, 6.8))
    axis.set_xlim(0, 12.6)
    axis.set_ylim(0, 6.8)
    axis.axis("off")
    rows = (
        (5.15, NAVY, "IAM study", ("1,000 synthetic\nprofiles", "800 train\n5-fold CV", "200 held out\n140 / 60", "Random Forest\nkept from CV")),
        (3.15, TEAL, "Live AWS", ("Labels registered\nbefore the read", "Read-only\ncollection", "Unchanged\nrules", "Service metrics\nkept separate")),
        (1.15, "#3D5A73", "Offline fixtures", ("Hand-specified\ncases", "Local rule\nevaluation", "Non-binary rows\nexcluded", "Not added to\nlive or IAM")),
    )
    for y_pos, color, title, boxes in rows:
        axis.text(0.15, y_pos + 1.05, title, color=color, fontsize=10, fontweight="bold")
        for index, text in enumerate(boxes):
            draw_box(axis, 0.15 + index * 3.1, y_pos, 2.8, 0.95, text, color, 7.0)
            if index < 3:
                axis.add_patch(FancyArrowPatch((2.95 + index * 3.1, y_pos + 0.48), (3.25 + index * 3.1, y_pos + 0.48), arrowstyle="-|>", mutation_scale=10, color=GOLD, lw=1.1))
    figure.tight_layout()
    save_figure(figure, "fig_combined_methodology")


def figure_coverage_rules() -> None:
    labels = ["IAM-001", "IAM-002", "IAM-003", "S3-001", "S3-002", "S3-003", "VPC-001", "VPC-002", "VPC-003", "EC2-001", "EC2-002", "EC2-003", "CT-001", "CT-002", "CT-003"]
    live = [0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    offline = [0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1]
    figure, axis = plt.subplots(figsize=(11.4, 5.8))
    positions = list(range(len(labels)))
    width = 0.26
    series = (("Implemented", [1] * len(labels), SAND), ("Live AWS evidence", live, TEAL), ("Offline fixture evidence", offline, NAVY))
    for offset, (label, values, color) in enumerate(series):
        axis.bar([pos + (offset - 1) * width for pos in positions], values, width=width, label=label, color=color)
    axis.set_xticks(positions, labels, rotation=45, ha="right")
    axis.set_ylim(0, 1.35)
    axis.set_yticks([0, 1], ["Absent", "Present"])
    axis.legend(frameon=False, ncol=3, loc="upper right")
    axis.set_title("Implementation and experimental coverage of the 15 rules", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.01, "A dark bar means an offline fixture cohort exists. IAM machine-learning results are not shown here and are not live rule evidence. S3 has live repeated observations and no separate offline cohort.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.24, top=0.86)
    save_figure(figure, "fig_combined_rule_coverage")


def figure_heldout(performance: dict[str, dict[str, str]]) -> None:
    models = ["Logistic Regression", "Decision Tree", "Random Forest", "Gradient Boosting"]
    metrics = [("accuracy", "Accuracy"), ("precision", "Precision"), ("recall", "Recall"), ("f1_score", "F1")]
    colors = [NAVY, TEAL, GOLD, GREEN]
    figure, axis = plt.subplots(figsize=(10.8, 5.6))
    positions = list(range(len(models)))
    width = 0.18
    for offset, ((key, label), color) in enumerate(zip(metrics, colors)):
        values = [float(performance[model][key]) for model in models]
        bars = axis.bar([pos + (offset - 1.5) * width for pos in positions], values, width=width, label=label, color=color)
        for bar, value in zip(bars, values):
            axis.text(bar.get_x() + bar.get_width() / 2, value + 0.01, f"{value:.3f}", ha="center", va="bottom", fontsize=6.5, color=NAVY, rotation=90)
    axis.set_xticks(positions, ["Logistic\nRegression", "Decision\nTree", "Random\nForest", "Gradient\nBoosting"])
    axis.set_ylim(0, 1.18)
    axis.set_ylabel("Held-out rate")
    axis.legend(frameon=False, ncol=4, loc="upper right")
    axis.set_title("Held-out IAM classification on 200 profiles", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.01, "Synthetic held-out partition. Positive class: misconfigured. These rates are not live AWS rule accuracy.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.18, top=0.86)
    save_figure(figure, "fig_combined_iam_heldout")


def figure_cv(performance: dict[str, dict[str, str]], cv: dict[str, dict[str, str]]) -> None:
    models = ["Logistic Regression", "Decision Tree", "Random Forest", "Gradient Boosting"]
    short = ["Logistic\nRegression", "Decision\nTree", "Random\nForest", "Gradient\nBoosting"]
    train = [float(cv[model]["mean_f1"]) for model in models]
    held = [float(performance[model]["f1_score"]) for model in models]
    figure, axis = plt.subplots(figsize=(10.2, 5.6))
    positions = list(range(4))
    axis.bar([pos - 0.18 for pos in positions], train, width=0.36, color=NAVY, label="Training 5-fold mean F1")
    axis.bar([pos + 0.18 for pos in positions], held, width=0.36, color=TEAL, label="Held-out F1")
    for pos, left, right in zip(positions, train, held):
        axis.text(pos - 0.18, left + 0.012, f"{left:.3f}", ha="center", fontsize=8, color=NAVY)
        axis.text(pos + 0.18, right + 0.012, f"{right:.3f}", ha="center", fontsize=8, color=TEAL)
    axis.set_xticks(positions, short)
    axis.set_ylim(0, 1.12)
    axis.set_ylabel("F1")
    axis.legend(frameon=False, loc="upper right")
    axis.set_title("Training cross-validation F1 and held-out F1", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.01, "Random Forest remains the model selected on training cross-validation F1. Gradient Boosting has the highest observed held-out F1. The held-out set was not used to reselect the model.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.18, top=0.86)
    save_figure(figure, "fig_combined_iam_cv_heldout")


def figure_errors(performance: dict[str, dict[str, str]]) -> None:
    models = ["Logistic Regression", "Decision Tree", "Random Forest", "Gradient Boosting"]
    short = ["Logistic\nRegression", "Decision\nTree", "Random\nForest", "Gradient\nBoosting"]
    false_positives = [int(performance[model]["false_positives"]) for model in models]
    false_negatives = [int(performance[model]["false_negatives"]) for model in models]
    figure, axis = plt.subplots(figsize=(10.0, 5.4))
    positions = list(range(4))
    axis.bar([pos - 0.18 for pos in positions], false_positives, width=0.36, color=AMBER, label="False positives")
    axis.bar([pos + 0.18 for pos in positions], false_negatives, width=0.36, color=RED, label="False negatives")
    for pos, left, right in zip(positions, false_positives, false_negatives):
        axis.text(pos - 0.18, left + 0.2, str(left), ha="center", fontsize=8, color=NAVY)
        axis.text(pos + 0.18, right + 0.2, str(right), ha="center", fontsize=8, color=NAVY)
    axis.set_xticks(positions, short)
    axis.set_ylabel("Held-out profiles")
    axis.set_ylim(0, 16)
    axis.legend(frameon=False)
    axis.set_title("Held-out false positives and false negatives", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.01, "Counts on the 200-profile synthetic test partition. A false negative is a misconfigured profile predicted compliant.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, top=0.86)
    save_figure(figure, "fig_combined_iam_errors")


def figure_live_outcomes() -> None:
    labels = ["S3\n9 binary", "VPC\n3 binary", "EC2\n3 binary", "CloudTrail\n2 binary"]
    series = (("True positives", [2, 0, 0, 2], TEAL), ("True negatives", [7, 3, 3, 0], GREEN), ("False positives", [0, 0, 0, 0], AMBER), ("False negatives", [0, 0, 0, 0], RED))
    figure, axis = plt.subplots(figsize=(10.4, 5.6))
    positions = list(range(4))
    width = 0.18
    for offset, (label, values, color) in enumerate(series):
        bars = axis.bar([pos + (offset - 1.5) * width for pos in positions], values, width=width, label=label, color=color)
        for bar, value in zip(bars, values):
            axis.text(bar.get_x() + bar.get_width() / 2, value + 0.08, str(value), ha="center", fontsize=8, color=NAVY)
    axis.set_xticks(positions, labels)
    axis.set_ylim(0, 9)
    axis.set_ylabel("Assessments")
    axis.legend(frameon=False, ncol=4)
    axis.set_title("Live AWS classification counts, kept by service", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.01, "No pooled accuracy is shown. VPC and EC2 positive-class rates are undefined. CloudTrail specificity and false-positive rate are undefined. CloudTrail also has one excluded assessment.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.18, top=0.86)
    save_figure(figure, "fig_combined_live_outcomes")


def figure_offline() -> None:
    labels = ["VPC fixtures\n12 binary", "EC2 fixtures\n58 binary", "CloudTrail fixtures\n39 binary"]
    series = (("True positives", [5, 11, 12], TEAL), ("True negatives", [7, 47, 27], GREEN), ("False positives", [0, 0, 0], AMBER), ("False negatives", [0, 0, 0], RED))
    figure, axis = plt.subplots(figsize=(10.2, 5.6))
    positions = list(range(3))
    width = 0.18
    for offset, (label, values, color) in enumerate(series):
        bars = axis.bar([pos + (offset - 1.5) * width for pos in positions], values, width=width, label=label, color=color)
        for bar, value in zip(bars, values):
            axis.text(bar.get_x() + bar.get_width() / 2, value + 0.5, str(value), ha="center", fontsize=8, color=NAVY)
    axis.set_xticks(positions, labels)
    axis.set_ylim(0, 58)
    axis.set_ylabel("Binary assessments")
    axis.legend(frameon=False, ncol=4)
    axis.set_title("Offline fixture classification counts, by cohort", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.01, "S3 has no separate offline cohort. EC2 excludes 24 non-binary rows and CloudTrail excludes 30. These cohorts are not added to each other or to the live runs.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.18, top=0.86)
    save_figure(figure, "fig_combined_offline_outcomes")


def figure_assessment_coverage() -> None:
    figure, axes = plt.subplots(1, 2, figsize=(11.6, 5.4))
    live_labels = ["S3", "VPC", "EC2", "CloudTrail"]
    live_binary = [9, 3, 3, 2]
    live_excluded = [0, 0, 0, 1]
    positions = list(range(4))
    axes[0].bar(positions, live_binary, color=TEAL, label="Binary")
    axes[0].bar(positions, live_excluded, bottom=live_binary, color=SAND, label="Excluded")
    axes[0].set_xticks(positions, live_labels)
    axes[0].set_title("Live assessment coverage", color=NAVY)
    axes[0].legend(frameon=False)
    offline_labels = ["VPC", "EC2", "CloudTrail"]
    offline_binary = [12, 58, 39]
    offline_excluded = [0, 24, 30]
    positions = list(range(3))
    axes[1].bar(positions, offline_binary, color=TEAL, label="Binary")
    axes[1].bar(positions, offline_excluded, bottom=offline_binary, color=SAND, label="Excluded")
    axes[1].set_xticks(positions, offline_labels)
    axes[1].set_title("Offline fixture coverage", color=NAVY)
    axes[1].legend(frameon=False)
    for axis in axes:
        axis.spines["top"].set_visible(False)
        axis.spines["right"].set_visible(False)
        axis.set_ylabel("Assessments")
    figure.text(0.5, 0.01, "Excluded live CloudTrail row: NOT_APPLICABLE. Offline EC2 exclusions: 10 UNKNOWN, 10 ERROR, 4 NOT_APPLICABLE. Offline CloudTrail exclusions: 22 UNKNOWN, 7 ERROR, 1 NOT_APPLICABLE.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, top=0.84, wspace=0.25)
    save_figure(figure, "fig_combined_coverage")


def figure_live_time() -> None:
    labels = ["S3 disabled\nversioning", "S3 enabled\nversioning", "S3 suspended\nversioning", "VPC secure\nbaseline", "EC2 secure\nbaseline", "CloudTrail empty\ninventory"]
    values = [1528.840, 1473.575, 2909.882, 1012.274, 1633.586, 774.088]
    figure, axis = plt.subplots(figsize=(10.6, 5.8))
    positions = list(range(6))
    bars = axis.barh(positions, values, color=[TEAL, TEAL, TEAL, NAVY, "#3D5A73", GOLD])
    axis.set_yticks(positions, labels)
    axis.invert_yaxis()
    for bar, value in zip(bars, values):
        axis.text(value + 30, bar.get_y() + bar.get_height() / 2, f"{value:.3f}", va="center", fontsize=8, color=NAVY)
    axis.set_xlim(0, 3600)
    axis.set_xlabel("Recorded end-to-end milliseconds")
    axis.set_title("Saved live end-to-end durations", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.01, "The order follows the experiments. It is not a service speed ranking. The workloads, API sets and sample sizes differ. Each bar is one observation, except that the three S3 bars are repeated reads of one bucket.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, left=0.22, top=0.88)
    save_figure(figure, "fig_combined_live_time")


def figure_stages() -> None:
    labels = ["S3-A", "S3-B", "S3-C", "VPC-A", "EC2-A", "CT-LIVE"]
    authentication = [442.958, 424.394, 478.899, 423.805, 638.409, 420.008]
    collection = [1059.878, 1021.289, 2404.504, 479.592, 588.203, 348.956]
    verification = [0.0, 0.0, 0.0, 63.452, 357.179, 0.003]
    residual = [25.906, 27.796, 26.379, 45.327, 49.685, 4.997]
    figure, axis = plt.subplots(figsize=(10.8, 5.8))
    positions = list(range(6))
    axis.barh(positions, authentication, color=NAVY, label="Authentication")
    axis.barh(positions, collection, left=authentication, color=TEAL, label="Collection")
    left = [a + b for a, b in zip(authentication, collection)]
    axis.barh(positions, verification, left=left, color=GOLD, label="Verification, where recorded")
    left = [a + b for a, b in zip(left, verification)]
    axis.barh(positions, residual, left=left, color=SAND, label="Unassigned residual")
    axis.set_yticks(positions, labels)
    axis.invert_yaxis()
    axis.set_xlabel("Milliseconds")
    axis.legend(frameon=False, ncol=2, loc="lower right")
    axis.set_title("Live stage breakdown for the dominant recorded stages", color=NAVY)
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.01, "S3 has no separate verification timer, so that segment is absent rather than a measured zero. Rule evaluation and risk scoring are below 0.1 ms in every saved run and are reported in the table. Local IAM inference is not on this axis.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.18, left=0.16, top=0.86)
    save_figure(figure, "fig_combined_stage_breakdown")


def figure_risk(band_counts: dict[str, str]) -> None:
    figure, axes = plt.subplots(1, 2, figsize=(12.0, 5.6))
    bands = ["Low", "Medium", "High", "Critical"]
    axes[0].bar(bands, [int(band_counts[band]) for band in bands], color=[GREEN, GOLD, AMBER, RED])
    axes[0].set_title("IAM heuristic bands, 200 held-out profiles", color=NAVY)
    axes[0].set_ylabel("Profiles")
    for index, band in enumerate(bands):
        axes[0].text(index, int(band_counts[band]) + 1.5, band_counts[band], ha="center", color=NAVY, fontsize=8)
    labels = ["S3-003\nlive 18", "CT-002\nlive 21", "EC2-003\noffline 23", "CT-001\nlive 31", "EC2-001\noffline 33", "VPC-001\noffline 73", "VPC-003\noffline 83"]
    values = [18, 21, 23, 31, 33, 73, 83]
    colors = [TEAL, TEAL, GOLD, TEAL, "#3D5A73", NAVY, RED]
    axes[1].barh(list(range(7)), values, color=colors)
    axes[1].set_yticks(list(range(7)), labels)
    axes[1].invert_yaxis()
    axes[1].set_xlabel("Multi-service score")
    axes[1].set_title("Representative multi-service scores", color=NAVY)
    for axis in axes:
        axis.spines["top"].set_visible(False)
        axis.spines["right"].set_visible(False)
    figure.text(0.5, 0.01, "The two panels use different scales. An IAM score of 70 is Critical on the notebook scale and would not be the same statement as a multi-service score of 70. No external severity validation is claimed.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.16, top=0.84, wspace=0.45)
    save_figure(figure, "fig_combined_risk")


def three(value: str) -> str:
    return f"{Decimal(value):.3f}"


def build_tables(facts: dict) -> dict[str, list[dict]]:
    iam_rows = []
    for model in ("Logistic Regression", "Decision Tree", "Random Forest", "Gradient Boosting"):
        row = facts["performance"][model]
        cv = facts["cv"][model]
        latency = facts["latency"][model]
        iam_rows.append(
            {
                "model": model,
                "selected_on_training_cv_f1": "yes" if model == "Random Forest" else "no",
                "highest_observed_held_out_f1": "yes" if model == "Gradient Boosting" else "no",
                "cv_mean_f1": three(cv["mean_f1"]),
                "cv_f1_population_sd": three(cv["f1_standard_deviation"]),
                "held_out_accuracy": three(row["accuracy"]),
                "held_out_precision": three(row["precision"]),
                "held_out_recall": three(row["recall"]),
                "held_out_f1": three(row["f1_score"]),
                "true_positives": row["true_positives"],
                "true_negatives": row["true_negatives"],
                "false_positives": row["false_positives"],
                "false_negatives": row["false_negatives"],
                "single_profile_mean_ms": three(latency["single_profile_mean_ms"]),
                "evidence": "synthetic held-out partition; not live AWS",
            }
        )
    rule = facts["rule"]
    iam_rows.append(
        {
            "model": "Feature-flag rule baseline",
            "selected_on_training_cv_f1": "no",
            "highest_observed_held_out_f1": "no",
            "cv_mean_f1": "not applicable",
            "cv_f1_population_sd": "not applicable",
            "held_out_accuracy": three(rule["accuracy"]),
            "held_out_precision": three(rule["precision"]),
            "held_out_recall": three(rule["recall"]),
            "held_out_f1": three(rule["f1"]),
            "true_positives": rule["true_positives"],
            "true_negatives": rule["true_negatives"],
            "false_positives": rule["false_positives"],
            "false_negatives": rule["false_negatives"],
            "single_profile_mean_ms": three(facts["latency"]["Rule-based detector"]["single_profile_mean_ms"]),
            "evidence": "synthetic held-out feature flags; not IAM-001, IAM-002 or IAM-003",
        }
    )
    live_rows = [
        service_metric("S3", 9, 9, 0, 2, 7, 0, 0, "Nine repeated assessments of one bucket across three versioning states."),
        service_metric("VPC", 3, 3, 0, 0, 3, 0, 0, "One live read of one closed security group."),
        service_metric("EC2", 3, 3, 0, 0, 3, 0, 0, "One live read of one secure instance baseline."),
        service_metric("CloudTrail", 3, 2, 1, 2, 0, 0, 0, "One account inventory at one time. Specificity and the false-positive rate are undefined."),
    ]
    offline_rows = [
        {
            "cohort": "VPC offline fixtures",
            "fixtures": "4",
            "assessments": "12",
            "binary_assessments": "12",
            "excluded_assessments": "0",
            "true_positives": "5",
            "true_negatives": "7",
            "false_positives": "0",
            "false_negatives": "0",
            "accuracy": rate(12, 12),
            "precision": rate(5, 5),
            "recall": rate(5, 5),
            "f1_score": "1.000",
            "specificity": rate(7, 7),
            "false_positive_rate": rate(0, 7),
            "false_negative_rate": rate(0, 5),
            "coverage": rate(12, 12),
            "note": "Repeated fixture states of one security-group design. Not the live baseline and not pooled with it.",
        },
        {
            "cohort": "EC2 offline fixtures",
            "fixtures": "27",
            "assessments": "82",
            "binary_assessments": "58",
            "excluded_assessments": "24",
            "true_positives": "11",
            "true_negatives": "47",
            "false_positives": "0",
            "false_negatives": "0",
            "accuracy": rate(58, 58),
            "precision": rate(11, 11),
            "recall": rate(11, 11),
            "f1_score": "1.000",
            "specificity": rate(47, 47),
            "false_positive_rate": rate(0, 47),
            "false_negative_rate": rate(0, 11),
            "coverage": rate(58, 82),
            "note": "Exclusions: UNKNOWN 10, ERROR 10, NOT_APPLICABLE 4. EXP-EC2-A also names the later live run; the fixture resource is not the live instance.",
        },
        {
            "cohort": "CloudTrail offline fixtures",
            "fixtures": "21",
            "assessments": "69",
            "binary_assessments": "39",
            "excluded_assessments": "30",
            "true_positives": "12",
            "true_negatives": "27",
            "false_positives": "0",
            "false_negatives": "0",
            "accuracy": rate(39, 39),
            "precision": rate(12, 12),
            "recall": rate(12, 12),
            "f1_score": "1.000",
            "specificity": rate(27, 27),
            "false_positive_rate": rate(0, 27),
            "false_negative_rate": rate(0, 12),
            "coverage": rate(39, 69),
            "note": "Exclusions: UNKNOWN 22, ERROR 7, NOT_APPLICABLE 1. Not pooled with EXP-CT-LIVE.",
        },
        {
            "cohort": "S3 offline fixtures",
            "fixtures": "0",
            "assessments": "not applicable",
            "binary_assessments": "not applicable",
            "excluded_assessments": "not applicable",
            "true_positives": "not applicable",
            "true_negatives": "not applicable",
            "false_positives": "not applicable",
            "false_negatives": "not applicable",
            "accuracy": "not applicable",
            "precision": "not applicable",
            "recall": "not applicable",
            "f1_score": "not applicable",
            "specificity": "not applicable",
            "false_positive_rate": "not applicable",
            "false_negative_rate": "not applicable",
            "coverage": "not applicable",
            "note": "No separate preserved S3 offline cohort. The nine S3 assessments are the live repeated design.",
        },
    ]
    coverage = [
        {"rule_id": "IAM-001", "service": "IAM", "implemented": "yes", "live_aws_evaluated": "no", "offline_fixture_evaluated": "no", "evidence_note": "Implemented rule. No live IAM collection was evaluated."},
        {"rule_id": "IAM-002", "service": "IAM", "implemented": "yes", "live_aws_evaluated": "no", "offline_fixture_evaluated": "no", "evidence_note": "Permission indicator. Not an effective-permission analysis and not the machine-learning study."},
        {"rule_id": "IAM-003", "service": "IAM", "implemented": "yes", "live_aws_evaluated": "no", "offline_fixture_evaluated": "no", "evidence_note": "Implemented rule. Age threshold defaults to 90 days. No live key inventory was evaluated."},
        {"rule_id": "S3-001", "service": "S3", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "no", "evidence_note": "Three repeated PASS observations. No positive live case, so positive-class rates are undefined for this rule."},
        {"rule_id": "S3-002", "service": "S3", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "no", "evidence_note": "Three repeated PASS observations. No positive live case."},
        {"rule_id": "S3-003", "service": "S3", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "no", "evidence_note": "Disabled and suspended versioning were FAIL; enabled versioning was PASS."},
        {"rule_id": "VPC-001", "service": "VPC", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "yes", "evidence_note": "Live baseline was PASS. Positive cases are offline fixtures only."},
        {"rule_id": "VPC-002", "service": "VPC", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "yes", "evidence_note": "Live baseline was PASS. Positive cases are offline fixtures only."},
        {"rule_id": "VPC-003", "service": "VPC", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "yes", "evidence_note": "Live baseline was PASS. Positive cases are offline fixtures only."},
        {"rule_id": "EC2-001", "service": "EC2", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "yes", "evidence_note": "Live baseline was PASS. The offline case EXP-EC2-A is a different resource from the live run of the same name."},
        {"rule_id": "EC2-002", "service": "EC2", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "yes", "evidence_note": "Live baseline was PASS."},
        {"rule_id": "EC2-003", "service": "EC2", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "yes", "evidence_note": "Live baseline was PASS. A public-address finding is a contextual indicator."},
        {"rule_id": "CT-001", "service": "CloudTrail", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "yes", "evidence_note": "Live empty inventory was a true positive against the pre-registered label."},
        {"rule_id": "CT-002", "service": "CloudTrail", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "yes", "evidence_note": "Live empty inventory was a true positive. No secure multi-region trail was present."},
        {"rule_id": "CT-003", "service": "CloudTrail", "implemented": "yes", "live_aws_evaluated": "yes", "offline_fixture_evaluated": "yes", "evidence_note": "Live result was NOT_APPLICABLE and excluded. Offline disabled-validation cases were scored."},
    ]
    s3a, s3b, s3c = facts["s3"]["A"], facts["s3"]["B"], facts["s3"]["C"]
    vpc, ec2, ct = facts["vpc"], facts["ec2"], facts["ct"]

    def s3_residual(summary: dict, expected: str) -> str:
        residual = Decimal(str(summary["end_to_end_ms"])) - sum(Decimal(str(summary[key])) for key in ("authentication_ms", "configuration_collection_ms", "rule_evaluation_ms", "risk_scoring_ms"))
        require(residual == Decimal(expected), "S3 residual differs from the preserved evaluation.")
        return f"{residual:.3f}"

    time_rows = [
        time_row("live_aws", "S3 disabled versioning", "EXP-S3-A", s3a["authentication_ms"], s3a["configuration_collection_ms"], "not recorded", s3a["rule_evaluation_ms"], s3a["risk_scoring_ms"], s3_residual(s3a, "25.906"), "1528.840"),
        time_row("live_aws", "S3 enabled versioning", "EXP-S3-B", s3b["authentication_ms"], s3b["configuration_collection_ms"], "not recorded", s3b["rule_evaluation_ms"], s3b["risk_scoring_ms"], s3_residual(s3b, "27.796"), "1473.575"),
        time_row("live_aws", "S3 suspended versioning", "EXP-S3-C", s3c["authentication_ms"], s3c["configuration_collection_ms"], "not recorded", s3c["rule_evaluation_ms"], s3c["risk_scoring_ms"], s3_residual(s3c, "26.379"), "2909.882"),
        time_row("live_aws", "VPC secure baseline", "EXP-VPC-A", vpc["authentication_ms"], vpc["configuration_collection_ms"], vpc["isolation_verification_ms"], vpc["rule_evaluation_ms"], vpc["risk_scoring_ms"], "45.327", vpc["end_to_end_ms"]),
        time_row("live_aws", "EC2 secure baseline", "EXP-EC2-A", ec2["authentication_ms"], ec2["collection_ms"], ec2["verification_ms"], ec2["evaluation_ms"], ec2["scoring_ms"], "49.685", ec2["end_to_end_ms"]),
        time_row("live_aws", "CloudTrail empty inventory", "EXP-CT-LIVE", ct["authentication_ms"], ct["collection_ms"], ct["verification_ms"], ct["evaluation_ms"], ct["scoring_ms"], "4.997", ct["end_to_end_ms"]),
        {
            "evidence_class": "local_iam_inference",
            "workload": "Random Forest single synthetic profile",
            "experiment": "saved detection-time benchmark",
            "authentication_ms": "not applicable",
            "collection_ms": "not applicable",
            "verification_ms": "not applicable",
            "rule_evaluation_ms": "not applicable",
            "risk_scoring_ms": "not applicable",
            "residual_ms": "not applicable",
            "end_to_end_or_mean_ms": three(facts["latency"]["Random Forest"]["single_profile_mean_ms"]),
            "interpretation": "Local pipeline predict mean. Not an AWS API duration and not comparable with a live collection.",
        },
        {
            "evidence_class": "local_feature_flag_rule",
            "workload": "Feature-flag baseline, single synthetic profile",
            "experiment": "saved detection-time benchmark",
            "authentication_ms": "not applicable",
            "collection_ms": "not applicable",
            "verification_ms": "not applicable",
            "rule_evaluation_ms": three(facts["latency"]["Rule-based detector"]["single_profile_mean_ms"]),
            "risk_scoring_ms": "not applicable",
            "residual_ms": "not applicable",
            "end_to_end_or_mean_ms": three(facts["latency"]["Rule-based detector"]["single_profile_mean_ms"]),
            "interpretation": "Local feature-flag baseline. Not IAM-001 to IAM-003 and not a live AWS call.",
        },
    ]
    risk_rows = [
        {"scale": "IAM notebook heuristic", "item": "weights", "value": "30, 25, 20, 20, 10, 10, 10, 5", "band_or_cap": "cap 100", "evidence": "src/risk_engine.py", "same_scale_as_other": "no"},
        {"scale": "IAM notebook heuristic", "item": "bands", "value": "Low 0-19; Medium 20-39; High 40-69; Critical 70-100", "band_or_cap": "illustrative", "evidence": "src/risk_engine.py", "same_scale_as_other": "no"},
        {"scale": "IAM notebook heuristic", "item": "held-out band counts", "value": "Low 93; Medium 81; High 22; Critical 4", "band_or_cap": "200 profiles", "evidence": "risk_prioritisation_results.csv", "same_scale_as_other": "no"},
        {"scale": "IAM notebook heuristic", "item": "Precision@10 and Precision@20", "value": "1.000 on the heuristic ranking", "band_or_cap": "K of 200", "evidence": "risk_prioritisation_metrics.csv", "same_scale_as_other": "no"},
        {"scale": "IAM notebook heuristic", "item": "Precision@50", "value": "0.680 (34/50)", "band_or_cap": "K of 200", "evidence": "risk_prioritisation_metrics.csv", "same_scale_as_other": "no"},
        {"scale": "Multi-service heuristic", "item": "components", "value": "exposure, permission indicator, resource type, impact", "band_or_cap": "class caps 24, 49, 74, 100", "evidence": "src/aws_security/risk_prioritisation.py", "same_scale_as_other": "no"},
        {"scale": "Multi-service heuristic", "item": "bands", "value": "Informational 0-9; Low 10-24; Medium 25-49; High 50-74; Critical 75-100", "band_or_cap": "research proposal", "evidence": "src/aws_security/risk_prioritisation.py", "same_scale_as_other": "no"},
        {"scale": "Multi-service heuristic", "item": "S3-003 live", "value": "18 Low", "band_or_cap": "control_gap cap 49 does not bind", "evidence": "EXP-S3-A and EXP-S3-C", "same_scale_as_other": "no"},
        {"scale": "Multi-service heuristic", "item": "CT-001 live", "value": "31 Medium", "band_or_cap": "control_gap cap 49 does not bind", "evidence": "EXP-CT-LIVE", "same_scale_as_other": "no"},
        {"scale": "Multi-service heuristic", "item": "CT-002 live", "value": "21 Low", "band_or_cap": "control_gap cap 49 does not bind", "evidence": "EXP-CT-LIVE", "same_scale_as_other": "no"},
        {"scale": "Multi-service heuristic", "item": "EC2-001 offline", "value": "33 Medium misconfiguration", "band_or_cap": "misconfiguration cap 100 does not bind", "evidence": "EC2 offline fixtures", "same_scale_as_other": "no"},
        {"scale": "Multi-service heuristic", "item": "EC2-003 offline", "value": "23 Low contextual indicator", "band_or_cap": "contextual cap 24 does not bind", "evidence": "EC2 offline fixtures", "same_scale_as_other": "no"},
        {"scale": "Multi-service heuristic", "item": "VPC-001 offline", "value": "73 High misconfiguration", "band_or_cap": "confirmed exposure plus impact and resource", "evidence": "EXP-VPC-B and EXP-VPC-D fixtures", "same_scale_as_other": "no"},
        {"scale": "Multi-service heuristic", "item": "VPC-003 offline", "value": "83 Critical misconfiguration", "band_or_cap": "misconfiguration cap 100 does not bind", "evidence": "EXP-VPC-D fixture", "same_scale_as_other": "no"},
    ]
    return {"iam": iam_rows, "live": live_rows, "offline": offline_rows, "coverage": coverage, "time": time_rows, "risk": risk_rows}


def service_metric(service: str, assessments: int, binary: int, excluded: int, tp: int, tn: int, fp: int, fn: int, note: str) -> dict[str, str]:
    precision = rate(tp, tp + fp)
    recall = rate(tp, tp + fn)
    f1 = "undefined" if precision == "undefined" or recall == "undefined" else "1.000"
    return {
        "service": service,
        "assessments": str(assessments),
        "binary_assessments": str(binary),
        "excluded_assessments": str(excluded),
        "true_positives": str(tp),
        "true_negatives": str(tn),
        "false_positives": str(fp),
        "false_negatives": str(fn),
        "accuracy": rate(tp + tn, binary),
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "specificity": rate(tn, tn + fp),
        "false_positive_rate": rate(fp, fp + tn),
        "false_negative_rate": rate(fn, fn + tp),
        "assessment_coverage": rate(binary, assessments),
        "sample_note": note,
    }


def time_row(evidence: str, workload: str, experiment: str, auth, collection, verification, evaluation, scoring, residual, end_to_end) -> dict[str, str]:
    return {
        "evidence_class": evidence,
        "workload": workload,
        "experiment": experiment,
        "authentication_ms": f"{Decimal(str(auth)):.3f}",
        "collection_ms": f"{Decimal(str(collection)):.3f}",
        "verification_ms": verification if isinstance(verification, str) else f"{Decimal(str(verification)):.3f}",
        "rule_evaluation_ms": f"{Decimal(str(evaluation)):.3f}",
        "risk_scoring_ms": f"{Decimal(str(scoring)):.3f}",
        "residual_ms": f"{Decimal(str(residual)):.3f}",
        "end_to_end_or_mean_ms": f"{Decimal(str(end_to_end)):.3f}",
        "interpretation": "One saved live observation. Not a controlled speed comparison across services.",
    }


def documents(test_count: int) -> dict[str, str]:
    evaluation = f"""# Combined multi-service experimental evaluation

This evaluation consolidates the preserved IAM machine-learning study and the S3, VPC, EC2 and CloudTrail controlled experiments for the dissertation Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments. It calculates nothing from a new AWS call and it does not retrain a model. Each evidence class keeps its own denominator. No pooled AWS detection accuracy is reported.

Figure. Evidence architecture. The synthetic IAM study, the live read-only collections and the constructed fixtures remain separate paths.

## Evidence classes

The IAM study uses 1,000 synthetic profiles, with 800 reserved for training and 200 held out. The held-out partition contains 140 compliant profiles and 60 misconfigured profiles. Four saved classifiers were evaluated at the stored decision threshold of 0.50. Random Forest remains the model selected because its training five-fold mean F1 was the highest. Gradient Boosting recorded the highest held-out accuracy, 0.950, and the highest held-out F1, 0.911. That observation was not used to replace the selected model.

The live AWS evidence is one bucket observed in three versioning states, one closed security group, one secure EC2 baseline, and one CloudTrail account inventory. The offline evidence is a VPC fixture cohort, an EC2 fixture cohort and a CloudTrail fixture cohort. S3 has no separate offline cohort. Regression tests confirm that the implementation still behaves as specified. A passing test is not a detection-accuracy result. The current suite contains {test_count} collected test functions; that count is an inventory fact, not a performance rate.

Figure. Research methodology. Training selection, live collection and offline fixtures are different designs.

## Rule coverage

All fifteen rules are implemented. IAM-001, IAM-002 and IAM-003 have no live AWS evaluation and no offline fixture cohort. S3-001, S3-002 and S3-003 have live repeated observations and no separate offline cohort. VPC, EC2 and CloudTrail each have a live baseline or account assessment and a separate offline cohort. The machine-learning study is not a sixteenth rule.

Figure. Implementation against live and offline coverage for the fifteen rules.

## IAM held-out comparison

| Model | CV mean F1 | Held-out accuracy | Held-out precision | Held-out recall | Held-out F1 | FP | FN |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 0.864 | 0.945 | 1.000 | 0.817 | 0.899 | 0 | 11 |
| Decision Tree | 0.841 | 0.900 | 0.803 | 0.883 | 0.841 | 13 | 7 |
| Random Forest | 0.893 | 0.930 | 0.897 | 0.867 | 0.881 | 6 | 8 |
| Gradient Boosting | 0.889 | 0.950 | 0.981 | 0.850 | 0.911 | 1 | 9 |
| Feature-flag baseline | not applicable | 0.855 | 1.000 | 0.517 | 0.681 | 0 | 29 |

The feature-flag baseline flags a synthetic profile when full administration, a public principal, a PassRole wildcard or NotAction is present. It is not IAM-001, IAM-002 or IAM-003, and it was not tuned on the held-out partition. Its 29 false negatives show the limits of those four flags. They do not measure live IAM collection.

Figure. Held-out accuracy, precision, recall and F1 for the four saved models.

Figure. Training cross-validation F1 beside held-out F1. Selection stays with the training result.

Figure. Held-out false-positive and false-negative counts. Logistic Regression made no false-positive prediction and missed 11 misconfigured profiles. Decision Tree made 13 false-positive predictions. Random Forest made 6 and missed 8. Gradient Boosting made 1 and missed 9.

On the selected Random Forest, the stored tag analysis records miss rates of 0.400 for missing encryption (4 of 10), 0.050 for wildcard resource (2 of 40), 0.125 for missing MFA on privileged access (1 of 8) and 0.091 for missing condition constraints (1 of 11). Those tags are retrospective labels. They were not model inputs.

## Live AWS classification

The positive class is FAIL. Counts below are repeated or single observations, as the sample note states. Undefined rates are left undefined.

| Service | Binary | TP | TN | FP | FN | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S3 | 9 | 2 | 7 | 0 | 0 | 1.000 (9/9) |
| VPC | 3 | 0 | 3 | 0 | 0 | 1.000 (3/3) |
| EC2 | 3 | 0 | 3 | 0 | 0 | 1.000 (3/3) |
| CloudTrail | 2 | 2 | 0 | 0 | 0 | 0.667 (2/3) |

| Service | Accuracy | Precision | Recall | F1 | Specificity | FPR | FNR |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S3 | 1.000 (9/9) | 1.000 (2/2) | 1.000 (2/2) | 1.000 | 1.000 (7/7) | 0.000 (0/7) | 0.000 (0/2) |
| VPC | 1.000 (3/3) | undefined | undefined | undefined | 1.000 (3/3) | 0.000 (0/3) | undefined |
| EC2 | 1.000 (3/3) | undefined | undefined | undefined | 1.000 (3/3) | 0.000 (0/3) | undefined |
| CloudTrail | 1.000 (2/2) | 1.000 (2/2) | 1.000 (2/2) | 1.000 | undefined | undefined | 0.000 (0/2) |

S3 F1 is 1.000 because both precision and recall are defined. VPC and EC2 F1 values are undefined because no positive prediction and no positive ground-truth case were available. CloudTrail F1 is 1.000 on the two binary rows. The excluded CloudTrail row is NOT_APPLICABLE. S3-001 and S3-002 individually have undefined precision, recall, F1 and false-negative rate because each had three negative cases and no positive case. The service-level S3 rates are defined only because S3-003 supplied the two positive cases. Those nine rows are three reads of one bucket, not nine buckets.

Figure. Live classification counts by service. The chart does not imply a common population.

## Offline rule evaluation

| Cohort | Binary | Excluded | TP | TN | FP | FN | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- |
| VPC fixtures | 12 | 0 | 5 | 7 | 0 | 0 | 1.000 (12/12) |
| EC2 fixtures | 58 | 24 | 11 | 47 | 0 | 0 | 0.707 (58/82) |
| CloudTrail fixtures | 39 | 30 | 12 | 27 | 0 | 0 | 0.565 (39/69) |

Where a denominator exists, accuracy, precision, recall, specificity and the two error rates agree with those counts, and each defined F1 is 1.000. Agreement with a hand-specified fixture shows that the implementation matches its specification. It does not estimate performance on an unseen account.

The identifier EXP-EC2-A is used twice. The offline fixture uses a constructed resource. The live run uses a different saved instance and was evaluated separately. Adding those rows would mix a constructed case with a live observation. The VPC live summary text refers to fifteen repeated assessments across five states. The saved live comparison contains three rows. The other twelve rows are the four offline fixtures. They were already kept apart and are not repaired here. The historical EC2 offline report still says that no live EC2 measurement exists. A later live run was stored separately. That historical sentence was left unchanged.

Figure. Offline confusion counts for the three fixture cohorts.

Figure. Assessment coverage. Excluded outcomes stay outside the binary rates.

## Detection time

Saved live end-to-end durations are 1528.840 ms, 1473.575 ms and 2909.882 ms for the three S3 versioning states, 1012.274 ms for the VPC baseline, 1633.586 ms for the EC2 baseline, and 774.088 ms for the CloudTrail inventory. Authentication and collection dominate every run. Rule evaluation and risk scoring are each below 0.1 ms. S3 did not record a separate verification stage. VPC recorded isolation verification of 63.452 ms. EC2 recorded configuration verification of 357.179 ms. CloudTrail recorded configuration verification of 0.003 ms. Residuals, after the recorded stages, are 25.906 ms, 27.796 ms and 26.379 ms for S3, 45.327 ms for VPC, 49.685 ms for EC2 and 4.997 ms for CloudTrail.

Local Random Forest inference on one synthetic profile has a saved mean of 8.800 ms. The local feature-flag baseline has a saved mean of 0.394 ms. Offline EC2 fixture means range from 0.029 ms to 0.042 ms, and offline CloudTrail fixture means range from 0.029 ms to 0.053 ms, each after the preserved warm-up protocol. Those local times are not AWS latency. The live durations are not a ranking of service speed, and one observation supports no significance claim.

Figure. Live end-to-end durations in experimental order, not in rank order.

Figure. Dominant live stages. A missing S3 verification segment means the stage was not recorded.

## Risk prioritisation

The IAM notebook heuristic scores one profile from full administration (30), a public principal (25), PassRole wildcard (20), any privilege-escalation action (20), wildcard resource (10), wildcard action (10), MFA disabled (10) and production context (5), with a cap of 100. Bands are Low 0-19, Medium 20-39, High 40-69 and Critical 70-100. On the 200 held-out profiles the bands are Low 93, Medium 81, High 22 and Critical 4. Precision at 10 and at 20 is 1.000 when profiles are ordered by this score. Precision at 50 is 0.680. Remediation text in the engine names the factor that contributed. The score is not a validated severity and it is not the classifier probability.

The multi-service heuristic scores one rule finding from exposure, a permission indicator, resource type and impact. Caps are 24 for a contextual indicator, 49 for a control gap, 74 for a permission indicator and 100 for a misconfiguration. Bands are Informational 0-9, Low 10-24, Medium 25-49, High 50-74 and Critical 75-100. Representative saved scores are S3-003 at 18 Low, CT-002 at 21 Low, CT-001 at 31 Medium, EC2-003 at 23 Low, EC2-001 at 33 Medium, VPC-001 at 73 High and VPC-003 at 83 Critical. The last two are offline fixture findings with confirmed-exposure components. Live VPC and live EC2 produced no scored finding because every assessed rule passed. A control gap is a missing or weakened control. A permission indicator is not an effective-permission decision. A contextual indicator is not confirmed exposure. None of these scores demonstrates exploitability.

Figure. IAM band counts and representative multi-service scores on separate scales.

## What the combined evidence can support

The implementation contains fifteen rules, two documented scoring proposals, a saved four-model IAM study, and a small set of authorised live reads. Detection agreement is complete on the binary rows that were actually assessed. The supported claim stops there. It does not extend to AWS accounts in general, to a secure CloudTrail trail, to live IAM rule collection, or to one number called detection effectiveness.
"""
    traceability = """# Research objective traceability

The source of the objective wording is `7005SCN_CW1 proposal one.docx`, the CW1 project proposal. The wording below is copied from the Realistic Objectives list. The objectives are not rewritten.

The proposal records the ethics application as submitted and under review. No ethics identifier is filled in on that form. `academic_documents/README.md` records that no ethics file was found in the dissertation locations that were scanned. A later S3 protocol states that the application is authorised and low risk, and it also states that the ethics file was not queried again. That sentence is not a substitute for the missing ethics record. This evaluation does not invent an ethics identifier or an approval date.

## Research question

The proposal asks: How effectively can an automated framework detect and prioritise security misconfigurations in AWS cloud environments?

Status: partially demonstrated. The studies measure defined rates on named samples. They do not yield one effectiveness estimate for AWS.

## Objectives

| Identifier | Source wording | Status |
| --- | --- | --- |
| OBJ-1 | Identify selected AWS security misconfigurations. | Partially achieved |
| OBJ-2 | Develop an automated rule-based detection framework. | Partially achieved |
| OBJ-3 | Prioritise findings using contextual security factors. | Partially achieved |
| OBJ-4 | Evaluate detection performance and risk-prioritisation effectiveness. | Partially achieved |

OBJ-1 is supported by fifteen implemented rules covering IAM users, S3 buckets, security groups, EC2 instance configuration and CloudTrail trails. Live evidence identifies disabled and suspended S3 versioning and an empty CloudTrail inventory. It does not include a live positive case for IAM rules, S3 public access, S3 encryption, VPC exposure or EC2 configuration. Those positive cases, where they exist, are fixtures or the synthetic IAM dataset.

OBJ-2 is supported by the rule implementation, the regression suite, and the S3, VPC, EC2 and CloudTrail evaluations. The IAM machine-learning models are a separate detector trained on synthetic profiles. They are not the rule framework, and their held-out accuracy is not evidence that IAM-001, IAM-002 or IAM-003 were executed against a live account.

OBJ-3 is supported by the notebook heuristic and the multi-service heuristic. Both use documented contextual components. The scales differ, the caps differ, and neither was fitted to incident outcomes. A score on one scale is not a score on the other.

OBJ-4 is supported by held-out classification, the feature-flag baseline, false-positive and false-negative tables, detection-time files, and heuristic Precision@K. Live samples are small. Several live rates are undefined because a class is absent. Offline agreement is specification agreement. No statistical comparison across services is made.

## Proposal deliverables

| Deliverable | Status | Evidence and limit |
| --- | --- | --- |
| A controlled AWS test environment containing intentionally misconfigured resources. | Partially achieved | S3 versioning was observed in disabled, enabled and suspended states. VPC and EC2 live baselines were secure. No trail was created in order to manufacture a CloudTrail case. Positive VPC, EC2 and CloudTrail configurations used as non-compliant cases are offline fixtures. |
| An automated misconfiguration detection and risk-prioritisation prototype. | Partially achieved | Fifteen rules and two heuristics are implemented. IAM rules have no live experimental run. |
| A dashboard or structured report showing findings, risk levels and remediation recommendations. | Partially achieved | Service evaluation reports and this combined report exist. The Streamlit application presents the IAM study. It does not yet present the five AWS domains. Dashboard integration was not performed. |
| Evaluation results covering detection accuracy, false positives, false negatives and detection time. | Partially achieved | Those quantities are reported where the denominator exists. Undefined live rates remain undefined. Detection time is reported by workload and is not a ranking. |

## Relevant report sections

The combined evaluation states the metrics. The critical analysis states what those metrics cannot support. The limitations document records the missing ethics file, the sample limits and the two scoring scales. The reproducibility guide names the saved inputs and the regeneration command.
"""
    critical = """# Critical analysis of the combined evidence

## Separate questions

The dissertation title covers detection and prioritisation. The preserved work answers those questions in pieces. The IAM study asks how four saved models and a feature-flag baseline behave on a synthetic held-out partition. The live experiments ask whether the configuration rules reproduced a small number of pre-registered AWS observations. The fixture studies ask whether the same rules follow their written specifications, including the decision to exclude UNKNOWN, ERROR and NOT_APPLICABLE. A single accuracy computed across those pieces would answer none of the questions.

## Selection and held-out performance

Random Forest has the highest stored training mean F1, 0.893 against 0.889 for Gradient Boosting. Gradient Boosting has the higher held-out F1, 0.911 against 0.881, and the higher held-out accuracy, 0.950 against 0.930. Keeping Random Forest is the consequence of the pre-registered selection rule. Replacing it because the held-out numbers differ would spend the test partition on model choice. The difference is reported. It is not treated as a significant superiority, because that test was not part of the saved analysis.

The feature-flag baseline is precise and incomplete: precision 1.000 and recall 0.517. It shows that four coarse flags miss most of the synthetic positive class. It does not evaluate the later IAM configuration rules.

## Live samples

S3 contributes the only live positive class among the resource services, and both positive rows are S3-003 on the same bucket. VPC and EC2 contribute true negatives only, so their ability to detect a non-compliant configuration was not measured in the live account. CloudTrail contributes two true positives for absence and no true negative, so its ability to recognise a present and healthy trail was not measured. The CloudTrail comparison also shares the scanner identity and the ListTrails API with the manual inventory. That is reproduction of a saved transcript plus agreement with pre-registered labels, not a fully independent audit.

Ground-truth methods differ. S3, VPC and EC2 used registered expected labels for controlled configurations. CloudTrail used a manually saved CLI inventory collected with the same principal as the detector. The IAM labels were generated with the synthetic profiles. These methods cannot be stacked.

## Time and priority

Almost all live time sits in authentication and collection. Sub-millisecond rule evaluation does not make the scanner fast in any operational sense, because the AWS calls dominate and the calls differ by service. Local model inference is a third quantity. Placing 8.800 ms beside 2909.882 ms would compare a prediction on a row that is already in memory with a sequence of remote API calls.

The two risk scales can assign different words to similar numbers. The notebook scale calls 70 Critical. The multi-service scale calls 50 the start of High and 75 the start of Critical. VPC fixture scores of 73 and 83 therefore must not be read as IAM profile scores. Ranking quality is measured for the IAM heuristic on the held-out profiles. The multi-service scores have representative findings and published components, not a Precision@K evaluation against an independent severity ranking.

## Historical inconsistencies left in place

The EC2 offline preparation report says that no live measurement exists. The later EXP-EC2-A run exists and is cited from its own evidence directory. The preparation sentence was not edited. The VPC live summary mentions fifteen repeated assessments, while the live comparison file contains three. The offline fixtures account for the remaining design states. No historical file was changed to make those texts agree. The ethics approval document is absent, so the proposal checkbox and the later protocol sentence are both reported and neither is upgraded into a missing form. The IAM publication hash list no longer matches sixteen interface files, including the risk-engine module. The dataset, models and held-out tables in that list still match, and the later 109-file manifest matches the current risk-engine file. The lists were not edited to hide the difference.
"""
    limitations = """# Research limitations of the combined evaluation

1. The ethics application file is not in the repository. The proposal checkbox records submission under review and does not record an ethics identifier. A later protocol sentence says the application is authorised and low risk, without the source file. No approval date or identifier is invented here.

2. The IAM machine-learning evaluation uses a synthetic 1,000-profile dataset. It is not a live AWS account and it is not evidence for IAM-001, IAM-002 or IAM-003.

3. IAM configuration rules are implemented and covered by regression tests. No live IAM user inventory was experimentally evaluated.

4. S3 live evidence is three versioning states of one bucket. Nine assessments are repeated observations. S3-001 and S3-002 have no live positive case.

5. VPC and EC2 live evidence are secure baselines. Precision, recall, F1 and the false-negative rate are undefined. Non-compliant network and instance cases were not created in the live account.

6. CloudTrail live evidence is one empty inventory. Specificity and the false-positive rate are undefined. No trail was created or modified. Absence of trails is not absence of event history. Event selectors, log objects and digest files were not inspected. The manual CLI and the detector shared an identity and an API.

7. Offline fixture agreement does not generalise. Excluded non-binary rows are not converted into true negatives. EXP-EC2-A names both a fixture and a live run; those records are different resources and stay unpooled.

8. Live durations are single observations of different API workloads, apart from the three repeated S3 reads. They do not rank the services and they do not support a significance claim. Local inference time, local rule-evaluation time and live API time are different measurements.

9. The notebook heuristic and the multi-service heuristic are research proposals. They were not fitted to incidents and they are not externally validated. Scores are not compared as if the scales had been calibrated together. No finding is presented as a demonstrated exploit.

10. The original proposal expected intentionally misconfigured IAM, S3, EC2, network and logging resources in one controlled environment. The live environment does not contain that full set. Dashboard integration of the five domains was not performed. Passing regression tests are not detection accuracy.

11. `research_results/final_evaluation/protected_file_hashes.csv` records 51 paths from the IAM publication. Sixteen of those paths, all interface or helper files including `src/risk_engine.py`, no longer have the recorded bytes. The dataset, notebook, four model files and held-out result tables in that same manifest still match. The later 109-file manifest matches the current risk-engine file. Neither manifest was rewritten. The scoring weights used in this evaluation are the weights in the current file, which the later manifest locks.
"""
    guide = """# Reproducibility guide for the combined evaluation

Regeneration reads saved files only. It does not call AWS, does not load the saved models for retraining, does not rerun the detection-time benchmark, and does not modify the Streamlit application.

From the repository root:

```text
python research_results/combined_evaluation/generate_combined_evaluation.py
```

The script checks the IAM, S3, VPC, EC2 and CloudTrail protected manifests, the six original CloudTrail live files, and the live approval flags. It writes `pre_consolidation_sha256.csv` from those inputs before writing the narrative and figures. After writing, it checks that the same input hashes still match. `combined_evaluation_sha256.csv` then lists the generated files.

The regression suite is:

```text
python -m pytest -q
```

A pass count from that command is a software check. It is not a detection rate and it is not added to any confusion matrix.

Historical results that this script must leave byte-for-byte unchanged include the IAM notebook, dataset, model files, `src/risk_engine.py`, the final IAM evaluation tables, the detection-time tables, and every live evidence directory. Service-specific final evaluations are inputs. The supervisor package under the documentation package tools is not an output of this script.

`operator_approved` and, where the scope defines it, `live_execution_authorised` remain false. A later live read would be a new observation and would need a new authorisation.
"""
    dashboard = """# Dashboard integration plan

This plan describes a later change to the existing Streamlit application. The application is not modified by the combined evaluation. No real-time security event is invented, and no page should present a saved experiment as a live monitor.

## Current application

`app.py` navigates eight pages: Security Overview, Model Evaluation, Model Comparison, IAM Scanner, Risk Prioritisation, Policy Explorer, Explainable AI and Methodology. Those pages read the synthetic IAM study, the saved model scores and the notebook heuristic. They do not read the S3, VPC, EC2 or CloudTrail evidence directories.

## Proposed presentation

A later integration can add a research-evidence area with the following sections. Each section should name its evidence class in the page title.

1. IAM machine-learning evaluation. Keep the current held-out tables, the selection rule and the statement that Gradient Boosting has the highest observed held-out F1 while Random Forest remains the selected model. Do not recompute the choice from the held-out set.

2. Five AWS domains. Add a catalogue page for IAM, S3, VPC, EC2 and CloudTrail. For each rule, show whether it is implemented, whether a live run exists, and whether an offline cohort exists. IAM-001, IAM-002 and IAM-003 should be marked implemented and not live-evaluated.

3. Multi-service rule catalogue. Read the generated catalogue text. Show the finding class, the remediation already stored with the rule, and the limitation already stored with the rule.

4. Preserved live evidence. Show the saved S3, VPC, EC2 and CloudTrail counts, including the word undefined where a rate has no denominator. Label S3 as repeated observations of one bucket. Do not display a pooled accuracy.

5. Offline results. Show VPC, EC2 and CloudTrail fixture counts in separate tables. State that S3 has no separate offline cohort. Do not add fixture true positives to live true positives.

6. Detection time. Show the saved live end-to-end values and the local IAM inference means in separate charts, with the workload named on each bar. Do not sort the live bars into a ranking.

7. Risk and remediation. Show the notebook weights and the multi-service weights on separate pages or in clearly titled panels. Include the caps and the sentence that the scales are not calibrated to each other. Remediation text should be the text already stored for the factor or the rule.

8. Methodology and limitations. Link the objective traceability table, the missing ethics file, the shared CloudTrail identity, and the decision not to claim statistical significance.

## Boundary

Saved experimental evidence is a historical record of a named run. A live monitoring view would require a new authorised collection, a visible timestamp, and an explicit statement that the view is not the dissertation experiment. Until that collection exists, the interface should not show a moving alert feed, a current account risk score, or a count of events. The existing approval flags stay false unless a later, separate authorisation changes them.
"""
    return {
        "COMBINED_MULTISERVICE_EVALUATION.md": evaluation,
        "RESEARCH_OBJECTIVE_TRACEABILITY.md": traceability,
        "COMBINED_CRITICAL_ANALYSIS.md": critical,
        "COMBINED_RESEARCH_LIMITATIONS.md": limitations,
        "COMBINED_REPRODUCIBILITY_GUIDE.md": guide,
        "DASHBOARD_INTEGRATION_PLAN.md": dashboard,
    }


def traceability_rows() -> list[dict[str, str]]:
    details = {
        "OBJ-1": (
            "Fifteen rules in the AWS catalogue identify selected configuration conditions.",
            "Live S3 versioning failures and the live empty CloudTrail inventory. Offline positive cases for VPC, EC2 and CloudTrail. No live positive IAM, VPC or EC2 case.",
            "Live coverage is narrow. IAM rules have no live evaluation. Positive network and instance cases are fixtures.",
            "Combined evaluation, live metrics, rule coverage",
        ),
        "OBJ-2": (
            "Rule modules for IAM, S3, VPC, EC2 and CloudTrail, with regression tests.",
            "Live agreement on the assessed binary rows. Offline agreement on VPC, EC2 and CloudTrail fixtures.",
            "IAM-001, IAM-002 and IAM-003 are implemented and not live-evaluated. The machine-learning study is a different detector.",
            "Combined evaluation, service reports, tests",
        ),
        "OBJ-3": (
            "Notebook heuristic and multi-service heuristic, with documented components, caps and remediation text.",
            "Held-out band counts and Precision@K for the notebook heuristic. Representative multi-service scores on saved findings.",
            "The scales are not calibrated together. No external severity validation and no demonstrated exploitability.",
            "Risk comparison and risk figure",
        ),
        "OBJ-4": (
            "Held-out metrics, confusion counts, detection-time files and service experiments.",
            "Defined rates are reported with denominators. Undefined live rates stay undefined.",
            "Samples are small or repeated. No pooled effectiveness estimate and no significance claim.",
            "Combined evaluation, critical analysis, limitations",
        ),
    }
    rows = []
    for identifier, kind, wording, status in OBJECTIVES:
        implementation, evidence, limit, section = details[identifier]
        rows.append(
            {
                "identifier": identifier,
                "source": "7005SCN_CW1 proposal one.docx",
                "source_section": kind,
                "original_wording": wording,
                "implemented_functionality": implementation,
                "supporting_evidence": evidence,
                "achievement_status": status,
                "remaining_limitations": limit,
                "report_section": section,
            }
        )
    return rows


def assert_language() -> None:
    pattern = re.compile(r"\b(I|me|we|my|our|us)\b")
    for name in documents(0):
        text = (OUT / name).read_text(encoding="utf-8")
        found = sorted(set(pattern.findall(text)))
        require(not found, f"{name} contains a first-person form: {found}")
        require("100%" not in text, f"{name} contains an unqualified percentage token.")
    evaluation = (OUT / "COMBINED_MULTISERVICE_EVALUATION.md").read_text(encoding="utf-8")
    require(evaluation.count("Figure. ") == len(FIGURE_STEMS), "Figure captions do not match the figure set.")
    require("undefined" in evaluation, "Undefined metrics are missing from the evaluation.")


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
    styles.add(ParagraphStyle(name="BodyJust", fontName="DejaVu", fontSize=8.5, leading=11.4, alignment=TA_JUSTIFY, textColor=colors.HexColor(NAVY), spaceAfter=7))
    styles.add(ParagraphStyle(name="H1x", fontName="DejaVuBold", fontSize=14, leading=18, textColor=colors.HexColor(NAVY), spaceAfter=8))
    styles.add(ParagraphStyle(name="H2x", fontName="DejaVuBold", fontSize=11, leading=14, textColor=colors.HexColor(NAVY), spaceBefore=8, spaceAfter=5))
    styles.add(ParagraphStyle(name="Caption", fontName="DejaVu", fontSize=7.5, leading=9.6, textColor=colors.HexColor(SLATE), spaceBefore=2, spaceAfter=8))
    styles.add(ParagraphStyle(name="Cell", fontName="DejaVu", fontSize=6.2, leading=8.0, textColor=colors.HexColor(NAVY)))
    styles.add(ParagraphStyle(name="HeadCell", fontName="DejaVuBold", fontSize=6.2, leading=8.0, textColor=colors.white))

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
            table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(NAVY)),
                ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor(PAPER)),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor(SAND)),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 2),
                ("RIGHTPADDING", (0, 0), (-1, -1), 2),
                ("TOPPADDING", (0, 0), (-1, -1), 2),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ]))
            story.append(table)
            story.append(Spacer(1, 6))
            continue
        elif line.startswith("Figure. "):
            image_path = FIGURES / f"{FIGURE_STEMS[figure_index]}.png"
            figure_index += 1
            with PILImage.open(image_path) as image:
                width, height = image.size
            display_w = 16.2 * cm
            display_h = display_w * height / width
            if display_h > 12.5 * cm:
                display_h = 12.5 * cm
                display_w = display_h * width / height
            story.append(Image(str(image_path), width=display_w, height=display_h))
            story.append(Paragraph(escape(line[8:]), styles["Caption"]))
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
        canvas.drawString(1.6 * cm, 1.0 * cm, "Combined evaluation. Evidence classes are not pooled.")
        canvas.drawRightString(A4[0] - 1.6 * cm, 1.0 * cm, str(doc.page))
        canvas.restoreState()

    document = SimpleDocTemplate(
        str(OUT / "COMBINED_MULTISERVICE_EVALUATION.pdf"),
        pagesize=A4,
        leftMargin=1.6 * cm,
        rightMargin=1.6 * cm,
        topMargin=1.5 * cm,
        bottomMargin=1.5 * cm,
        title="Combined multi-service experimental evaluation",
    )
    document.build(story, onFirstPage=footer, onLaterPages=footer)


def inventory_rows() -> list[dict[str, str]]:
    rows = []

    def add(kind: str, path: Path, note: str) -> None:
        file_hash, size = digest(path)
        rows.append({"evidence_class": kind, "relative_path": path.relative_to(ROOT).as_posix(), "sha256": file_hash, "bytes": str(size), "note": note})

    add("proposal", ROOT / "7005SCN_CW1 proposal one.docx", "CW1 proposal. Ethics checkbox records submission under review. No ethics file is stored beside it.")
    add("iam_dataset", ROOT / "02_iam_dataset.csv", "Synthetic IAM profiles. Not a live account.")
    add("iam_notebook", ROOT / "01_IAM_Data_Exploration.ipynb", "Original notebook. Not rerun.")
    add("iam_model", ROOT / "models" / "random_forest.joblib", "Selected model file. Not retrained.")
    add("iam_results", ROOT / "research_results" / "final_evaluation" / "model_performance_comparison.csv", "Held-out metrics.")
    add("iam_risk_engine", ROOT / "src" / "risk_engine.py", "Notebook heuristic. Not modified.")
    add("multiservice_risk", ROOT / "src" / "aws_security" / "risk_prioritisation.py", "Multi-service heuristic. Not modified.")
    add("s3_evaluation", CONTROLLED / "final_evaluation" / "evaluation_facts.json", "S3 evaluation facts.")
    add("vpc_evaluation", CONTROLLED / "vpc_final_evaluation" / "evaluation_facts.json", "VPC evaluation facts.")
    add("ec2_evaluation", CONTROLLED / "ec2_final_evaluation" / "evaluation_facts.json", "EC2 evaluation facts.")
    add("cloudtrail_evaluation", CONTROLLED / "cloudtrail_final_evaluation" / "evaluation_facts.json", "CloudTrail evaluation facts.")
    add("cloudtrail_live", CONTROLLED / "cloudtrail_runs" / "EXP-CT-LIVE" / "20261210T034819Z" / "execution_summary.json", "Original live summary. One of six preserved files.")
    add("dashboard", ROOT / "app.py", "Current Streamlit entry point. Not modified by this evaluation.")
    return rows


def count_tests() -> int:
    return sum(path.read_text(encoding="utf-8").count("\n    def test_") + path.read_text(encoding="utf-8").count("\ndef test_") for path in (ROOT / "tests").rglob("test_*.py"))


def write_completed_hashes() -> None:
    rows = []
    for path in sorted(OUT.rglob("*")):
        if path.is_file() and path != COMPLETED:
            file_hash, size = digest(path)
            rows.append({"relative_path": path.relative_to(ROOT).as_posix(), "sha256": file_hash, "bytes": str(size)})
    write_csv(COMPLETED, ["relative_path", "sha256", "bytes"], rows)


def main() -> None:
    stray = OUT / "_proposal_extract.txt"
    if stray.exists():
        stray.unlink()
    OUT.mkdir(parents=True, exist_ok=True)
    flag_rows = flags_are_false()
    protected = []
    mismatches = []
    publication_mismatches = []
    stale_publication_paths = {
        ".streamlit/config.toml",
        "README.md",
        "assets/styles.css",
        "src/charts.py",
        "src/data_loader.py",
        "src/explanations.py",
        "src/risk_engine.py",
        "src/ui.py",
        "views/explainable_ai.py",
        "views/iam_scanner.py",
        "views/methodology.py",
        "views/model_comparison.py",
        "views/model_evaluation.py",
        "views/overview.py",
        "views/policy_explorer.py",
        "views/risk_prioritisation.py",
    }
    for path, expected in (
        (HASH_MANIFEST, 109),
        (S3_MANIFEST, 61),
        (VPC_A_MANIFEST, 7),
        (VPC_MANIFEST, 65),
        (EC2_INTEGRITY, 330),
        (EC2_COMPLETED, 31),
        (CT_COMPLETED, None),
        (CT_LIVE_BEFORE, 6),
        (IAM_PROTECTED, 51),
    ):
        matched, failed = check_manifest(path, expected)
        if path == IAM_PROTECTED:
            unexpected = [row for row in failed if row["relative_path"] not in stale_publication_paths]
            require(not unexpected, f"A research result no longer matches the IAM publication manifest: {unexpected[:1]}")
            require({row["relative_path"] for row in failed} == stale_publication_paths, "The stale IAM publication set changed.")
        else:
            require(not failed, f"{path.name} has {len(failed)} unmatched rows, including {failed[0]['relative_path'] if failed else ''}")
        protected.extend(matched)
        if path == IAM_PROTECTED:
            publication_mismatches.extend(failed)
        else:
            mismatches.extend(failed)
    for path in (ORG_BEFORE, ORG_AFTER):
        matched, failed = check_manifest(path, None)
        protected.extend(matched)
        mismatches.extend(failed)
    snapshot = []
    seen = set()
    for row in protected:
        if row["status"] == "matched" and row["relative_path"] not in seen:
            seen.add(row["relative_path"])
            snapshot.append({"relative_path": row["relative_path"], "sha256": row["sha256"], "bytes": row["bytes"]})
    write_csv(PRE_CONSOLIDATION, ["relative_path", "sha256", "bytes"], snapshot)
    facts = load_facts()
    vpc_parts = [
        Decimal(str(facts["vpc"]["authentication_ms"])),
        Decimal(str(facts["vpc"]["configuration_collection_ms"])),
        Decimal(str(facts["vpc"]["isolation_verification_ms"])),
        Decimal(str(facts["vpc"]["rule_evaluation_ms"])),
        Decimal(str(facts["vpc"]["risk_scoring_ms"])),
    ]
    require(Decimal(str(facts["vpc"]["end_to_end_ms"])) - sum(vpc_parts) == Decimal("45.327"), "VPC residual differs.")
    ec2_parts = [Decimal(str(facts["ec2"][key])) for key in ("authentication_ms", "collection_ms", "verification_ms", "evaluation_ms", "scoring_ms")]
    require(Decimal(str(facts["ec2"]["end_to_end_ms"])) - sum(ec2_parts) == Decimal("49.685"), "EC2 residual differs.")
    ct_parts = [Decimal(str(facts["ct"][key])) for key in ("authentication_ms", "collection_ms", "verification_ms", "evaluation_ms", "scoring_ms")]
    require(Decimal("774.088") - sum(ct_parts) == Decimal("4.997"), "CloudTrail residual differs.")
    plt.rcParams.update({"font.family": "DejaVu Sans", "axes.unicode_minus": False, "figure.facecolor": "white"})
    figure_architecture()
    figure_methodology()
    figure_coverage_rules()
    figure_heldout(facts["performance"])
    figure_cv(facts["performance"], facts["cv"])
    figure_errors(facts["performance"])
    figure_live_outcomes()
    figure_offline()
    figure_assessment_coverage()
    figure_live_time()
    figure_stages()
    figure_risk(facts["band_counts"])
    tables = build_tables(facts)
    write_csv(OUT / "IAM_MODEL_COMPARISON.csv", list(tables["iam"][0].keys()), tables["iam"])
    write_csv(OUT / "LIVE_AWS_SERVICE_METRICS.csv", list(tables["live"][0].keys()), tables["live"])
    write_csv(OUT / "OFFLINE_RULE_EVALUATION_METRICS.csv", list(tables["offline"][0].keys()), tables["offline"])
    write_csv(OUT / "SERVICE_RULE_COVERAGE.csv", list(tables["coverage"][0].keys()), tables["coverage"])
    write_csv(OUT / "DETECTION_TIME_COMPARISON.csv", list(tables["time"][0].keys()), tables["time"])
    write_csv(OUT / "RISK_PRIORITISATION_COMPARISON.csv", list(tables["risk"][0].keys()), tables["risk"])
    write_csv(OUT / "EXPERIMENTAL_EVIDENCE_INVENTORY.csv", ["evidence_class", "relative_path", "sha256", "bytes", "note"], inventory_rows())
    write_csv(OUT / "PROTECTED_RESEARCH_VERIFICATION.csv", ["manifest", "relative_path", "sha256", "bytes", "status"], protected + publication_mismatches + mismatches)
    write_csv(OUT / "RESEARCH_OBJECTIVE_TRACEABILITY.csv", ["identifier", "source", "source_section", "original_wording", "implemented_functionality", "supporting_evidence", "achievement_status", "remaining_limitations", "report_section"], traceability_rows())
    test_count = count_tests()
    facts_out = {
        "aws_calls_made_by_this_script": 0,
        "models_retrained": False,
        "historical_files_modified": False,
        "dashboard_modified": False,
        "approval_flags_false": flag_rows,
        "pooled_aws_accuracy": None,
        "selected_model": "Random Forest",
        "selection_basis": "training cross-validation F1",
        "highest_held_out_f1_model": "Gradient Boosting",
        "dataset_rows": 1000,
        "training_rows": 800,
        "held_out_rows": 200,
        "held_out_compliant": 140,
        "held_out_misconfigured": 60,
        "iam_publication_hash_mismatches": len(publication_mismatches),
        "organisation_manifest_mismatches": len(mismatches),
        "protected_rows_matched": len(protected),
        "regression_test_functions_collected_by_source_scan": test_count,
        "regression_tests_are_detection_accuracy": False,
        "ethics_file_located": False,
    }
    (OUT / "combined_evaluation_facts.json").write_text(json.dumps(facts_out, indent=2) + "\n", encoding="utf-8")
    written = documents(test_count)
    for name, text in written.items():
        (OUT / name).write_text(text, encoding="utf-8")
    assert_language()
    write_pdf(written["COMBINED_MULTISERVICE_EVALUATION.md"])
    for row in snapshot:
        file_hash, size = digest(ROOT / row["relative_path"])
        require(file_hash == row["sha256"] and size == int(row["bytes"]), row["relative_path"])
    flags_are_false()
    write_completed_hashes()
    print(f"protected_matched={len(protected)} publication_mismatches={len(publication_mismatches)} organisation_mismatches={len(mismatches)} tests_scanned={test_count}")
    print("Inputs unchanged. Approval flags false. No AWS call.")


if __name__ == "__main__":
    main()
