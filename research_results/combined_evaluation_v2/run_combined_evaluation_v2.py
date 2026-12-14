"""Build Combined Evaluation V2 from preserved research files.

The script does not call AWS, does not retrain models, and does not write
into research_results/combined_evaluation/.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import Counter
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

import joblib
import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from PIL import Image as PILImage

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "research_results" / "combined_evaluation_v2"
V1 = ROOT / "research_results" / "combined_evaluation"
CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
FIGURES = OUT / "figures"
NAVY = "#1B3A4B"
TEAL = "#1F6F6A"
GOLD = "#B0893E"
SLATE = "#5C6B73"
SAND = "#E7DFD2"
RED = "#8C3A3A"
BLUE = "#3D5A80"

LIVE_SHA = "1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2"
QUESTION = "How effectively can an automated framework detect and prioritise security misconfigurations in AWS cloud environments?"
OBJECTIVES = [
    ("OBJ-1", "Identify selected AWS security misconfigurations."),
    ("OBJ-2", "Develop an automated rule-based detection framework."),
    ("OBJ-3", "Prioritise findings using contextual security factors."),
    ("OBJ-4", "Evaluate detection performance and risk-prioritisation effectiveness."),
]


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def ratio(numer: int, denom: int) -> str:
    if denom == 0:
        return "undefined"
    value = (Decimal(numer) / Decimal(denom)).quantize(Decimal("0.001"), rounding=ROUND_HALF_UP)
    return f"{format(value, 'f')} ({numer}/{denom})"


def f1_score(true_positives: int, false_positives: int, false_negatives: int) -> str:
    if true_positives + false_positives == 0 or true_positives + false_negatives == 0:
        return "undefined"
    precision = Decimal(true_positives) / Decimal(true_positives + false_positives)
    recall = Decimal(true_positives) / Decimal(true_positives + false_negatives)
    value = (2 * precision * recall / (precision + recall)).quantize(Decimal("0.001"), rounding=ROUND_HALF_UP)
    return format(value, "f")


def coverage_percent(binary: int, assessments: int) -> str:
    if assessments == 0:
        return "undefined"
    value = (Decimal(binary) / Decimal(assessments) * Decimal(100)).quantize(Decimal("0.0001"), rounding=ROUND_HALF_UP)
    return format(value, "f")


def live_metric_row(service: str, assessments: int, true_positives: int, true_negatives: int, false_positives: int, false_negatives: int, samples: str) -> dict[str, str]:
    binary = true_positives + true_negatives + false_positives + false_negatives
    return {
        "service": service,
        "assessments": assessments,
        "binary": binary,
        "excluded": assessments - binary,
        "tp": true_positives,
        "tn": true_negatives,
        "fp": false_positives,
        "fn": false_negatives,
        "accuracy": ratio(true_positives + true_negatives, binary),
        "precision": ratio(true_positives, true_positives + false_positives),
        "recall": ratio(true_positives, true_positives + false_negatives),
        "f1": f1_score(true_positives, false_positives, false_negatives),
        "specificity": ratio(true_negatives, true_negatives + false_positives),
        "false_positive_rate": ratio(false_positives, true_negatives + false_positives),
        "false_negative_rate": ratio(false_negatives, true_positives + false_negatives),
        "coverage_percent": coverage_percent(binary, assessments),
        "independent_samples": samples,
    }


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, fields: list[str], rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def manifest_targets(name: str, path: Path, row: dict[str, str]) -> Path:
    rel = row.get("relative_path") or row.get("file_name") or ""
    if name == "iam_final":
        return path.parent / rel
    if name == "iam_evidence":
        return ROOT / "evidence" / "IAM" / rel
    candidate = ROOT / rel
    if candidate.exists():
        return candidate
    return path.parent / rel


def verify_manifest(name: str, path: Path) -> list[dict[str, str]]:
    rows = read_csv(path)
    recorded = []
    for row in rows:
        target = manifest_targets(name, path, row)
        data = target.read_bytes()
        if sha256(data) != row["sha256"] or len(data) != int(row["bytes"]):
            raise SystemExit(f"Protected discrepancy in {name}: {target}")
        recorded.append({"source_manifest": name, "path": str(target.relative_to(ROOT)).replace("\\", "/"), "sha256": row["sha256"], "bytes": row["bytes"]})
    return recorded


def verify_all() -> list[dict[str, str]]:
    manifests = {
        "combined_v1": V1 / "combined_evaluation_sha256.csv",
        "iam_final": CONTROLLED / "iam_final_evaluation" / "iam_completed_evaluation_hashes.csv",
        "pre_experiment": ROOT / "backups" / "iam_rule_preparation_20261210T054301Z" / "pre_experiment_sha256.csv",
        "approved_interface": ROOT / "research_results" / "dashboard_integration" / "approved_post_integration_interface_manifest.csv",
        "s3": CONTROLLED / "s3_completed_research_hashes.csv",
        "vpc": CONTROLLED / "vpc_completed_evaluation_hashes.csv",
        "ec2": CONTROLLED / "ec2_completed_evaluation_hashes.csv",
        "cloudtrail": CONTROLLED / "cloudtrail_completed_evaluation_hashes.csv",
        "iam_evidence": CONTROLLED / "iam_preparation" / "original_evidence_sha256.csv",
    }
    if len(read_csv(manifests["combined_v1"])) != 43:
        raise SystemExit("The historical combined manifest is not 43 files.")
    if len(read_csv(manifests["iam_evidence"])) != 11:
        raise SystemExit("The IAM evidence manifest is not 11 files.")
    recorded = []
    for name, path in manifests.items():
        recorded.extend(verify_manifest(name, path))
        data = path.read_bytes()
        recorded.append({"source_manifest": "manifest_file", "path": str(path.relative_to(ROOT)).replace("\\", "/"), "sha256": sha256(data), "bytes": str(len(data))})
    live = (CONTROLLED / "iam_runs" / "iam_live_result.json").read_bytes()
    if len(live) != 5447 or sha256(live) != LIVE_SHA:
        raise SystemExit("The IAM live result hash does not match.")
    features = list(joblib.load(ROOT / "models" / "feature_columns.joblib"))
    labels = Counter(row["label"] for row in read_csv(ROOT / "02_iam_dataset.csv"))
    if len(features) != 21 or labels != Counter({"0": 700, "1": 300}):
        raise SystemExit("The IAM dataset or feature list does not match the preserved study.")
    for path in CONTROLLED.glob("*scope*.json"):
        if "historical" in path.parts or "iam_preparation" in path.parts:
            continue
        document = json.loads(path.read_text(encoding="utf-8"))
        for flag in ("operator_approved", "live_execution_authorised"):
            if flag in document and document[flag] is not False:
                raise SystemExit(f"{path.name} has {flag} set.")
    return recorded


def load_sources() -> dict:
    iam_live = json.loads((CONTROLLED / "iam_runs" / "iam_live_result.json").read_text(encoding="utf-8"))
    matrix = iam_live["comparison"]["confusion_matrix"]
    coverage = iam_live["comparison"]["assessment_coverage"]
    if [matrix["true_positive"], matrix["true_negative"], matrix["false_positive"], matrix["false_negative"]] != [0, 2, 0, 0]:
        raise SystemExit("IAM live counts differ from the preserved result.")
    if coverage != {"assessments": 3, "binary": 2, "excluded": 1}:
        raise SystemExit("IAM live coverage differs from the preserved result.")
    if matrix["precision"] != "undefined" or matrix["recall"] != "undefined" or matrix["f1"] != "undefined":
        raise SystemExit("IAM live positive-class rates are not undefined.")
    iam_offline = read_csv(CONTROLLED / "iam_preparation" / "iam_assessment_coverage.csv")[0]
    if [iam_offline[key] for key in ("assessments", "binary_included", "excluded", "true_positives", "true_negatives", "false_positives", "false_negatives")] != ["58", "30", "28", "10", "20", "0", "0"]:
        raise SystemExit("IAM offline coverage differs from the preserved table.")
    exclusions = {row["exclusion_reason"].split(" is ")[0]: row["count"] for row in read_csv(CONTROLLED / "iam_preparation" / "iam_exclusion_reasons.csv")}
    if exclusions != {"ERROR": "10", "NOT_APPLICABLE": "9", "UNKNOWN": "9"}:
        raise SystemExit("IAM exclusion counts differ from the preserved table.")
    models = read_csv(V1 / "IAM_MODEL_COMPARISON.csv")
    selected = [row["model"] for row in models if row["selected_on_training_cv_f1"] == "yes"]
    highest = [row["model"] for row in models if row["highest_observed_held_out_f1"] == "yes"]
    if selected != ["Random Forest"] or highest != ["Gradient Boosting"]:
        raise SystemExit("Model selection evidence differs from the preserved comparison.")
    timings = read_csv(V1 / "DETECTION_TIME_COMPARISON.csv")
    expected_ends = {
        "EXP-S3-A": "1528.840",
        "EXP-S3-B": "1473.575",
        "EXP-S3-C": "2909.882",
        "EXP-VPC-A": "1012.274",
        "EXP-EC2-A": "1633.586",
        "EXP-CT-LIVE": "774.088",
    }
    found = {row["experiment"]: row["end_to_end_or_mean_ms"] for row in timings}
    for key, value in expected_ends.items():
        if found.get(key) != value:
            raise SystemExit(f"{key} end-to-end time differs from the preserved timing table.")
    iam_stages = {row["stage"]: row["duration_ms"] for row in read_csv(CONTROLLED / "iam_final_evaluation" / "iam_live_stage_timings.csv")}
    if iam_stages.get("end_to_end") != "2226.777" or iam_stages.get("unallocated_overhead") != "9.904":
        raise SystemExit("IAM live timing differs from the preserved stage table.")
    return {
        "models": models,
        "timings": timings,
        "iam_stages": iam_stages,
        "iam_apis": read_csv(CONTROLLED / "iam_final_evaluation" / "iam_live_api_performance.csv"),
        "risk": read_csv(V1 / "RISK_PRIORITISATION_COMPARISON.csv"),
        "iam_risk": read_csv(CONTROLLED / "iam_preparation" / "iam_risk_findings.csv"),
        "live_v1": read_csv(V1 / "LIVE_AWS_SERVICE_METRICS.csv"),
        "offline_v1": read_csv(V1 / "OFFLINE_RULE_EVALUATION_METRICS.csv"),
        "iam_per_rule": read_csv(CONTROLLED / "iam_preparation" / "iam_per_rule_metrics.csv"),
        "ec2_risk": read_csv(CONTROLLED / "ec2_final_evaluation" / "risk_prioritisation_results.csv"),
        "vpc_rules": read_csv(CONTROLLED / "vpc_final_evaluation" / "per_rule_metrics.csv"),
        "ec2_rules": read_csv(CONTROLLED / "ec2_final_evaluation" / "per_rule_metrics.csv"),
        "ct_rules": read_csv(CONTROLLED / "cloudtrail_final_evaluation" / "per_rule_metrics.csv"),
        "s3_rules": read_csv(CONTROLLED / "final_evaluation" / "per_rule_metrics.csv"),
    }


def apply_style() -> None:
    plt.rcParams.update({
        "svg.hashsalt": "combined-evaluation-v2",
        "font.family": "DejaVu Sans",
        "font.size": 10,
        "axes.titlesize": 12,
        "axes.labelsize": 10,
        "figure.facecolor": "white",
        "savefig.facecolor": "white",
        "axes.edgecolor": NAVY,
        "axes.labelcolor": NAVY,
        "xtick.color": NAVY,
        "ytick.color": NAVY,
        "text.color": NAVY,
        "axes.titlecolor": NAVY,
    })


def save_figure(fig: plt.Figure, stem: str) -> None:
    FIGURES.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES / f"{stem}.png", dpi=160, bbox_inches="tight", pad_inches=0.28)
    fig.savefig(
        FIGURES / f"{stem}.svg",
        bbox_inches="tight",
        pad_inches=0.28,
        metadata={"Date": "2026-12-10T00:00:00", "Creator": "Combined evaluation v2"},
    )
    plt.close(fig)


def box(ax, xy, text, colour) -> None:
    patch = FancyBboxPatch(xy, 2.5, 0.72, boxstyle="round,pad=0.04,rounding_size=0.08", facecolor=colour, edgecolor=NAVY, linewidth=0.8)
    ax.add_patch(patch)
    ax.text(xy[0] + 1.25, xy[1] + 0.36, text, ha="center", va="center", fontsize=7.4, color="white" if colour == NAVY else NAVY)


def arrow(ax, start, end) -> None:
    ax.add_patch(FancyArrowPatch(start, end, arrowstyle="-|>", mutation_scale=8, color=SLATE, linewidth=0.8))


def draw_methodology() -> None:
    fig, ax = plt.subplots(figsize=(10.2, 7.2))
    ax.set_xlim(0, 12)
    ax.set_ylim(0, 9)
    ax.axis("off")
    ax.set_title("Research process. Metrics are reported by branch and are not pooled.", pad=8)
    box(ax, (4.6, 8.0), "Objectives and authorised scope", SAND)
    box(ax, (0.4, 6.6), "IAM dataset provenance", NAVY)
    box(ax, (0.4, 5.5), "Feature preparation", NAVY)
    box(ax, (0.4, 4.4), "Training cross-validation", NAVY)
    box(ax, (0.4, 3.3), "Held-out ML evaluation", NAVY)
    box(ax, (0.4, 2.2), "Notebook risk heuristic", NAVY)
    box(ax, (7.0, 6.6), "Multi-service rule catalogue", TEAL)
    box(ax, (7.0, 5.5), "Offline controlled fixtures", TEAL)
    box(ax, (7.0, 4.4), "Authorised AWS collection", TEAL)
    box(ax, (7.0, 3.3), "Pre-registered ground truth", TEAL)
    box(ax, (7.0, 2.2), "Rule detection and heuristic", TEAL)
    box(ax, (3.7, 0.7), "Separate reporting. No pooled accuracy.", GOLD)
    for y1, y2 in ((6.6, 5.5), (5.5, 4.4), (4.4, 3.3), (3.3, 2.2)):
        arrow(ax, (1.65, y1), (1.65, y2 + 0.72))
        arrow(ax, (8.25, y1), (8.25, y2 + 0.72))
    arrow(ax, (5.85, 8.0), (1.65, 7.32))
    arrow(ax, (5.85, 8.0), (8.25, 7.32))
    arrow(ax, (1.65, 2.2), (4.4, 1.42))
    arrow(ax, (8.25, 2.2), (6.2, 1.42))
    ax.text(0.4, 1.55, "No live AWS model inference.", fontsize=8, color=SLATE)
    save_figure(fig, "fig_v2_methodology")


def draw_models(models: list[dict[str, str]]) -> None:
    fig, ax = plt.subplots(figsize=(8.4, 4.8))
    names = [row["model"].replace("Feature-flag rule baseline", "Feature-flag baseline") for row in models]
    values = [float(row["held_out_f1"]) for row in models]
    colours = [GOLD if row["selected_on_training_cv_f1"] == "yes" else TEAL if row["highest_observed_held_out_f1"] == "yes" else NAVY for row in models]
    ax.bar(names, values, color=colours)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Held-out F1")
    ax.set_title("Held-out F1. Gold marks the training-CV selection.")
    ax.tick_params(axis="x", labelrotation=20)
    fig.text(0.02, 0.01, "Random Forest was selected on training CV mean F1 0.893. Gradient Boosting has the highest observed held-out F1, 0.911. The difference is not a significance test.", fontsize=8, color=SLATE)
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save_figure(fig, "fig_v2_ml_comparison")


def draw_ml_matrices(models: list[dict[str, str]]) -> None:
    classifiers = [row for row in models if row["model"] != "Feature-flag rule baseline"]
    fig, axes = plt.subplots(1, 4, figsize=(11.4, 3.8))
    for index, (ax, row) in enumerate(zip(axes, classifiers)):
        counts = [[int(row["true_positives"]), int(row["false_negatives"])], [int(row["false_positives"]), int(row["true_negatives"])]]
        for r in range(2):
            for c in range(2):
                ax.add_patch(plt.Rectangle((c - 0.5, r - 0.5), 1, 1, facecolor=SAND if not (r == 1 and c == 1) else "#D7E6DF", edgecolor=NAVY))
                ax.text(c, r, str(counts[r][c]), ha="center", va="center", fontsize=12)
        ax.set_xlim(-0.5, 1.5)
        ax.set_ylim(1.5, -0.5)
        ax.set_xticks([0, 1], ["FAIL", "PASS"], fontsize=8)
        ax.set_yticks([0, 1], ["FAIL", "PASS"], fontsize=8)
        ax.set_xlabel("Predicted", fontsize=8)
        ax.tick_params(length=0, pad=2)
        if index == 0:
            ax.set_ylabel("Expected", fontsize=8)
        ax.set_title(row["model"], fontsize=9, pad=6)
    fig.suptitle("Held-out confusion counts. Rows are the expected class and columns are the predicted class.", fontsize=11, color=NAVY)
    fig.tight_layout(rect=(0, 0, 1, 0.92))
    save_figure(fig, "fig_v2_ml_confusion")


def grouped(ax, labels, series, ylabel, title, note) -> None:
    import numpy as np
    x = np.arange(len(labels))
    width = 0.25
    colours = [NAVY, TEAL, GOLD]
    for index, (name, values) in enumerate(series):
        ax.bar(x + (index - 1) * width, values, width, label=name, color=colours[index])
    ax.set_xticks(x, labels, rotation=15)
    ax.set_ylabel(ylabel)
    ax.set_title(title)
    ax.legend(frameon=False, fontsize=8)
    fig = ax.figure
    fig.text(0.02, 0.01, note, fontsize=8, color=SLATE)
    fig.tight_layout(rect=(0, 0.08, 1, 1))


def draw_offline_counts() -> None:
    fig, ax = plt.subplots(figsize=(8.2, 4.6))
    grouped(
        ax,
        ["IAM", "VPC", "EC2", "CloudTrail"],
        [("Assessments", [58, 12, 82, 69]), ("Binary", [30, 12, 58, 39]), ("Excluded", [28, 0, 24, 30])],
        "Count",
        "Offline fixture assessment counts",
        "S3 has no separate offline cohort and is omitted rather than plotted as zero. Cohorts are not pooled.",
    )
    save_figure(fig, "fig_v2_offline_counts")


def draw_live_counts() -> None:
    fig, ax = plt.subplots(figsize=(8.2, 4.6))
    grouped(
        ax,
        ["IAM", "S3", "VPC", "EC2", "CloudTrail"],
        [("Assessments", [3, 9, 3, 3, 3]), ("Binary", [2, 9, 3, 3, 2]), ("Excluded", [1, 0, 0, 0, 1])],
        "Count",
        "Live assessment counts by saved execution",
        "S3 counts are three repeated states of one bucket. These executions are not seven independent draws from one population.",
    )
    save_figure(fig, "fig_v2_live_counts")


def draw_coverage(stem, labels, values, title, note, ylim) -> None:
    fig, ax = plt.subplots(figsize=(8.2, 4.6))
    ax.bar(labels, values, color=NAVY)
    ax.set_ylim(0, ylim)
    ax.set_ylabel("Binary coverage (%)")
    ax.set_title(title)
    for index, value in enumerate(values):
        label = f"{value:.4f}"
        if value >= 90:
            ax.text(index, value - 6, label, ha="center", va="top", fontsize=8, color="white")
        else:
            ax.text(index, value + 2.5, label, ha="center", fontsize=8, color=SLATE)
    fig.text(0.02, 0.01, note, fontsize=8, color=SLATE)
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save_figure(fig, stem)


def draw_durations(timings: list[dict[str, str]], iam_end: str) -> None:
    fig, ax = plt.subplots(figsize=(8.6, 4.8))
    rows = [row for row in timings if row["evidence_class"] == "live_aws"]
    labels = [row["workload"].replace(" versioning", "") for row in rows] + ["IAM named user"]
    values = [float(row["end_to_end_or_mean_ms"]) for row in rows] + [float(iam_end)]
    ax.bar(labels, values, color=TEAL)
    ax.set_ylabel("End-to-end duration (ms)")
    ax.set_title("Saved live durations. Workloads differ.")
    ax.tick_params(axis="x", labelrotation=25, labelsize=8)
    fig.text(0.02, 0.01, "A longer bar is not evidence that one AWS service is intrinsically slower. Authentication and collection dominate these observations.", fontsize=8, color=SLATE)
    fig.tight_layout(rect=(0, 0.12, 1, 1))
    save_figure(fig, "fig_v2_live_durations")


def draw_stages(timings: list[dict[str, str]], iam: dict[str, str]) -> None:
    fig, ax = plt.subplots(figsize=(9.0, 5.0))
    import numpy as np
    live = [row for row in timings if row["evidence_class"] == "live_aws"]
    labels = [row["experiment"] for row in live] + ["EXP-IAM-LIVE"]
    keys = ["authentication_ms", "collection_ms", "verification_ms", "rule_evaluation_ms", "risk_scoring_ms", "residual_ms"]
    iam_map = {
        "authentication_ms": iam["authentication"],
        "collection_ms": iam["collection"],
        "verification_ms": iam["configuration_verification"],
        "rule_evaluation_ms": iam["rule_evaluation"],
        "risk_scoring_ms": iam["risk_scoring"],
        "residual_ms": iam["unallocated_overhead"],
    }
    series = []
    for row in live:
        series.append([float(row[key]) if row[key] not in {"not recorded", "not applicable"} else None for key in keys])
    series.append([float(iam_map[key]) for key in keys])
    colours = [NAVY, TEAL, BLUE, GOLD, RED, SLATE]
    names = ["Authentication", "Collection", "Verification", "Rule evaluation", "Risk scoring", "Residual"]
    x = np.arange(len(labels))
    bottoms = [0.0] * len(labels)
    for index, name in enumerate(names):
        heights = []
        for values in series:
            heights.append(0.0 if values[index] is None else values[index])
        ax.bar(x, heights, bottom=bottoms, color=colours[index], label=name)
        bottoms = [bottoms[i] + heights[i] for i in range(len(labels))]
    ax.set_xticks(x, labels, rotation=20, fontsize=8)
    ax.set_ylabel("Recorded stage duration (ms)")
    ax.set_title("Stage breakdown where a duration was saved")
    ax.legend(frameon=False, fontsize=7, ncol=3)
    fig.text(0.02, 0.01, "S3 verification was not recorded, so it is omitted rather than drawn as zero. Rule evaluation and risk scoring are below 0.1 ms and are not visible at this scale. IAM authentication has no separate STS duration.", fontsize=7.5, color=SLATE)
    fig.tight_layout(rect=(0, 0.1, 1, 1))
    save_figure(fig, "fig_v2_live_stages")


def rule_score_catalogue(sources: dict) -> list[tuple[str, float]]:
    found = {}
    for row in sources["risk"]:
        if row["scale"] != "Multi-service heuristic" or row["item"] in {"components", "bands"}:
            continue
        found[row["item"].split(" ")[0]] = float(row["value"].split(" ")[0])
    ec2_002 = {row["priority_score"] for row in sources["ec2_risk"] if row["rule_id"] == "EC2-002" and row["priority_score"] not in {"", "not_scored"}}
    iam_scores = {(row["rule_id"], row["priority_score"]) for row in sources["iam_risk"]}
    if ec2_002 != {"30"} or iam_scores != {("IAM-001", "53"), ("IAM-002", "63"), ("IAM-003", "33")}:
        raise SystemExit("A saved rule score differs from the preserved risk tables.")
    if found.get("EC2-001") != 33 or found.get("VPC-003") != 83 or found.get("S3-003") != 18:
        raise SystemExit("A version-1 risk row differs from the expected saved score.")
    order = ["IAM-001", "IAM-002", "IAM-003", "S3-003", "VPC-001", "VPC-003", "EC2-001", "EC2-002", "EC2-003", "CT-001", "CT-002"]
    scores = {**found, "EC2-002": 30.0, "IAM-001": 53.0, "IAM-002": 63.0, "IAM-003": 33.0}
    return [(rule, scores[rule]) for rule in order]


def draw_rule_risk(sources: dict) -> None:
    catalogue = rule_score_catalogue(sources)
    fig, ax = plt.subplots(figsize=(8.6, 5.4))
    labels = [rule for rule, _ in catalogue]
    values = [score for _, score in catalogue]
    ax.barh(labels, values, color=TEAL)
    ax.invert_yaxis()
    ax.set_xlabel("Multi-service heuristic score")
    ax.set_xlim(0, 100)
    ax.set_title("Saved rule-based scores. Not the notebook scale.")
    fig.text(0.02, 0.01, "IAM live returned no FAIL and exported no risk-findings array. Those IAM bars are offline FAIL fixtures only.", fontsize=8, color=SLATE)
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save_figure(fig, "fig_v2_rule_risk")


def draw_notebook_risk() -> None:
    fig, ax = plt.subplots(figsize=(7.4, 4.4))
    labels = ["Low", "Medium", "High", "Critical"]
    values = [93, 81, 22, 4]
    ax.bar(labels, values, color=[TEAL, GOLD, RED, NAVY])
    ax.set_ylabel("Held-out profiles")
    ax.set_title("Notebook heuristic bands on 200 held-out profiles")
    fig.text(0.02, 0.01, "Bands are Low 0-19, Medium 20-39, High 40-69 and Critical 70-100. This scale is not the multi-service scale.", fontsize=8, color=SLATE)
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save_figure(fig, "fig_v2_notebook_risk")


def draw_objectives() -> None:
    fig, ax = plt.subplots(figsize=(8.8, 3.8))
    labels = ["OBJ-1  Identify", "OBJ-2  Rule framework", "OBJ-3  Prioritise", "OBJ-4  Evaluate"]
    ax.barh(labels, [1, 1, 1, 1], color=GOLD)
    ax.set_xlim(0, 1.85)
    ax.set_xticks([])
    ax.tick_params(axis="y", labelsize=9, pad=4)
    for index in range(4):
        ax.text(1.08, index, "Partially achieved", va="center", fontsize=10, color=NAVY)
    ax.set_title("Objective status after the IAM rule study")
    fig.text(0.02, 0.01, "Completion of five service evaluations does not by itself change a partial classification to full achievement.", fontsize=8, color=SLATE)
    fig.tight_layout(rect=(0, 0.1, 1, 1))
    save_figure(fig, "fig_v2_objectives")


def reports() -> dict[str, str]:
    evaluation = f"""# Combined evaluation, version 2

Title: Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments.

This version adds the completed IAM rule-based offline and live results to the preserved S3, VPC, EC2 and CloudTrail evidence and to the original IAM machine-learning study. Version 1 remains in `research_results/combined_evaluation/` and is not replaced.

Three categories stay separate.

| Category | Population | What a rate means |
| --- | --- | --- |
| A. IAM machine learning | 1,000 synthetic profiles; 200 held out | Held-out classification of generated profiles |
| B. Offline rule fixtures | Constructed configurations by service | Behaviour under specified configurations |
| C. Controlled live AWS reads | Named authorised resources | Agreement with pre-registered labels on those reads |

No accuracy, precision, recall or F1 score is pooled across A, B and C. Regression tests are not experimental observations.

## Research question

The approved proposal asks: {QUESTION}

The question is partially addressed. Defined rates exist for named samples. They do not estimate effectiveness for AWS in general.

## Machine-learning results

The shipped dataset has 1,000 synthetic profiles, 700 compliant and 300 misconfigured, with 21 model input features. The stratified split retains 800 training profiles and 200 held-out profiles, of which 140 are compliant and 60 are misconfigured. Four classifiers were compared with five-fold training cross-validation. Random Forest was selected because its training CV mean F1 was 0.893, the highest of the four. Gradient Boosting recorded the highest observed held-out F1, 0.911, against Random Forest at 0.881. Selection used only the pre-specified training criterion. The held-out difference was not used to change the selected model, and it is not reported as statistically significant.

The feature-flag baseline on the same held-out partition has F1 0.681. It is not IAM-001, IAM-002 or IAM-003. The notebook risk heuristic, applied to the 200 held-out profiles, places 93 in Low, 81 in Medium, 22 in High and 4 in Critical. Precision@10 and Precision@20 are 1.000 on that ranking; Precision@50 is 0.680 (34/50). No live AWS inference was run.

## Offline rule results

| Service | Fixtures | Assessments | Binary | Excluded | TP | TN | FP | FN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| IAM | 19 | 58 | 30 | 28 | 10 | 20 | 0 | 0 |
| VPC | 4 | 12 | 12 | 0 | 5 | 7 | 0 | 0 |
| EC2 | 27 | 82 | 58 | 24 | 11 | 47 | 0 | 0 |
| CloudTrail | 21 | 69 | 39 | 30 | 12 | 27 | 0 | 0 |

IAM exclusions are 10 ERROR, 9 NOT_APPLICABLE and 9 UNKNOWN. Where a denominator is non-zero, the preserved fixture tables record accuracy, precision, recall and F1 of 1.000. That agreement shows the implementation follows the stated rules on those configurations. It is not independent real-world generalisation. S3 has no separate offline cohort. The service rows are not averaged.

## Live rule results

| Service | Reads | Assessments | Binary | Excluded | TP | TN | FP | FN | Undefined rates |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| IAM | 1 named user | 3 | 2 | 1 | 0 | 2 | 0 | 0 | Precision, recall, F1, FNR |
| S3 | 3 states, one bucket | 9 | 9 | 0 | 2 | 7 | 0 | 0 | None on the pooled three-state table |
| VPC | 1 security group | 3 | 3 | 0 | 0 | 3 | 0 | 0 | Precision, recall, F1, FNR |
| EC2 | 1 instance | 3 | 3 | 0 | 0 | 3 | 0 | 0 | Precision, recall, F1, FNR |
| CloudTrail | 1 account inventory | 3 | 2 | 1 | 2 | 0 | 0 | 0 | Specificity, FPR |

IAM binary coverage is 2/3 = 66.6667%. The IAM end-to-end duration is 2226.777 ms. Nine IAM operations were timed individually and sum to 1791.875 ms. Authentication, 424.688 ms, is an aggregate stage and does not export an STS duration. S3 end-to-end durations are 1528.840, 1473.575 and 2909.882 ms. VPC is 1012.274 ms, EC2 is 1633.586 ms, and CloudTrail is 774.088 ms. These seven executions are not seven independent samples of one population, and they do not support a claim of general AWS detection accuracy.

The IAM live JSON contains no FAIL and no risk-findings array. No live IAM risk score is reported. EC2 cleanup verification remains in the preserved EC2 evaluation and is not repeated as a new AWS action.

## Objectives

OBJ-1, OBJ-2, OBJ-3 and OBJ-4 remain partially achieved. The IAM rule study removes the version-1 statement that IAM rules had no live evaluation. It does not supply a live positive IAM misconfiguration, an external severity label, or a pooled effectiveness estimate. Technical completion of the five service evaluations is not the same as full achievement of the approved wording.
"""
    critical = """# Critical analysis, version 2

Observed counts and their interpretation are separated below.

The machine-learning study observes strong held-out agreement on a synthetic table. Random Forest was chosen before looking at held-out F1. Gradient Boosting then recorded a higher held-out F1. That ordering can occur when the selection sample and the confirmation sample disagree. It is not, by itself, evidence that one classifier is significantly better. The 21 binary features collapse policy statements. A wildcard Deny and a wildcard Allow can share a flag, so the label and the features are both products of the generator. Dependence between them is plausible and untested against production accounts.

The offline fixtures observe perfect agreement with their specifications, including IAM. The interpretation is narrower: the rules do what the written conditions say on those cases. VPC fixtures repeat one security-group design. EC2 and CloudTrail fixtures include UNKNOWN and ERROR rows that are excluded rather than treated as passes. Excluding a row increases coverage's denominator gap. It does not create a true negative.

The live reads observe agreement on the resources that were authorised. S3 contributes the only repeated positive versioning cases, and they are three states of one bucket. CloudTrail contributes two true positives for an empty account inventory and excludes CT-003. Specificity is undefined there because there is no true negative. IAM, VPC and EC2 live reads contribute true negatives only. Recall is undefined for those three services. A statement that detection accuracy is 100 percent would require a positive class that those reads do not contain, and it would hide the undefined rates.

IAM-002 PASS on the live user means the collected documents did not contain AdministratorAccess or an Allow of Action * or iam:* on Resource *. It does not mean the identity's effective permissions were reviewed. Conditions, permission boundaries and service-control policies are outside that rule. The manual CLI transcripts used the same identity and the same read APIs as the detector, so the label and the prediction share a collection path.

Risk scores are heuristic. The notebook scale and the multi-service scale use different weights, different caps and different bands. A High score on one scale is not a High score on the other. No incident catalogue was used to check either scale. The absence of a live IAM risk row is the absence of a FAIL, not a score of zero.

Timing observations show that authentication and API collection account for almost all of the live elapsed time, while rule evaluation and risk scoring are fractions of a millisecond. That pattern explains why local fixture means cannot be compared with live end-to-end times. It does not identify an intrinsically faster service, because the calls, regions and result sizes differ.
"""
    limitations = """# Limitations, version 2

- The IAM dataset is synthetic. It contains 700 compliant and 300 misconfigured generated profiles, not a sample of a production organisation.
- Generated features and labels may be dependent. The 21 flags do not preserve Allow versus Deny.
- No independent external validation set was used for the machine-learning study.
- Offline fixtures are constructed specifications. Agreement with them is not real-world generalisation.
- Live cohorts are small. IAM, VPC, EC2 and CloudTrail each contribute one configuration family.
- The three S3 observations repeat one bucket under three versioning states.
- IAM, VPC and EC2 live reads contain no positive misconfiguration. Recall is undefined.
- The CloudTrail live read has no secure trail for comparison. Specificity and the false-positive rate are undefined.
- Manually collected ground truth for IAM shares the scanner identity and the read APIs with the detector.
- IAM-002 does not evaluate effective permissions or the full authorisation model.
- Both risk scales are heuristic. Neither is validated against external severity labels.
- UNKNOWN, ERROR and NOT_APPLICABLE stay outside binary rates. An exclusion is not a true negative.
- Each live timing figure is one observation. No latency distribution is estimated.
- The authorised account and eu-west-2 scope are narrow. No unauthorised testing and no exploitation were performed.
- The studies do not support a general claim about AWS misconfiguration detection.
- No ethics approval document was found in the local dissertation files. This report does not invent an identifier or an approval date. The proposal records the application as submitted and under review.
- The dashboard has not yet been integrated with the five-service evidence. That work is a later task.
"""
    reproducibility = """# Reproducibility, version 2

Version 1 in `research_results/combined_evaluation/` is historical evidence and is not an input that this script rewrites.

Preserved inputs include the 43-file version-1 manifest, the completed S3, VPC, EC2, CloudTrail and IAM evaluation manifests, the 11 IAM evidence hashes, the IAM live result SHA-256 `1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2`, the dataset, notebook, models and both risk engines.

From the project root:

```powershell
python research_results\\combined_evaluation_v2\\run_combined_evaluation_v2.py
```

The script checks those manifests and stops if a protected hash differs. It then writes tables, figures, Markdown and the PDF in `research_results/combined_evaluation_v2/`. It does not load an AWS SDK client, does not retrain a model, and does not change risk-scoring arithmetic.

Working experiment scopes keep approval flags false. A later live read is outside this reproduction.
"""
    dashboard = """# Dashboard integration plan, version 2

The Streamlit application still presents the IAM machine-learning study. It does not yet present the five-service rule evidence. This plan does not change the dashboard.

A later integration should show three labelled areas.

1. Held-out machine-learning results, with the training-CV selection distinguished from the highest observed held-out F1, and with the notebook risk bands on their own scale.
2. Offline fixture results by service, including the IAM cohort of 19 fixtures, with exclusions visible and without a pooled accuracy.
3. Live reads, including EXP-IAM-LIVE, with undefined precision, recall, F1 or specificity left blank or marked undefined rather than shown as zero.

The IAM live view should state that IAM-001 is NOT_APPLICABLE, that IAM-002 and IAM-003 are true negatives, and that no live risk score exists because no FAIL was returned. Account identifiers and access-key identifiers stay redacted. The integration must not rerun an AWS collection from the dashboard.

Version 1 of this plan said the IAM rules had no live evaluation. That sentence is obsolete. The absence of a live positive IAM case remains.
"""
    changes = """# Changes from version 1

Version 1 remains byte-for-byte in `research_results/combined_evaluation/`. Version 2 is a new directory.

- The IAM offline cohort is included: 19 fixtures, 58 assessments, 30 binary, 28 excluded, 10 true positives and 20 true negatives, with exclusions 10 ERROR, 9 NOT_APPLICABLE and 9 UNKNOWN.
- EXP-IAM-LIVE is included: 3 assessments, 2 binary, 1 exclusion, 0 true positives and 2 true negatives. Positive-class rates stay undefined. End-to-end time is 2226.777 ms. Nine IAM operations are timed. No STS duration is invented.
- The service-coverage note that IAM rules had no live evaluation is withdrawn. The live IAM read is recorded, and the lack of a positive IAM case is stated explicitly.
- Objective classifications stay partially achieved. The evidence column is updated. The approved wording is unchanged.
- Live timing and rule-risk figures include the IAM rows. The notebook risk figure stays on the notebook scale.
- The methodology diagram shows the machine-learning branch and the rule branch meeting only at separate reporting.
- The dashboard plan records that integration is still outstanding and that the version-1 IAM sentence is obsolete.
- No model, weight, historical package, dashboard page or supervisor archive is changed.
"""
    trace = """# Objective traceability, version 2

Source: `7005SCN_CW1 proposal one.docx`, Realistic Objectives. The wording is not rewritten.

Research question: How effectively can an automated framework detect and prioritise security misconfigurations in AWS cloud environments?

Status of the question: partially demonstrated.

| Identifier | Original wording | Classification |
| --- | --- | --- |
| OBJ-1 | Identify selected AWS security misconfigurations. | Partially achieved |
| OBJ-2 | Develop an automated rule-based detection framework. | Partially achieved |
| OBJ-3 | Prioritise findings using contextual security factors. | Partially achieved |
| OBJ-4 | Evaluate detection performance and risk-prioritisation effectiveness. | Partially achieved |

OBJ-1 is implemented by fifteen rules and by the machine-learning study on synthetic profiles. Live evidence identifies disabled and suspended S3 versioning and an empty CloudTrail inventory. The new IAM live read does not identify a misconfiguration: IAM-001 is not applicable and IAM-002 and IAM-003 pass. Positive IAM, VPC and EC2 cases remain fixtures or synthetic profiles. Selected misconfigurations have been identified in some authorised settings, not across the services as a live phenomenon.

OBJ-2 is implemented by the rule modules, collectors and regression tests, now including a closed live IAM run. The framework can execute the rules. The live IAM result does not exercise a failing console-MFA, administrative-indicator or stale-key case. The machine-learning detector remains a different instrument. Development of the framework is therefore evidenced, while live demonstration of detection across the rule set is not complete.

OBJ-3 is implemented by two heuristics. The notebook heuristic uses full administrator access, public principal, PassRole wildcard, privilege-escalation actions, wildcard resource, wildcard action, MFA disabled and production context, with a cap of 100 and bands Low, Medium, High and Critical. The multi-service heuristic uses exposure, permission indicators, resource context and impact, with class caps 24, 49, 74 and 100. IAM offline FAIL scores are 53, 63 and 33. The live IAM run adds no scored finding. Neither scale is checked against external severity. Prioritisation exists as a documented heuristic, not as a validated ranking.

OBJ-4 is implemented by held-out metrics, fixture tables, live tables and the timing files, now including IAM. Undefined rates are preserved. Samples are small, S3 repeats one bucket, and no significance test is reported. Evaluation has been carried out on the available evidence. Effectiveness, in the sense of the research question, is not established as a single result.

The controlled-environment deliverable remains partial: live misconfigurations were limited to S3 versioning states and an empty trail inventory. The prototype deliverable remains partial for the same reason, although the IAM rules now have a live execution record. The dashboard deliverable remains partial because the five-service evidence is not yet shown in the application. The evaluation-results deliverable remains partial because several live rates have empty denominators.

No ethics file was available locally. The proposal states that the application was submitted and under review. No approval identifier is invented.
"""
    return {
        "COMBINED_EVALUATION_V2.md": evaluation,
        "COMBINED_CRITICAL_ANALYSIS_V2.md": critical,
        "COMBINED_LIMITATIONS_V2.md": limitations,
        "COMBINED_REPRODUCIBILITY_V2.md": reproducibility,
        "DASHBOARD_INTEGRATION_PLAN_V2.md": dashboard,
        "CHANGES_FROM_V1.md": changes,
        "OBJECTIVE_TRACEABILITY_V2.md": trace,
    }


def write_pdf(texts: dict[str, str]) -> None:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_JUSTIFY
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.pdfgen import canvas
    from reportlab.platypus import Image, KeepTogether, Paragraph, SimpleDocTemplate

    regular = Path(matplotlib.get_data_path()) / "fonts" / "ttf" / "DejaVuSans.ttf"
    bold = Path(matplotlib.get_data_path()) / "fonts" / "ttf" / "DejaVuSans-Bold.ttf"
    pdfmetrics.registerFont(TTFont("DejaVu", str(regular)))
    pdfmetrics.registerFont(TTFont("DejaVuBold", str(bold)))
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Body", fontName="DejaVu", fontSize=9, leading=12, textColor=colors.HexColor(NAVY), alignment=TA_JUSTIFY, spaceAfter=4))
    styles.add(ParagraphStyle(name="Heading", fontName="DejaVuBold", fontSize=13, leading=16, textColor=colors.HexColor(NAVY), spaceBefore=6, spaceAfter=4))
    styles.add(ParagraphStyle(name="Caption", fontName="DejaVu", fontSize=8, leading=10, textColor=colors.HexColor(SLATE), spaceAfter=6))
    captions = [
        ("fig_v2_methodology", "Figure 1. The machine-learning branch and the rule branch meet only at separate reporting."),
        ("fig_v2_ml_comparison", "Figure 2. Held-out F1. Gold is the model selected on training cross-validation."),
        ("fig_v2_ml_confusion", "Figure 3. Held-out confusion counts for the four classifiers."),
        ("fig_v2_offline_counts", "Figure 4. Offline assessment counts. S3 is omitted because it has no offline cohort."),
        ("fig_v2_live_counts", "Figure 5. Live assessment counts. The executions are not one pooled sample."),
        ("fig_v2_offline_coverage", "Figure 6. Offline binary coverage. These percentages are not combined."),
        ("fig_v2_live_coverage", "Figure 7. Live binary coverage. Undefined classification rates are not converted into these bars."),
        ("fig_v2_live_durations", "Figure 8. Saved end-to-end durations by workload."),
        ("fig_v2_live_stages", "Figure 9. Recorded stages. Missing S3 verification is not drawn as zero."),
        ("fig_v2_rule_risk", "Figure 10. Multi-service heuristic scores from saved findings."),
        ("fig_v2_notebook_risk", "Figure 11. Notebook heuristic bands on the held-out profiles."),
        ("fig_v2_objectives", "Figure 12. All four approved objectives remain partially achieved."),
    ]
    story = [Paragraph("Combined evaluation, version 2", styles["Heading"]), Paragraph("Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments. Categories A, B and C are not pooled.", styles["Body"])]
    for stem, caption in captions:
        image_path = FIGURES / f"{stem}.png"
        with PILImage.open(image_path) as image:
            width, height = image.size
        display_width = 16.2 * cm
        display_height = display_width * height / width
        if display_height > 15.2 * cm:
            display_height = 15.2 * cm
            display_width = display_height * width / height
        story.append(KeepTogether([Image(str(image_path), width=display_width, height=display_height), Paragraph(caption, styles["Caption"])]))
    story.append(Paragraph("Interpretation", styles["Heading"]))
    story.append(Paragraph("Random Forest remains the selected classifier because training cross-validation F1 was the pre-specified rule. Gradient Boosting has the highest observed held-out F1. That difference is not reported as statistically significant. Live IAM recall is undefined. No general AWS detection accuracy is claimed.", styles["Body"]))
    document = SimpleDocTemplate(str(OUT / "Combined_Evaluation_V2.pdf"), pagesize=A4, leftMargin=1.6 * cm, rightMargin=1.6 * cm, topMargin=1.5 * cm, bottomMargin=1.5 * cm, title="Combined evaluation version 2")

    def fixed_canvas(filename, **kwargs):
        kwargs["invariant"] = 1
        return canvas.Canvas(filename, **kwargs)

    def footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("DejaVu", 8)
        canvas.setFillColor(colors.HexColor(SLATE))
        canvas.drawString(1.6 * cm, 0.8 * cm, "Combined evaluation v2. Historical v1 is unchanged.")
        canvas.drawRightString(A4[0] - 1.6 * cm, 0.8 * cm, str(doc.page))
        canvas.restoreState()

    document.build(story, onFirstPage=footer, onLaterPages=footer, canvasmaker=fixed_canvas)


def per_rule_rows(sources: dict) -> list[dict[str, str]]:
    rows = []
    for row in sources["iam_per_rule"]:
        rows.append({"cohort": "offline_fixtures", "service": "IAM", "rule_id": row["rule_id"], "tp": row["true_positives"], "tn": row["true_negatives"], "fp": row["false_positives"], "fn": row["false_negatives"], "precision": row["precision"], "recall": row["recall"], "specificity": row["specificity"], "false_positive_rate": row["false_positive_rate"], "false_negative_rate": row["false_negative_rate"]})
    rows.extend([
        {"cohort": "live_aws", "service": "IAM", "rule_id": "IAM-001", "tp": "0", "tn": "0", "fp": "0", "fn": "0", "precision": "undefined", "recall": "undefined", "specificity": "undefined", "false_positive_rate": "undefined", "false_negative_rate": "undefined"},
        {"cohort": "live_aws", "service": "IAM", "rule_id": "IAM-002", "tp": "0", "tn": "1", "fp": "0", "fn": "0", "precision": "undefined", "recall": "undefined", "specificity": "1.0 (1/1)", "false_positive_rate": "0 (0/1)", "false_negative_rate": "undefined"},
        {"cohort": "live_aws", "service": "IAM", "rule_id": "IAM-003", "tp": "0", "tn": "1", "fp": "0", "fn": "0", "precision": "undefined", "recall": "undefined", "specificity": "1.0 (1/1)", "false_positive_rate": "0 (0/1)", "false_negative_rate": "undefined"},
    ])
    for row in sources["s3_rules"]:
        rows.append({"cohort": "live_aws", "service": "S3", "rule_id": row["rule_id"], "tp": row["true_positives"], "tn": row["true_negatives"], "fp": row["false_positives"], "fn": row["false_negatives"], "precision": row["precision"], "recall": row["recall"], "specificity": row["specificity"], "false_positive_rate": row["false_positive_rate"], "false_negative_rate": row["false_negative_rate"]})
    for row in sources["vpc_rules"]:
        rows.append({"cohort": row["evidence_class"], "service": "VPC", "rule_id": row["rule_id"], "tp": row["true_positives"], "tn": row["true_negatives"], "fp": row["false_positives"], "fn": row["false_negatives"], "precision": row["precision"], "recall": row["recall"], "specificity": row["specificity"], "false_positive_rate": "", "false_negative_rate": row["false_negative_rate"]})
    for row in sources["ec2_rules"]:
        rows.append({"cohort": row["evidence_class"], "service": "EC2", "rule_id": row["rule_id"], "tp": row["true_positives"], "tn": row["true_negatives"], "fp": row["false_positives"], "fn": row["false_negatives"], "precision": "", "recall": row["recall"], "specificity": row["specificity"], "false_positive_rate": row["false_positive_rate"], "false_negative_rate": row["false_negative_rate"]})
    for row in sources["ct_rules"]:
        rows.append({"cohort": row["evidence_class"], "service": "CloudTrail", "rule_id": row["rule_id"], "tp": row["true_positives"], "tn": row["true_negatives"], "fp": row["false_positives"], "fn": row["false_negatives"], "precision": row["precision"], "recall": row["recall"], "specificity": row["specificity"], "false_positive_rate": row["false_positive_rate"], "false_negative_rate": row["false_negative_rate"]})
    return rows


def write_tables(sources: dict) -> None:
    write_csv(OUT / "combined_offline_service_metrics.csv", ["service", "fixtures", "assessments", "binary", "excluded", "tp", "tn", "fp", "fn", "pooled"], [
        {"service": "IAM", "fixtures": 19, "assessments": 58, "binary": 30, "excluded": 28, "tp": 10, "tn": 20, "fp": 0, "fn": 0, "pooled": "no"},
        {"service": "VPC", "fixtures": 4, "assessments": 12, "binary": 12, "excluded": 0, "tp": 5, "tn": 7, "fp": 0, "fn": 0, "pooled": "no"},
        {"service": "EC2", "fixtures": 27, "assessments": 82, "binary": 58, "excluded": 24, "tp": 11, "tn": 47, "fp": 0, "fn": 0, "pooled": "no"},
        {"service": "CloudTrail", "fixtures": 21, "assessments": 69, "binary": 39, "excluded": 30, "tp": 12, "tn": 27, "fp": 0, "fn": 0, "pooled": "no"},
        {"service": "S3", "fixtures": "no separate offline cohort", "assessments": "not applicable", "binary": "not applicable", "excluded": "not applicable", "tp": "not applicable", "tn": "not applicable", "fp": "not applicable", "fn": "not applicable", "pooled": "no"},
    ])
    live_rows = [
        live_metric_row("IAM", 3, 0, 2, 0, 0, "1 named user"),
        live_metric_row("S3", 9, 2, 7, 0, 0, "1 bucket, 3 states"),
        live_metric_row("VPC", 3, 0, 3, 0, 0, "1 security group"),
        live_metric_row("EC2", 3, 0, 3, 0, 0, "1 instance"),
        live_metric_row("CloudTrail", 3, 2, 0, 0, 0, "1 account inventory"),
    ]
    write_csv(OUT / "combined_live_service_metrics.csv", list(live_rows[0].keys()), live_rows)
    write_csv(OUT / "combined_assessment_coverage.csv", ["category", "cohort", "assessments", "binary", "excluded", "coverage", "pooled"], [
        {"category": "machine_learning", "cohort": "held_out_profiles", "assessments": 200, "binary": 200, "excluded": 0, "coverage": "1.000", "pooled": "no"},
        {"category": "offline_rules", "cohort": "IAM", "assessments": 58, "binary": 30, "excluded": 28, "coverage": "0.517241", "pooled": "no"},
        {"category": "offline_rules", "cohort": "VPC", "assessments": 12, "binary": 12, "excluded": 0, "coverage": "1.000", "pooled": "no"},
        {"category": "offline_rules", "cohort": "EC2", "assessments": 82, "binary": 58, "excluded": 24, "coverage": "0.707317", "pooled": "no"},
        {"category": "offline_rules", "cohort": "CloudTrail", "assessments": 69, "binary": 39, "excluded": 30, "coverage": "0.565217", "pooled": "no"},
        {"category": "live_rules", "cohort": "IAM", "assessments": 3, "binary": 2, "excluded": 1, "coverage": "0.666667", "pooled": "no"},
        {"category": "live_rules", "cohort": "S3", "assessments": 9, "binary": 9, "excluded": 0, "coverage": "1.000", "pooled": "no"},
        {"category": "live_rules", "cohort": "VPC", "assessments": 3, "binary": 3, "excluded": 0, "coverage": "1.000", "pooled": "no"},
        {"category": "live_rules", "cohort": "EC2", "assessments": 3, "binary": 3, "excluded": 0, "coverage": "1.000", "pooled": "no"},
        {"category": "live_rules", "cohort": "CloudTrail", "assessments": 3, "binary": 2, "excluded": 1, "coverage": "0.666667", "pooled": "no"},
    ])
    fields = ["cohort", "service", "rule_id", "tp", "tn", "fp", "fn", "precision", "recall", "specificity", "false_positive_rate", "false_negative_rate"]
    write_csv(OUT / "combined_per_rule_metrics.csv", fields, per_rule_rows(sources))
    timing_rows = []
    for row in sources["timings"]:
        if row["evidence_class"] != "live_aws":
            continue
        timing_rows.append({"experiment": row["experiment"], "workload": row["workload"], "authentication_ms": row["authentication_ms"], "collection_ms": row["collection_ms"], "verification_ms": row["verification_ms"], "rule_evaluation_ms": row["rule_evaluation_ms"], "risk_scoring_ms": row["risk_scoring_ms"], "residual_or_overhead_ms": row["residual_ms"], "end_to_end_ms": row["end_to_end_or_mean_ms"], "individual_sts_ms": "not exported", "comparable_across_services": "no"})
    timing_rows.append({"experiment": "EXP-IAM-LIVE", "workload": "IAM named user", "authentication_ms": sources["iam_stages"]["authentication"], "collection_ms": sources["iam_stages"]["collection"], "verification_ms": sources["iam_stages"]["configuration_verification"], "rule_evaluation_ms": sources["iam_stages"]["rule_evaluation"], "risk_scoring_ms": sources["iam_stages"]["risk_scoring"], "residual_or_overhead_ms": sources["iam_stages"]["unallocated_overhead"], "end_to_end_ms": sources["iam_stages"]["end_to_end"], "individual_sts_ms": "not exported", "comparable_across_services": "no"})
    write_csv(OUT / "combined_live_timing_metrics.csv", list(timing_rows[0].keys()), timing_rows)
    risk_rows = []
    for row in sources["risk"]:
        risk_rows.append({"scale": row["scale"], "item": row["item"], "value": row["value"], "evidence": row["evidence"], "combined_with_other_scale": "no"})
    risk_rows.append({"scale": "Multi-service heuristic", "item": "EC2-002 offline", "value": "30 Medium", "evidence": "ec2_final_evaluation/risk_prioritisation_results.csv", "combined_with_other_scale": "no"})
    risk_rows.append({"scale": "Multi-service heuristic", "item": "IAM live FAIL findings", "value": "none exported", "evidence": "iam_live_result.json has no risk-findings array and no FAIL", "combined_with_other_scale": "no"})
    for rule, score, band in (("IAM-001", "53", "High"), ("IAM-002", "63", "High"), ("IAM-003", "33", "Medium")):
        risk_rows.append({"scale": "Multi-service heuristic", "item": f"{rule} offline FAIL", "value": f"{score} {band}", "evidence": "iam_preparation/iam_risk_findings.csv", "combined_with_other_scale": "no"})
    write_csv(OUT / "combined_risk_evidence.csv", ["scale", "item", "value", "evidence", "combined_with_other_scale"], risk_rows)
    write_csv(OUT / "OBJECTIVE_TRACEABILITY_V2.csv", ["identifier", "original_wording", "achievement", "unachieved_scope", "evidence"], [
        {"identifier": "OBJ-1", "original_wording": OBJECTIVES[0][1], "achievement": "Partially achieved", "unachieved_scope": "No live positive IAM, VPC or EC2 misconfiguration.", "evidence": "Live S3 versioning FAILs; live empty CloudTrail; IAM live true negatives; offline positives."},
        {"identifier": "OBJ-2", "original_wording": OBJECTIVES[1][1], "achievement": "Partially achieved", "unachieved_scope": "Live IAM run does not exercise a failing rule case. ML study is a separate detector.", "evidence": "Fifteen rules; IAM, S3, VPC, EC2 and CloudTrail evaluations."},
        {"identifier": "OBJ-3", "original_wording": OBJECTIVES[2][1], "achievement": "Partially achieved", "unachieved_scope": "No external severity validation. No live IAM risk score.", "evidence": "Notebook bands and multi-service component scores."},
        {"identifier": "OBJ-4", "original_wording": OBJECTIVES[3][1], "achievement": "Partially achieved", "unachieved_scope": "Undefined live rates, small samples, no pooled effectiveness.", "evidence": "Held-out metrics, fixture tables, live tables, timing files."},
    ])


def write_inventory() -> None:
    rows = [
        {"category": "A_machine_learning", "item": "02_iam_dataset.csv", "role": "1,000 synthetic profiles"},
        {"category": "A_machine_learning", "item": "01_IAM_Data_Exploration.ipynb", "role": "original study"},
        {"category": "A_machine_learning", "item": "research_results/combined_evaluation/IAM_MODEL_COMPARISON.csv", "role": "preserved model comparison"},
        {"category": "B_offline_rules", "item": "iam_preparation offline tables", "role": "19 IAM fixtures"},
        {"category": "B_offline_rules", "item": "vpc, ec2 and cloudtrail final evaluations", "role": "service fixture cohorts"},
        {"category": "C_live_rules", "item": "iam_runs/iam_live_result.json", "role": "EXP-IAM-LIVE"},
        {"category": "C_live_rules", "item": "S3, VPC, EC2 and CloudTrail live tables", "role": "authorised reads"},
        {"category": "historical", "item": "research_results/combined_evaluation/", "role": "version 1, unchanged"},
    ]
    write_csv(OUT / "combined_research_evidence_inventory.csv", ["category", "item", "role"], rows)


def write_hash_manifest() -> None:
    rows = []
    for path in sorted(OUT.rglob("*")):
        if not path.is_file() or path.name == "combined_v2_completed_hashes.csv" or path.suffix == ".pyc" or "__pycache__" in path.parts or "_pdf_preview" in path.parts:
            continue
        data = path.read_bytes()
        rows.append({"relative_path": str(path.relative_to(OUT)).replace("\\", "/"), "sha256": sha256(data), "bytes": str(len(data))})
    write_csv(OUT / "combined_v2_completed_hashes.csv", ["relative_path", "sha256", "bytes"], rows)


def main() -> None:
    OUT.mkdir(parents=True, exist_ok=True)
    FIGURES.mkdir(parents=True, exist_ok=True)
    recorded = verify_all()
    write_csv(OUT / "combined_v2_preintegration_hashes.csv", ["source_manifest", "path", "sha256", "bytes"], recorded)
    sources = load_sources()
    apply_style()
    draw_methodology()
    draw_models(sources["models"])
    draw_ml_matrices(sources["models"])
    draw_offline_counts()
    draw_live_counts()
    draw_coverage("fig_v2_offline_coverage", ["IAM", "VPC", "EC2", "CloudTrail"], [30 / 58 * 100, 100, 58 / 82 * 100, 39 / 69 * 100], "Offline binary coverage by service", "S3 is omitted. 100 percent coverage is not a pooled accuracy.", 110)
    draw_coverage("fig_v2_live_coverage", ["IAM", "S3", "VPC", "EC2", "CloudTrail"], [200 / 3, 100, 100, 100, 200 / 3], "Live binary coverage by execution family", "Coverage is the share of assessments entering the binary table. It is not recall.", 110)
    draw_durations(sources["timings"], sources["iam_stages"]["end_to_end"])
    draw_stages(sources["timings"], sources["iam_stages"])
    draw_rule_risk(sources)
    draw_notebook_risk()
    draw_objectives()
    texts = reports()
    for name, text in texts.items():
        if re.search(r"\b(I|we|me|my|our)\b", text):
            raise SystemExit(f"First-person pronoun in {name}")
        (OUT / name).write_text(text, encoding="utf-8")
    write_tables(sources)
    write_inventory()
    facts = {
        "categories_pooled": False,
        "selected_model": "Random Forest",
        "selection_basis": "training cross-validation F1",
        "highest_observed_held_out_f1_model": "Gradient Boosting",
        "statistical_significance_claimed": False,
        "objectives": {key: "Partially achieved" for key, _ in OBJECTIVES},
        "iam_live_sha256": LIVE_SHA,
        "iam_live_positive_cases": 0,
        "iam_live_risk_findings": None,
        "ethics_file_located": False,
        "aws_api_calls": 0,
        "dashboard_modified": False,
        "supervisor_package_modified": False,
        "version_1_directory_rewritten": False,
    }
    (OUT / "combined_evaluation_facts_v2.json").write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
    write_pdf(texts)
    for path in OUT.rglob("*"):
        if path.suffix.lower() in {".md", ".csv", ".json"} and path.is_file():
            if re.search(r"\b\d{12}\b", path.read_text(encoding="utf-8")):
                raise SystemExit(f"Account-like identifier in {path.name}")
    if sha256((CONTROLLED / "iam_runs" / "iam_live_result.json").read_bytes()) != LIVE_SHA:
        raise SystemExit("The live IAM result changed.")
    if len(read_csv(V1 / "combined_evaluation_sha256.csv")) != 43:
        raise SystemExit("Version 1 manifest length changed.")
    verify_manifest("combined_v1", V1 / "combined_evaluation_sha256.csv")
    write_hash_manifest()
    print(json.dumps({"verified": True, "aws_api_calls": 0, "objectives": "partial", "v1_untouched": True}))


if __name__ == "__main__":
    main()
