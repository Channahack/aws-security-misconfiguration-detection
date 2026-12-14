"""Build the final IAM evaluation from preserved evidence.

This script reads saved files. It does not call AWS, does not rerun
EXP-IAM-LIVE, and does not rewrite the live result or the offline fixtures.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from PIL import Image as PILImage

ROOT = Path(__file__).resolve().parents[4]
CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
OUT = CONTROLLED / "iam_final_evaluation"
FIGURES = OUT / "figures"
PREP = CONTROLLED / "iam_preparation"
LIVE = CONTROLLED / "iam_runs" / "iam_live_result.json"
SCOPE = CONTROLLED / "iam_experiment_scope.json"
GROUND = PREP / "iam_live_ground_truth.json"
EXPECTED_LIVE_SHA256 = "1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2"
EXPECTED_LIVE_BYTES = 5447

NAVY = "#1B3A4B"
TEAL = "#1F6F6A"
GOLD = "#B0893E"
SLATE = "#5C6B73"
PAPER = "#F7F4EE"
SAND = "#E7DFD2"
GREEN = "#2E6B4F"
AMBER = "#C47B2B"
RED = "#8C3A3A"
BLUE = "#3D5A80"

COMPONENTS = {
    "IAM-001": {"permission": 15, "impact": 30, "identity": 8, "production": 0, "cap": 100, "cap_name": "misconfiguration"},
    "IAM-002": {"permission": 30, "impact": 25, "identity": 8, "production": 0, "cap": 74, "cap_name": "permission_indicator"},
    "IAM-003": {"permission": 10, "impact": 15, "identity": 8, "production": 0, "cap": 100, "cap_name": "misconfiguration"},
}
FIGURE_STEMS = (
    "fig_iam_offline_confusion_matrix",
    "fig_iam_live_confusion_matrix",
    "fig_iam_offline_per_rule",
    "fig_iam_coverage_offline_vs_live",
    "fig_iam_live_stage_timing",
    "fig_iam_live_api_durations",
    "fig_iam_offline_risk_scores",
    "fig_iam_offline_fixture_timing",
)


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def load_live() -> tuple[bytes, dict]:
    data = LIVE.read_bytes()
    digest = sha256_bytes(data)
    if len(data) != EXPECTED_LIVE_BYTES or digest != EXPECTED_LIVE_SHA256:
        raise SystemExit(
            "The preserved live result hash or size does not match. "
            "Processing stopped before any derived file was written."
        )
    return data, json.loads(data.decode("utf-8"))


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def percent(part: Decimal, whole: Decimal, places: str = "0.0001") -> str:
    value = (part / whole * Decimal("100")).quantize(Decimal(places), rounding=ROUND_HALF_UP)
    return format(value, "f")


def rate(numerator: int, denominator: int) -> str:
    if denominator == 0:
        return "undefined"
    return format(Decimal(numerator) / Decimal(denominator), "f")


def live_classification(document: dict) -> dict:
    matrix = document["comparison"]["confusion_matrix"]
    coverage = document["comparison"]["assessment_coverage"]
    tp = int(matrix["true_positive"])
    tn = int(matrix["true_negative"])
    fp = int(matrix["false_positive"])
    fn = int(matrix["false_negative"])
    binary = tp + tn + fp + fn
    assessments = int(coverage["assessments"])
    excluded = int(coverage["excluded"])
    derived = {
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "accuracy": rate(tp + tn, binary),
        "precision": rate(tp, tp + fp),
        "recall": rate(tp, tp + fn),
        "specificity": rate(tn, tn + fp),
        "false_positive_rate": rate(fp, fp + tn),
        "false_negative_rate": rate(fn, fn + tp),
        "assessments": assessments,
        "binary": int(coverage["binary"]),
        "excluded": excluded,
    }
    if derived["precision"] == "undefined" or derived["recall"] == "undefined":
        derived["f1"] = "undefined"
    else:
        precision = Decimal(derived["precision"])
        recall = Decimal(derived["recall"])
        derived["f1"] = "undefined" if precision + recall == 0 else format(
            (Decimal(2) * precision * recall / (precision + recall)), "f"
        )
    if assessments == 0:
        derived["coverage_percent"] = "undefined"
    else:
        derived["coverage_percent"] = percent(Decimal(derived["binary"]), Decimal(assessments))
    derived["valid_for_accuracy"] = bool(document["valid_for_accuracy"])
    derived["recorded_accuracy"] = matrix["accuracy"]
    derived["recorded_precision"] = matrix["precision"]
    derived["recorded_recall"] = matrix["recall"]
    derived["recorded_f1"] = matrix["f1"]
    return derived


def live_timings(document: dict) -> dict:
    raw = document["timings_ms"]
    stages = {
        "authentication": Decimal(str(raw["authentication"])),
        "collection": Decimal(str(raw["collection"])),
        "configuration_verification": Decimal(str(raw["configuration_verification"])),
        "rule_evaluation": Decimal(str(raw["rule_evaluation"])),
        "risk_scoring": Decimal(str(raw["risk_scoring"])),
    }
    end_to_end = Decimal(str(raw["end_to_end"]))
    allocated = sum(stages.values(), Decimal("0"))
    overhead = end_to_end - allocated
    calls = document["api_durations_ms"]
    api_total = sum((Decimal(str(item["duration_ms"])) for item in calls), Decimal("0"))
    return {
        "stages": stages,
        "end_to_end": end_to_end,
        "allocated": allocated,
        "overhead": overhead,
        "calls": calls,
        "api_total": api_total,
        "collection_remainder": stages["collection"] - api_total,
    }


def apply_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 11,
            "axes.titlesize": 13,
            "axes.titleweight": "regular",
            "axes.labelsize": 11,
            "figure.facecolor": "white",
            "savefig.facecolor": "white",
            "axes.facecolor": "white",
            "axes.edgecolor": NAVY,
            "axes.labelcolor": NAVY,
            "xtick.color": NAVY,
            "ytick.color": NAVY,
            "text.color": NAVY,
            "axes.titlecolor": NAVY,
        }
    )


def save_figure(fig: plt.Figure, stem: str) -> None:
    FIGURES.mkdir(parents=True, exist_ok=True)
    fig.savefig(FIGURES / f"{stem}.png", dpi=160, bbox_inches="tight", pad_inches=0.28)
    fig.savefig(FIGURES / f"{stem}.svg", bbox_inches="tight", pad_inches=0.28)
    plt.close(fig)


def draw_matrix(stem: str, title: str, counts: list[list[int]], note: str) -> None:
    fig, ax = plt.subplots(figsize=(7.4, 5.6))
    colours = [[SAND, SAND], [SAND, "#D7E6DF"]]
    for row in range(2):
        for col in range(2):
            ax.add_patch(plt.Rectangle((col - 0.5, row - 0.5), 1, 1, facecolor=colours[row][col], edgecolor=NAVY, linewidth=1.2))
            ax.text(col, row, str(counts[row][col]), ha="center", va="center", fontsize=22, color=NAVY)
    ax.set_xlim(-0.5, 1.5)
    ax.set_ylim(1.5, -0.5)
    ax.set_xticks([0, 1], ["Predicted FAIL", "Predicted PASS"])
    ax.set_yticks([0, 1], ["Expected FAIL", "Expected PASS"])
    ax.set_xlabel("Scanner outcome")
    ax.set_ylabel("Registered expected outcome")
    ax.set_title(title, pad=12)
    fig.text(0.02, 0.02, note, fontsize=9, color=SLATE, wrap=True)
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save_figure(fig, stem)


def draw_per_rule(per_rule: list[dict[str, str]]) -> None:
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    labels = [row["rule_id"] for row in per_rule]
    x = range(len(labels))
    width = 0.36
    tp = [int(row["true_positives"]) for row in per_rule]
    tn = [int(row["true_negatives"]) for row in per_rule]
    ax.bar([item - width / 2 for item in x], tp, width, label="True positives (FAIL/FAIL)", color=NAVY)
    ax.bar([item + width / 2 for item in x], tn, width, label="True negatives (PASS/PASS)", color=TEAL)
    ax.set_xticks(list(x), labels)
    ax.set_ylabel("Binary assessments")
    ax.set_title("Offline fixture detection counts by rule")
    ax.legend(frameon=False, loc="upper right")
    ax.set_ylim(0, 10)
    fig.text(
        0.02,
        0.01,
        "False positives and false negatives are 0 for every rule. Precision, recall and F1 equal 1.000 on these non-zero denominators. This is specification agreement on constructed fixtures.",
        fontsize=8.5,
        color=SLATE,
    )
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save_figure(fig, "fig_iam_offline_per_rule")


def draw_coverage(offline: dict, live: dict) -> None:
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    labels = ["Assessments", "Binary", "Excluded"]
    offline_values = [int(offline["assessments"]), int(offline["binary_included"]), int(offline["excluded"])]
    live_values = [live["assessments"], live["binary"], live["excluded"]]
    x = range(3)
    width = 0.36
    ax.bar([item - width / 2 for item in x], offline_values, width, label="Offline fixtures (19 cases)", color=NAVY)
    ax.bar([item + width / 2 for item in x], live_values, width, label="Live observation (1 user)", color=GOLD)
    ax.set_xticks(list(x), labels)
    ax.set_ylabel("Assessment count")
    ax.set_title("Assessment coverage, kept as separate cohorts")
    ax.legend(frameon=False)
    fig.text(
        0.02,
        0.01,
        "Binary coverage is 30/58 = 51.7241% offline and 2/3 = 66.6667% live. The percentages are not pooled and do not measure the same population.",
        fontsize=8.5,
        color=SLATE,
    )
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save_figure(fig, "fig_iam_coverage_offline_vs_live")


def draw_stages(timing: dict) -> None:
    fig, ax = plt.subplots(figsize=(8.4, 5.0))
    names = list(timing["stages"]) + ["unallocated_overhead"]
    values = [timing["stages"][name] for name in timing["stages"]] + [timing["overhead"]]
    labels = [
        "Authentication",
        "Collection",
        "Configuration verification",
        "Rule evaluation",
        "Risk scoring",
        "Unallocated overhead",
    ]
    colours = [NAVY, TEAL, BLUE, GOLD, AMBER, SLATE]
    positions = range(len(labels))
    ax.barh(list(positions), [float(value) for value in values], color=colours)
    ax.set_yticks(list(positions), labels)
    ax.invert_yaxis()
    ax.set_xlabel("Duration (ms)")
    ax.set_title("One live execution: stage durations")
    for index, value in enumerate(values):
        share = percent(value, timing["end_to_end"], "0.000000")
        ax.text(float(value) + 20, index, f"{value} ms ({share}%)", va="center", fontsize=8.5, color=SLATE)
    ax.set_xlim(0, 2300)
    fig.text(
        0.02,
        0.01,
        "Single observation. No latency distribution, repeatability claim or statistical test is supported. Authentication includes STS only as an aggregate stage.",
        fontsize=8.5,
        color=SLATE,
    )
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save_figure(fig, "fig_iam_live_stage_timing")


def draw_apis(timing: dict) -> None:
    fig, ax = plt.subplots(figsize=(8.4, 5.2))
    calls = timing["calls"]
    labels = [item["operation"] for item in calls]
    values = [item["duration_ms"] for item in calls]
    positions = range(len(labels))
    ax.barh(list(positions), values, color=TEAL)
    ax.set_yticks(list(positions), labels)
    ax.invert_yaxis()
    ax.set_xlabel("Recorded duration (ms)")
    ax.set_title("Nine individually timed IAM operations")
    for index, value in enumerate(values):
        ax.text(value + 8, index, f"{value:.3f}", va="center", fontsize=8.5, color=SLATE)
    ax.set_xlim(0, 820)
    fig.text(
        0.02,
        0.01,
        f"Sum of these nine recordings: {timing['api_total']} ms. STS is not shown: no individual STS duration was recorded. These bars are one live call sequence, not a distribution.",
        fontsize=8.5,
        color=SLATE,
    )
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save_figure(fig, "fig_iam_live_api_durations")


def draw_risk(findings: list[dict[str, str]]) -> None:
    fig, ax = plt.subplots(figsize=(8.2, 4.8))
    rules = ["IAM-001", "IAM-002", "IAM-003"]
    counts = {rule: sum(1 for row in findings if row["rule_id"] == rule) for rule in rules}
    permission = [COMPONENTS[rule]["permission"] for rule in rules]
    impact = [COMPONENTS[rule]["impact"] for rule in rules]
    identity = [COMPONENTS[rule]["identity"] for rule in rules]
    positions = range(len(rules))
    ax.barh(list(positions), permission, color=NAVY, label="Permission")
    ax.barh(list(positions), impact, left=permission, color=GOLD, label="Impact")
    left_identity = [permission[index] + impact[index] for index in range(3)]
    ax.barh(list(positions), identity, left=left_identity, color=TEAL, label="Resource identity")
    ax.set_yticks(list(positions), [f"{rule} (n={counts[rule]})" for rule in rules])
    ax.invert_yaxis()
    ax.set_xlabel("Priority score")
    ax.set_xlim(0, 80)
    ax.set_title("Offline FAIL scores from the published multi-service weights")
    ax.legend(frameon=False, loc="lower right")
    bands = {"IAM-001": "53 High", "IAM-002": "63 High", "IAM-003": "33 Medium"}
    for index, rule in enumerate(rules):
        ax.text(sum(COMPONENTS[rule][key] for key in ("permission", "impact", "identity")) + 1.2, index, bands[rule], va="center", fontsize=9)
    fig.text(
        0.02,
        0.01,
        "No production component is present. PASS, UNKNOWN, ERROR and NOT_APPLICABLE rows are not scored. The live result has no FAIL and no risk-findings array.",
        fontsize=8.5,
        color=SLATE,
    )
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    save_figure(fig, "fig_iam_offline_risk_scores")


def draw_fixture_times(rows: list[dict[str, str]]) -> None:
    fig, ax = plt.subplots(figsize=(8.6, 5.0))
    labels = [row["case_id"].replace("EXP-", "") for row in rows]
    means = [float(row["mean_ms"]) for row in rows]
    ax.bar(labels, means, color=NAVY)
    ax.set_ylabel("Mean local time (ms)")
    ax.set_xlabel("Offline fixture")
    ax.set_title("Local fixture evaluation time")
    ax.tick_params(axis="x", labelrotation=60, labelsize=8)
    ax.set_ylim(0, 0.09)
    fig.text(
        0.02,
        0.01,
        "Five warm-up iterations were discarded and 30 iterations were measured. The sample standard deviation uses n−1. This is local Python time, not AWS collection latency.",
        fontsize=8.5,
        color=SLATE,
    )
    fig.tight_layout(rect=(0, 0.10, 1, 1))
    save_figure(fig, "fig_iam_offline_fixture_timing")


def offline_tables() -> dict:
    coverage = read_csv(PREP / "iam_assessment_coverage.csv")[0]
    metrics = read_csv(PREP / "iam_classification_metrics.csv")
    per_rule = read_csv(PREP / "iam_per_rule_metrics.csv")
    exclusions = read_csv(PREP / "iam_exclusion_reasons.csv")
    findings = read_csv(PREP / "iam_risk_findings.csv")
    timings = read_csv(PREP / "iam_local_processing_times.csv")
    comparisons = read_csv(PREP / "iam_expected_vs_actual.csv")
    fixtures = [path for path in (PREP / "offline_fixtures").iterdir() if path.is_dir()]
    return {
        "coverage": coverage,
        "metrics": metrics,
        "per_rule": per_rule,
        "exclusions": exclusions,
        "findings": findings,
        "timings": timings,
        "comparisons": comparisons,
        "fixture_count": len(fixtures),
    }


def verify_offline(offline: dict) -> None:
    coverage = offline["coverage"]
    if offline["fixture_count"] != 19:
        raise SystemExit("The offline fixture count is not 19.")
    if [coverage[key] for key in ("assessments", "binary_included", "excluded", "true_positives", "true_negatives", "false_positives", "false_negatives")] != ["58", "30", "28", "10", "20", "0", "0"]:
        raise SystemExit("The preserved offline coverage does not match the recorded evaluation.")
    by_rule = {row["rule_id"]: row for row in offline["per_rule"]}
    expected = {"IAM-001": ("2", "7"), "IAM-002": ("4", "8"), "IAM-003": ("4", "5")}
    for rule, pair in expected.items():
        if (by_rule[rule]["true_positives"], by_rule[rule]["true_negatives"]) != pair:
            raise SystemExit(f"{rule} offline counts do not match the preserved per-rule table.")
    reasons = {row["exclusion_reason"]: int(row["count"]) for row in offline["exclusions"]}
    if sum(reasons.values()) != 28:
        raise SystemExit("The preserved exclusion counts do not sum to 28.")
    for row in offline["findings"]:
        parts = COMPONENTS[row["rule_id"]]
        total = parts["permission"] + parts["impact"] + parts["identity"] + parts["production"]
        if int(row["priority_score"]) != total:
            raise SystemExit(f"{row['case_id']} {row['rule_id']} score does not match the published components.")


def markdown_reports(live: dict, timing: dict, offline: dict) -> dict[str, str]:
    rows = live["rows"]
    classification = live["classification"]
    exclusion_lines = "\n".join(
        f"| {row['exclusion_reason'].split(' is ')[0]} | {row['count']} |" for row in offline["exclusions"]
    )
    stage_lines = "\n".join(
        f"| {name.replace('_', ' ').capitalize()} | {timing['stages'][name]} | {percent(timing['stages'][name], timing['end_to_end'], '0.000000')} |"
        for name in timing["stages"]
    )
    api_lines = "\n".join(
        f"| {index} | {item['operation']} | {item['duration_ms']} |" for index, item in enumerate(timing["calls"], start=1)
    )
    risk_lines = "\n".join(
        f"| {row['case_id']} | {row['rule_id']} | {row['priority_score']} | {row['priority_band']} | {row['finding_class']} |"
        for row in offline["findings"]
    )
    means = [Decimal(row["mean_ms"]) for row in offline["timings"]]
    evaluation = f"""# Final IAM rule-based evaluation

This report closes the controlled IAM rule evaluation for IAM-001, IAM-002 and IAM-003. The live observation and the offline fixture cohort remain separate. Neither result is pooled with the 1,000-profile IAM machine-learning study.

The preserved live result is EXP-IAM-LIVE. Its SHA-256 is `{EXPECTED_LIVE_SHA256}` and its size is {EXPECTED_LIVE_BYTES} bytes. The detector was not rerun for this report.

## Live outcomes

Validity for accuracy evaluation is {str(classification['valid_for_accuracy']).lower()}. Agreement between labels and predictions is not the validity condition. The recorded validity flag is true because the protocol completed for the named user.

| Rule | Expected | Actual | Classification |
| --- | --- | --- | --- |
| IAM-001 | {rows[0]['expected_status']} | {rows[0]['actual_status']} | Excluded |
| IAM-002 | {rows[1]['expected_status']} | {rows[1]['actual_status']} | True negative |
| IAM-003 | {rows[2]['expected_status']} | {rows[2]['actual_status']} | True negative |

| Metric | Value | Status |
| --- | --- | --- |
| True positives | 0 | Count. The positive class is FAIL. |
| True negatives | 2 | Count |
| False positives | 0 | Count |
| False negatives | 0 | Count |
| Accuracy | 1.0 (2/2) | Defined |
| Specificity | 1.0 (2/2) | Defined |
| False-positive rate | 0 (0/2) | Defined |
| Precision | undefined (0/0) | Undefined |
| Recall | undefined (0/0) | Undefined |
| F1 | undefined | Undefined |
| False-negative rate | undefined (0/0) | Undefined |

Assessments: 3. Binary assessments: 2. Excluded assessments: 1. Binary coverage: 2/3 = 66.6667%.

IAM-001 is excluded because console access is disabled, so the console-MFA rule does not apply. The live cohort contains no expected FAIL. Live misconfiguration recall has not been demonstrated.

The preserved JSON contains no risk-findings array. No live rule returned FAIL, so the scoring heuristic had no live FAIL row to score. Those are different statements: the absence of a detected FAIL is an outcome; the absence of an exported risk table is a property of the result file.

## Live timing

End-to-end duration: {timing['end_to_end']} ms. This is one observation.

| Stage | Duration (ms) | Share of end-to-end |
| --- | --- | --- |
{stage_lines}
| Unallocated overhead | {timing['overhead']} | {percent(timing['overhead'], timing['end_to_end'], '0.000000')} |
| End-to-end | {timing['end_to_end']} | 100.0000 |

| Order | IAM operation | Duration (ms) |
| --- | --- | --- |
{api_lines}
|  | Recorded IAM total | {timing['api_total']} |

Nine IAM operations were timed individually. Their sum is {timing['api_total']} ms. The collection stage is {timing['stages']['collection']} ms, leaving {timing['collection_remainder']} ms inside that stage outside the nine recorded durations. Authentication is {timing['stages']['authentication']} ms and includes the STS identity check only as an aggregate. No individual STS duration was recorded. The number of timed IAM operations is not a claim about every AWS request that authentication may have made.

## Offline fixture cohort

Fixtures: 19. Assessments: 58. Binary assessments: 30. Excluded assessments: 28. True positives: 10. True negatives: 20. False positives: 0. False negatives: 0.

Accuracy, precision, recall and F1 are 1.000 on this fixture cohort. Binary coverage is 30/58 = 51.7241%. These figures record specification agreement with the rule text and the published weight table. They are not a live accuracy estimate and they are not a general AWS detection rate.

| Excluded status | Count |
| --- | --- |
{exclusion_lines}

| Case | Rule | Score | Band | Class |
| --- | --- | --- | --- | --- |
{risk_lines}

IAM-001 scores 53 High from permission 15, impact 30 and identity 8. IAM-002 scores 63 High from permission 30, impact 25 and identity 8. The permission-indicator cap of 74 does not bind. IAM-003 scores 33 Medium from permission 10, impact 15 and identity 8. No fixture adds the production component of 5. Local case-mean times range from {min(means)} ms to {max(means)} ms after 5 warm-up iterations and 30 measured iterations, with the sample standard deviation using n−1. That range is local Python time.

## Separation of evidence

Offline fixture time and live AWS collection time are not compared as the same measurement. The machine-learning study of 1,000 labelled profiles is not an input to these rule metrics.
"""
    critical = """# Critical analysis of the IAM rule evaluation

The live read assessed one existing user, dissertation-scanner. The binary live outcomes are two true negatives. IAM-001 is not a binary result because console access is disabled. A specificity of 1.0 on two negative cases does not estimate performance on misconfigured users. Recall is undefined because the positive count and the false-negative count are both zero. Reporting recall as zero, or as 100 percent, would misstate the arithmetic.

The ten true positives sit entirely in the offline fixtures. Those fixtures were constructed from the written rule conditions and the published score weights. Agreement with that specification shows that the implementation follows the stated decision rules on those cases. It does not show that the same rules would rank or detect an independently sampled set of AWS accounts.

IAM-002 records an explicit indicator: a policy named AdministratorAccess, an ARN ending in /AdministratorAccess, or an Allow of Action * or iam:* on Resource *. The live default policy document has 51 named actions and no such indicator, so the live result is PASS. Resource * with a finite action list is not the indicator. The rule does not evaluate permission boundaries, service-control policies, session policies, Deny precedence beyond the stated ignore rule, or the effective permissions a caller would receive. A PASS is therefore not a least-privilege conclusion.

The manual CLI transcripts used to register the labels were collected with the same scanner identity and the same read APIs the detector calls. The comparison can detect disagreement between two reads, but it is not validation by a second principal or an independent inventory.

The risk scores apply only to offline FAIL rows. The weights are a research heuristic. They were not fitted to external incident labels, and the live result supplies no FAIL against which a live score could be shown. The notebook IAM risk engine remains a separate instrument with a different weight table and different bands.

One end-to-end time of 2226.777 ms, and nine IAM call durations, describe that execution only. Collection accounts for most of the elapsed time. Rule evaluation and risk scoring are fractions of a millisecond. Those local stages are not evidence about AWS latency, and the local fixture means of 0.027 ms to 0.048 ms must not be placed on the same scale as the live collection time.
"""
    limitations = """# Limitations of the IAM rule evaluation

- One existing IAM user was assessed live.
- The live experiment contains only negative binary cases. Live misconfiguration recall has not been demonstrated.
- Positive IAM misconfigurations were assessed with constructed offline fixtures.
- The offline fixtures are not an independent real-world dataset.
- IAM-002 identifies explicit administrative permission indicators, not effective permissions.
- The rule does not evaluate the complete IAM authorisation model.
- Manually collected CLI ground truth shares the scanner identity and AWS APIs with the detector, so the comparison is not fully independent validation.
- The original screenshots do not contain an exact observation timestamp.
- Access-key age uses the registered UTC timestamp 2026-12-10T06:38:33Z and the key creation time 2026-12-05T00:16:27Z. The age is 454926 seconds, or 5.265347222222222 days, which is not greater than 90 days.
- One live timing observation cannot establish a latency distribution, a confidence interval or repeatability.
- The risk-scoring heuristic is not independently validated against external severity labels.
- No pooled offline and live accuracy is justified.
- UNKNOWN, ERROR and NOT_APPLICABLE remain outside the binary rates. An excluded row is not a true negative.
- Undefined rates are left undefined where a denominator is zero. They are not replaced by zero or by 100 percent.
- Account identifiers, access-key identifiers, credentials and MFA codes are not published in this evaluation.
"""
    reproducibility = """# Reproducibility of the final IAM evaluation

The live experiment has already been executed and the scope flags have been returned to false. Repeating the AWS read is not part of reproducing this report.

## Preserved inputs

- `research_results/aws_multiservice/controlled_experiments/iam_runs/iam_live_result.json`, SHA-256 `1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2`, 5447 bytes.
- The 11 original files under `evidence/IAM/`, checked against `iam_preparation/original_evidence_sha256.csv`.
- The offline tables and 19 fixture directories under `iam_preparation/`.
- The registered ground truth, including the earlier incomplete registration kept under `iam_preparation/historical/`.
- The authorised scope kept as `iam_preparation/historical/iam_experiment_scope_authorised_EXP-IAM-LIVE.json`. The working scope now has both approval flags false.

## Regeneration of derived files only

From the project root, with no AWS credentials required:

```powershell
python research_results\\aws_multiservice\\controlled_experiments\\iam_final_evaluation\\run_iam_final_evaluation.py
```

The script hashes the live result and stops if the hash differs. It reads the offline CSV files and writes the tables, figures, Markdown and PDF in `iam_final_evaluation/`. It does not import boto3, does not open an AWS client, and does not rewrite the live JSON, the offline fixtures, the combined evaluation, the dashboard or the supervisor package.

A dry run of the live runner confirms that the closed scope makes no AWS call:

```powershell
python research_results\\aws_multiservice\\run_iam_controlled_experiment.py --scope research_results\\aws_multiservice\\controlled_experiments\\iam_experiment_scope.json --ground-truth research_results\\aws_multiservice\\controlled_experiments\\iam_preparation\\iam_live_ground_truth.json --experiment EXP-IAM-LIVE
```

Passing `--execute` while either approval flag is false stops before a session is created.
"""
    return {
        "IAM_FINAL_EVALUATION.md": evaluation,
        "IAM_CRITICAL_ANALYSIS.md": critical,
        "IAM_LIMITATIONS.md": limitations,
        "IAM_REPRODUCIBILITY.md": reproducibility,
    }


def write_pdf(texts: dict[str, str]) -> None:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_JUSTIFY
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer

    regular = Path(matplotlib.get_data_path()) / "fonts" / "ttf" / "DejaVuSans.ttf"
    bold = Path(matplotlib.get_data_path()) / "fonts" / "ttf" / "DejaVuSans-Bold.ttf"
    pdfmetrics.registerFont(TTFont("DejaVu", str(regular)))
    pdfmetrics.registerFont(TTFont("DejaVuBold", str(bold)))
    styles = getSampleStyleSheet()
    styles.add(ParagraphStyle(name="Body", fontName="DejaVu", fontSize=9.5, leading=12.5, textColor=colors.HexColor(NAVY), alignment=TA_JUSTIFY, spaceAfter=4))
    styles.add(ParagraphStyle(name="Heading", fontName="DejaVuBold", fontSize=13, leading=16, textColor=colors.HexColor(NAVY), spaceBefore=8, spaceAfter=6))
    styles.add(ParagraphStyle(name="Caption", fontName="DejaVu", fontSize=8, leading=10.5, textColor=colors.HexColor(SLATE), spaceAfter=8))
    story = []
    story.append(Paragraph("IAM rule-based evaluation", styles["Heading"]))
    story.append(Paragraph(
        "Live observation EXP-IAM-LIVE and the 19-fixture offline cohort are reported separately. "
        "Undefined rates are not plotted or tabulated as zero. No AWS call is made by this document.",
        styles["Body"],
    ))
    captions = {
        "fig_iam_offline_confusion_matrix": "Figure 1. Offline confusion counts. Ten true positives and 20 true negatives; false positives and false negatives are zero.",
        "fig_iam_live_confusion_matrix": "Figure 2. Live confusion counts. Two true negatives. The zero true-positive cell means no positive case was in the live cohort, so recall is undefined rather than zero.",
        "fig_iam_offline_per_rule": "Figure 3. Offline true-positive and true-negative counts by rule.",
        "fig_iam_coverage_offline_vs_live": "Figure 4. Assessment counts for the two cohorts. Coverage percentages are not pooled.",
        "fig_iam_live_stage_timing": "Figure 5. Stage durations for the single live execution, including 9.904 ms of unallocated overhead.",
        "fig_iam_live_api_durations": "Figure 6. Nine recorded IAM operation durations. STS is omitted because only the authentication stage total was recorded.",
        "fig_iam_offline_risk_scores": "Figure 7. Offline FAIL score components. No live FAIL was returned, and the live JSON has no risk-findings array.",
        "fig_iam_offline_fixture_timing": "Figure 8. Local fixture means in milliseconds. This axis is not AWS latency.",
    }
    for stem, caption in captions.items():
        image_path = FIGURES / f"{stem}.png"
        with PILImage.open(image_path) as image:
            width, height = image.size
        display_width = 16.2 * cm
        display_height = display_width * height / width
        if display_height > 16.5 * cm:
            display_height = 16.5 * cm
            display_width = display_height * width / height
        story.append(Image(str(image_path), width=display_width, height=display_height))
        story.append(Paragraph(caption, styles["Caption"]))
    story.append(Paragraph("Live metrics", styles["Heading"]))
    story.append(Paragraph(
        "Accuracy is 1.0 on 2/2 binary rows. Specificity is 1.0 and the false-positive rate is 0. "
        "Precision, recall, F1 and the false-negative rate are undefined because no live row has expected status FAIL. "
        "Binary coverage is 66.6667%. The end-to-end duration is 2226.777 ms and the nine IAM timings sum to 1791.875 ms.",
        styles["Body"],
    ))
    story.append(Paragraph("Limitations", styles["Heading"]))
    for line in texts["IAM_LIMITATIONS.md"].splitlines():
        if line.startswith("- "):
            story.append(Paragraph(line[2:], styles["Body"]))
    document = SimpleDocTemplate(
        str(OUT / "IAM_Final_Evaluation.pdf"),
        pagesize=A4,
        leftMargin=1.7 * cm,
        rightMargin=1.7 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title="IAM rule-based evaluation",
    )

    def footer(canvas, doc) -> None:
        canvas.saveState()
        canvas.setFont("DejaVu", 8)
        canvas.setFillColor(colors.HexColor(SLATE))
        canvas.drawString(1.7 * cm, 0.9 * cm, "IAM evaluation. Live evidence and offline fixtures are separate.")
        canvas.drawRightString(A4[0] - 1.7 * cm, 0.9 * cm, str(doc.page))
        canvas.restoreState()

    document.build(story, onFirstPage=footer, onLaterPages=footer)


def protected_checks() -> list[dict[str, str]]:
    manifests = [
        ROOT / "backups" / "iam_rule_preparation_20261210T054301Z" / "pre_experiment_sha256.csv",
        ROOT / "research_results" / "dashboard_integration" / "approved_post_integration_interface_manifest.csv",
        ROOT / "research_results" / "combined_evaluation" / "combined_evaluation_sha256.csv",
        PREP / "original_evidence_sha256.csv",
    ]
    rows = []
    for manifest in manifests:
        matched = 0
        total = 0
        for row in read_csv(manifest):
            total += 1
            target = ROOT / row.get("relative_path", row.get("file_name", ""))
            if "file_name" in row and "relative_path" not in row:
                target = ROOT / "evidence" / "IAM" / row["file_name"]
            data = target.read_bytes()
            ok = sha256_bytes(data) == row["sha256"] and len(data) == int(row["bytes"])
            matched += int(ok)
        rows.append({"manifest": str(manifest.relative_to(ROOT)).replace("\\", "/"), "rows": str(total), "matched": str(matched)})
        if matched != total:
            raise SystemExit(f"Protected manifest mismatch: {manifest.name}")
    return rows


def write_hash_manifest() -> None:
    rows = []
    for path in sorted(OUT.rglob("*")):
        if not path.is_file() or path.name == "iam_completed_evaluation_hashes.csv" or path.suffix == ".pyc" or "__pycache__" in path.parts:
            continue
        data = path.read_bytes()
        rows.append(
            {
                "relative_path": str(path.relative_to(OUT)).replace("\\", "/"),
                "sha256": sha256_bytes(data),
                "bytes": str(len(data)),
            }
        )
    write_csv(OUT / "iam_completed_evaluation_hashes.csv", ["relative_path", "sha256", "bytes"], rows)


def main() -> None:
    raw, document = load_live()
    if sha256_bytes(LIVE.read_bytes()) != sha256_bytes(raw):
        raise SystemExit("The live result changed while it was being read.")
    scope = json.loads(SCOPE.read_text(encoding="utf-8"))
    if scope.get("operator_approved") is not False or scope.get("live_execution_authorised") is not False:
        raise SystemExit("The working scope is still authorised. Close it before publishing the evaluation.")
    classification = live_classification(document)
    timing = live_timings(document)
    if timing["overhead"] != Decimal("9.904"):
        raise SystemExit(f"Unallocated overhead is {timing['overhead']}, not 9.904.")
    if timing["api_total"] != Decimal("1791.875"):
        raise SystemExit(f"Recorded IAM API total is {timing['api_total']}, not 1791.875.")
    if classification["precision"] != "undefined" or classification["recall"] != "undefined" or classification["f1"] != "undefined":
        raise SystemExit("Live precision, recall or F1 was defined despite a zero positive denominator.")
    if classification["coverage_percent"] != "66.6667":
        raise SystemExit(f"Live coverage is {classification['coverage_percent']}, not 66.6667.")
    offline = offline_tables()
    verify_offline(offline)
    OUT.mkdir(parents=True, exist_ok=True)
    FIGURES.mkdir(parents=True, exist_ok=True)
    apply_style()
    draw_matrix(
        "fig_iam_offline_confusion_matrix",
        "Offline IAM confusion matrix",
        [[10, 0], [0, 20]],
        "Positive class: FAIL. Counts are fixture assessments, not live AWS outcomes.",
    )
    draw_matrix(
        "fig_iam_live_confusion_matrix",
        "Live IAM confusion matrix",
        [[0, 0], [0, 2]],
        "Precision, recall, F1 and the false-negative rate are undefined. The empty positive row is not a recall of zero.",
    )
    draw_per_rule(offline["per_rule"])
    draw_coverage(offline["coverage"], classification)
    draw_stages(timing)
    draw_apis(timing)
    draw_risk(offline["findings"])
    draw_fixture_times(offline["timings"])
    texts = markdown_reports({"rows": document["comparison"]["rows"], "classification": classification}, timing, offline)
    for name, text in texts.items():
        if re.search(r"\b(I|we|me|my|our)\b", text):
            raise SystemExit(f"{name} contains a first-person pronoun.")
        (OUT / name).write_text(text, encoding="utf-8")
    write_pdf(texts)
    write_csv(
        OUT / "iam_live_expected_vs_actual.csv",
        ["rule_id", "resource_id", "expected_status", "actual_status", "metric_class", "cell_or_reason"],
        document["comparison"]["rows"],
    )
    write_csv(
        OUT / "iam_live_confusion_matrix.csv",
        ["expected_status", "actual_status", "count", "cell"],
        [
            {"expected_status": "FAIL", "actual_status": "FAIL", "count": 0, "cell": "true_positive"},
            {"expected_status": "FAIL", "actual_status": "PASS", "count": 0, "cell": "false_negative"},
            {"expected_status": "PASS", "actual_status": "FAIL", "count": 0, "cell": "false_positive"},
            {"expected_status": "PASS", "actual_status": "PASS", "count": 2, "cell": "true_negative"},
        ],
    )
    write_csv(
        OUT / "iam_live_classification_metrics.csv",
        ["metric", "value", "status"],
        [
            {"metric": "true_positives", "value": "0", "status": "count"},
            {"metric": "true_negatives", "value": "2", "status": "count"},
            {"metric": "false_positives", "value": "0", "status": "count"},
            {"metric": "false_negatives", "value": "0", "status": "count"},
            {"metric": "accuracy", "value": "1.0", "status": "defined"},
            {"metric": "specificity", "value": "1.0", "status": "defined"},
            {"metric": "false_positive_rate", "value": "0", "status": "defined"},
            {"metric": "precision", "value": "undefined", "status": "undefined"},
            {"metric": "recall", "value": "undefined", "status": "undefined"},
            {"metric": "f1", "value": "undefined", "status": "undefined"},
            {"metric": "false_negative_rate", "value": "undefined", "status": "undefined"},
            {"metric": "valid_for_accuracy", "value": "true", "status": "protocol"},
        ],
    )
    write_csv(
        OUT / "iam_live_assessment_coverage.csv",
        ["assessments", "binary_assessments", "excluded_assessments", "coverage_percent"],
        [{"assessments": 3, "binary_assessments": 2, "excluded_assessments": 1, "coverage_percent": "66.6667"}],
    )
    stage_rows = [
        {
            "stage": name,
            "duration_ms": format(timing["stages"][name], "f"),
            "percent_of_end_to_end": percent(timing["stages"][name], timing["end_to_end"], "0.000000"),
        }
        for name in timing["stages"]
    ]
    stage_rows.append(
        {
            "stage": "unallocated_overhead",
            "duration_ms": format(timing["overhead"], "f"),
            "percent_of_end_to_end": percent(timing["overhead"], timing["end_to_end"], "0.000000"),
        }
    )
    stage_rows.append({"stage": "end_to_end", "duration_ms": format(timing["end_to_end"], "f"), "percent_of_end_to_end": "100.0000"})
    write_csv(OUT / "iam_live_stage_timings.csv", ["stage", "duration_ms", "percent_of_end_to_end"], stage_rows)
    api_rows = [
        {"sequence": index, "operation": item["operation"], "duration_ms": item["duration_ms"], "individual_sts_duration": "not_recorded"}
        for index, item in enumerate(timing["calls"], start=1)
    ]
    api_rows.append({"sequence": "", "operation": "recorded_iam_total", "duration_ms": format(timing["api_total"], "f"), "individual_sts_duration": "not_recorded"})
    write_csv(OUT / "iam_live_api_performance.csv", ["sequence", "operation", "duration_ms", "individual_sts_duration"], api_rows)
    write_csv(OUT / "iam_offline_classification_metrics.csv", list(offline["metrics"][0].keys()) if False else ["metric", "value", "status"], offline["metrics"])
    write_csv(OUT / "iam_offline_per_rule_metrics.csv", list(offline["per_rule"][0].keys()), offline["per_rule"])
    risk_rows = []
    for row in offline["findings"]:
        parts = COMPONENTS[row["rule_id"]]
        risk_rows.append(
            {
                **row,
                "permission_component": parts["permission"],
                "impact_component": parts["impact"],
                "identity_component": parts["identity"],
                "production_component": parts["production"],
                "class_cap": parts["cap"],
                "cap_binds": "no",
            }
        )
    write_csv(
        OUT / "iam_offline_risk_findings.csv",
        list(offline["findings"][0].keys()) + ["permission_component", "impact_component", "identity_component", "production_component", "class_cap", "cap_binds"],
        risk_rows,
    )
    write_csv(
        OUT / "iam_offline_vs_live_summary.csv",
        ["cohort", "cases", "assessments", "binary", "excluded", "tp", "tn", "fp", "fn", "accuracy", "precision", "recall", "f1", "coverage_percent", "pooled"],
        [
            {"cohort": "offline_fixtures", "cases": 19, "assessments": 58, "binary": 30, "excluded": 28, "tp": 10, "tn": 20, "fp": 0, "fn": 0, "accuracy": "1.000", "precision": "1.000", "recall": "1.000", "f1": "1.000", "coverage_percent": "51.7241", "pooled": "no"},
            {"cohort": "live_EXP-IAM-LIVE", "cases": 1, "assessments": 3, "binary": 2, "excluded": 1, "tp": 0, "tn": 2, "fp": 0, "fn": 0, "accuracy": "1.0", "precision": "undefined", "recall": "undefined", "f1": "undefined", "coverage_percent": "66.6667", "pooled": "no"},
        ],
    )
    checks = protected_checks()
    facts = {
        "live_sha256": EXPECTED_LIVE_SHA256,
        "live_bytes": EXPECTED_LIVE_BYTES,
        "live_classification": classification,
        "live_overhead_ms": "9.904",
        "recorded_iam_api_duration_ms": "1791.875",
        "recorded_iam_operation_count": len(timing["calls"]),
        "individual_sts_duration": "not_recorded",
        "live_risk_findings_array": False,
        "live_fail_count": 0,
        "offline_fixture_count": 19,
        "offline_exclusion_reasons": offline["exclusions"],
        "protected_manifests": checks,
        "approval_flags": {"operator_approved": False, "live_execution_authorised": False},
        "aws_api_calls_during_this_script": 0,
        "pooled_accuracy": "not_calculated",
    }
    (OUT / "iam_evaluation_facts.json").write_text(json.dumps(facts, indent=2) + "\n", encoding="utf-8")
    evidence_rows = [{"file_name": "research_results/aws_multiservice/controlled_experiments/iam_runs/iam_live_result.json", "sha256": EXPECTED_LIVE_SHA256, "bytes": EXPECTED_LIVE_BYTES}]
    evidence_rows.extend(read_csv(PREP / "original_evidence_sha256.csv"))
    write_csv(OUT / "iam_original_live_evidence_sha256.csv", ["file_name", "sha256", "bytes"], evidence_rows)
    for path in OUT.rglob("*"):
        if path.is_file() and path.suffix.lower() in {".md", ".csv", ".json"}:
            text = path.read_text(encoding="utf-8")
            if re.search(r"\b\d{12}\b", text):
                raise SystemExit(f"A 12-digit identifier appeared in {path.name}.")
    if sha256_bytes(LIVE.read_bytes()) != EXPECTED_LIVE_SHA256:
        raise SystemExit("The original live JSON changed during generation.")
    write_pdf  # kept referenced
    write_hash_manifest()
    print(json.dumps({"live_hash_ok": True, "overhead_ms": "9.904", "iam_api_ms": "1791.875", "flags_false": True, "figures": len(FIGURE_STEMS)}, indent=2))


if __name__ == "__main__":
    main()
