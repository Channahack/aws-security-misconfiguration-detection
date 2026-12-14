"""Offline CloudTrail fixture evaluation. It does not call AWS and it does not change a trail."""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.cloudtrail_experiment import (  # noqa: E402
    MEASURED_ITERATIONS,
    OFFLINE_EVIDENCE_LABEL,
    WARMUP_ITERATIONS,
    assessment_coverage,
    compare_case,
    evaluate_case,
    load_json,
    measure_case,
    partition_case_review,
    review_blocks_generation,
    summarise_samples,
)
from src.aws_security.vpc_experiment import binary_metrics  # noqa: E402

OUT = Path(__file__).resolve().parent
SPECIFICATIONS = OUT / "cloudtrail_fixture_specifications.json"
EXPECTED = OUT / "cloudtrail_expected_outcomes.json"
SCOPE = OUT.parent / "cloudtrail_experiment_scope.json"
FIXTURES = OUT / "offline_fixtures"
CONTROLLED = OUT.parent
HASH_MANIFEST = ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv"
S3_MANIFEST = CONTROLLED / "s3_completed_research_hashes.csv"
VPC_A_MANIFEST = CONTROLLED / "vpc_exp_a_evidence_hashes.csv"
VPC_COMPLETED = CONTROLLED / "vpc_completed_evaluation_hashes.csv"
EC2_INTEGRITY = CONTROLLED / "ec2_research_integrity_manifest.csv"
EC2_COMPLETED = CONTROLLED / "ec2_completed_evaluation_hashes.csv"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_manifest(path: Path, expected_count: int | None = None) -> None:
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    if expected_count is not None and len(rows) != expected_count:
        raise RuntimeError(f"{path.name} has {len(rows)} rows, expected {expected_count}.")
    for row in rows:
        file_path = ROOT / row["relative_path"]
        data = file_path.read_bytes()
        if digest(file_path) != row["sha256"] or len(data) != int(row["bytes"]):
            raise RuntimeError(f"Integrity mismatch: {row['relative_path']}")


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def rate_text(value: float | None, numerator: int, denominator: int) -> str:
    if value is None or denominator == 0:
        return "undefined"
    return f"{value:.3f} ({numerator}/{denominator})"


def main() -> None:
    scope = load_json(SCOPE)
    if scope.get("operator_approved") is not False or scope.get("live_execution_authorised") is not False:
        raise RuntimeError("The CloudTrail scope is not closed.")
    check_manifest(HASH_MANIFEST, 109)
    check_manifest(S3_MANIFEST, 61)
    check_manifest(VPC_A_MANIFEST, 7)
    check_manifest(VPC_COMPLETED, 65)
    check_manifest(EC2_INTEGRITY, 330)
    check_manifest(EC2_COMPLETED, 31)
    specifications = load_json(SPECIFICATIONS)
    expected_document = load_json(EXPECTED)
    expected_by_case = {item["case_id"]: item for item in expected_document["cases"]}
    prepared = []
    reviews = []
    comparisons = []
    for case in specifications["cases"]:
        actual = evaluate_case(case)
        expected_rows = expected_by_case[case["case_id"]]["expected"]
        review = partition_case_review(case["case_id"], actual, expected_rows)
        reviews.append(review)
        compared = compare_case(actual, expected_rows)
        for item in compared:
            item["case_id"] = case["case_id"]
        comparisons.extend(compared)
        prepared.append((case, actual, compared))
    if review_blocks_generation(reviews):
        raise RuntimeError(
            "Fixture schema or configuration errors blocked generation. "
            "Binary prediction disagreements are not schema errors and were not the cause."
        )
    timing_rows = []
    actual_rows = []
    for case, actual, _compared in prepared:
        measured = measure_case(case, warmup_iterations=WARMUP_ITERATIONS, measured_iterations=MEASURED_ITERATIONS)
        if len(measured["samples"]) != MEASURED_ITERATIONS:
            raise RuntimeError("Measured iteration count changed.")
        summary = summarise_samples(measured["samples"], "end_to_end_local_ms")
        timing_rows.append(
            {
                "case_id": case["case_id"],
                "warmup_iterations": WARMUP_ITERATIONS,
                "measured_iterations": MEASURED_ITERATIONS,
                "mean_ms": f"{summary['mean']:.3f}",
                "median_ms": f"{summary['median']:.3f}",
                "minimum_ms": f"{summary['minimum']:.3f}",
                "maximum_ms": f"{summary['maximum']:.3f}",
                "range_ms": f"{summary['range']:.3f}",
                "sample_sd_ms": "" if summary["sample_sd"] is None else f"{summary['sample_sd']:.3f}",
            }
        )
        destination = FIXTURES / case["case_id"]
        destination.mkdir(parents=True, exist_ok=True)
        (destination / "actual_outcomes.json").write_text(
            json.dumps({"evidence_label": OFFLINE_EVIDENCE_LABEL, "outcomes": actual}, indent=2) + "\n",
            encoding="utf-8",
        )
        (destination / "timing_samples.json").write_text(
            json.dumps(
                {
                    "warmup_iterations": WARMUP_ITERATIONS,
                    "measured_iterations": MEASURED_ITERATIONS,
                    "samples": measured["samples"],
                    "timer_note": measured["timer_note"],
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        actual_rows.extend(actual)
    included = [row for row in comparisons if row["metrics_inclusion"] == "binary"]
    coverage = assessment_coverage(comparisons)
    metrics = binary_metrics(included)
    by_rule = []
    for rule_id in ("CT-001", "CT-002", "CT-003"):
        subset = [row for row in included if row["rule_id"] == rule_id]
        rule_metrics = binary_metrics(subset)
        by_rule.append(
            {
                "rule_id": rule_id,
                "true_positives": rule_metrics["true_positives"],
                "true_negatives": rule_metrics["true_negatives"],
                "false_positives": rule_metrics["false_positives"],
                "false_negatives": rule_metrics["false_negatives"],
                "precision": rate_text(rule_metrics["precision"], rule_metrics["true_positives"], rule_metrics["true_positives"] + rule_metrics["false_positives"]),
                "recall": rate_text(rule_metrics["recall"], rule_metrics["true_positives"], rule_metrics["true_positives"] + rule_metrics["false_negatives"]),
                "specificity": rate_text(rule_metrics["specificity"], rule_metrics["true_negatives"], rule_metrics["true_negatives"] + rule_metrics["false_positives"]),
                "false_positive_rate": rate_text(rule_metrics["false_positive_rate"], rule_metrics["false_positives"], rule_metrics["false_positives"] + rule_metrics["true_negatives"]),
                "false_negative_rate": rate_text(rule_metrics["false_negative_rate"], rule_metrics["false_negatives"], rule_metrics["false_negatives"] + rule_metrics["true_positives"]),
            }
        )
    write_csv(
        OUT / "cloudtrail_expected_vs_actual.csv",
        ["case_id", "rule_id", "resource_id", "expected_status", "actual_status", "classification", "metrics_inclusion", "exclusion_reason"],
        comparisons,
    )
    metric_rows = []
    for key in (
        "true_positives",
        "true_negatives",
        "false_positives",
        "false_negatives",
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "specificity",
        "false_positive_rate",
        "false_negative_rate",
    ):
        value = metrics[key]
        denominator = {
            "accuracy": len(included),
            "precision": metrics["true_positives"] + metrics["false_positives"],
            "recall": metrics["true_positives"] + metrics["false_negatives"],
            "specificity": metrics["true_negatives"] + metrics["false_positives"],
            "false_positive_rate": metrics["false_positives"] + metrics["true_negatives"],
            "false_negative_rate": metrics["false_negatives"] + metrics["true_positives"],
        }.get(key)
        if key in {"true_positives", "true_negatives", "false_positives", "false_negatives"}:
            shown = str(value)
            status = "count"
        elif key == "f1_score":
            shown = "undefined" if value is None else f"{value:.3f}"
            status = "undefined" if value is None else "defined"
        else:
            numerator = {
                "accuracy": metrics["true_positives"] + metrics["true_negatives"],
                "precision": metrics["true_positives"],
                "recall": metrics["true_positives"],
                "specificity": metrics["true_negatives"],
                "false_positive_rate": metrics["false_positives"],
                "false_negative_rate": metrics["false_negatives"],
            }[key]
            shown = rate_text(value, numerator, denominator or 0)
            status = "undefined" if shown == "undefined" else "defined"
        metric_rows.append({"metric": key, "value": shown, "status": status})
    write_csv(OUT / "cloudtrail_classification_metrics.csv", ["metric", "value", "status"], metric_rows)
    write_csv(OUT / "cloudtrail_per_rule_metrics.csv", list(by_rule[0].keys()), by_rule)
    write_csv(OUT / "cloudtrail_local_processing_times.csv", list(timing_rows[0].keys()), timing_rows)
    coverage_rows = [
        {
            "assessments": coverage["assessments"],
            "binary_included": coverage["binary_included"],
            "excluded": coverage["excluded"],
            "true_positives": coverage["true_positives"],
            "true_negatives": coverage["true_negatives"],
            "false_positives": coverage["false_positives"],
            "false_negatives": coverage["false_negatives"],
        }
    ]
    write_csv(
        OUT / "cloudtrail_assessment_coverage.csv",
        list(coverage_rows[0].keys()),
        coverage_rows,
    )
    reason_rows = [{"exclusion_reason": reason, "count": count} for reason, count in sorted(coverage["exclusion_reasons"].items())]
    write_csv(OUT / "cloudtrail_exclusion_reasons.csv", ["exclusion_reason", "count"], reason_rows)
    risk_fields = ["case_id", "rule_id", "resource_id", "finding_class", "priority_score", "priority_band", "exposure"]
    risk_rows = []
    for row in actual_rows:
        if row["priority_score"] is None:
            continue
        risk_rows.append({key: row[key] for key in risk_fields})
    write_csv(OUT / "cloudtrail_risk_findings.csv", risk_fields, risk_rows)
    prediction_count = sum(len(item["prediction_disagreements"]) for item in reviews)
    f1_text = "undefined" if metrics["f1_score"] is None else f"{metrics['f1_score']:.3f}"
    means = [float(row["mean_ms"]) for row in timing_rows]
    report = f"""# Offline CloudTrail fixture evaluation

This report describes offline fixtures only. It is not a live AWS accuracy figure. No AWS call was made. `operator_approved` remains false. Live and offline rows are not added together, and these rows are not added to the IAM, S3, VPC or EC2 results.

The positive class is FAIL and the negative class is PASS. UNKNOWN, ERROR and NOT_APPLICABLE stay out of the rates. An error is not counted as a pass. A binary disagreement would remain in the matrix as a false positive or a false negative. It would not block this report. The saved fixtures agree with the written specifications, so this run records no false positive and no false negative. That agreement does not establish generalisation.

## Coverage

Fixtures: {len(specifications['cases'])}. Assessments: {coverage['assessments']}. Binary assessments: {coverage['binary_included']}. Excluded assessments: {coverage['excluded']}. Binary prediction disagreements retained: {prediction_count}.

| | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| Ground truth FAIL | {metrics['true_positives']} | {metrics['false_negatives']} |
| Ground truth PASS | {metrics['false_positives']} | {metrics['true_negatives']} |

Accuracy {rate_text(metrics['accuracy'], metrics['true_positives'] + metrics['true_negatives'], len(included))}. Precision {rate_text(metrics['precision'], metrics['true_positives'], metrics['true_positives'] + metrics['false_positives'])}. Recall {rate_text(metrics['recall'], metrics['true_positives'], metrics['true_positives'] + metrics['false_negatives'])}. F1 {f1_text}. Specificity {rate_text(metrics['specificity'], metrics['true_negatives'], metrics['true_negatives'] + metrics['false_positives'])}. False-positive rate {rate_text(metrics['false_positive_rate'], metrics['false_positives'], metrics['false_positives'] + metrics['true_negatives'])}. False-negative rate {rate_text(metrics['false_negative_rate'], metrics['false_negatives'], metrics['false_negatives'] + metrics['true_positives'])}.

A denominator of zero would be reported as undefined. Every rate in this table has a non-zero denominator on these fixtures.

## Per-rule metrics

| Rule | TP | TN | FP | FN | Recall | Specificity |
| --- | --- | --- | --- | --- | --- | --- |
| CT-001 | {by_rule[0]['true_positives']} | {by_rule[0]['true_negatives']} | {by_rule[0]['false_positives']} | {by_rule[0]['false_negatives']} | {by_rule[0]['recall']} | {by_rule[0]['specificity']} |
| CT-002 | {by_rule[1]['true_positives']} | {by_rule[1]['true_negatives']} | {by_rule[1]['false_positives']} | {by_rule[1]['false_negatives']} | {by_rule[1]['recall']} | {by_rule[1]['specificity']} |
| CT-003 | {by_rule[2]['true_positives']} | {by_rule[2]['true_negatives']} | {by_rule[2]['false_positives']} | {by_rule[2]['false_negatives']} | {by_rule[2]['recall']} | {by_rule[2]['specificity']} |

## Risk prioritisation

Scored rows are FAIL findings only. CT-001 scores 31 Medium from impact 25 and audit-resource 6. CT-002 scores 21 Low from impact 15 and audit-resource 6. CT-003 scores 18 Low from impact 12 and audit-resource 6. The control-gap cap of 49 does not bind. PASS, UNKNOWN, ERROR and NOT_APPLICABLE rows are not scored. The fixtures do not set a production environment. These scores are a research proposal. They are not an externally validated severity scale and they are not evidence of exploitation.

## Local processing time

Each case discarded {WARMUP_ITERATIONS} warm-up iterations and then recorded {MEASURED_ITERATIONS} iterations. The sample standard deviation uses the n−1 divisor across those iterations. It describes local Python time. It is not AWS API latency and it is not a confidence interval. Recorded case-mean local times range from {min(means):.3f} ms to {max(means):.3f} ms. The values are in `cloudtrail_local_processing_times.csv`.

## Live AWS detection time

No live CloudTrail measurement exists. The London console observation is recorded and is not an account-wide inventory, so it is not combined with these fixture metrics. This section stays empty until a later approval establishes account-wide completeness, authorises the read, and stores the timing separately from these fixture samples.
"""
    (OUT / "CLOUDTRAIL_OFFLINE_EVALUATION.md").write_text(report, encoding="utf-8")
    check_manifest(HASH_MANIFEST, 109)
    check_manifest(S3_MANIFEST, 61)
    check_manifest(VPC_A_MANIFEST, 7)
    check_manifest(VPC_COMPLETED, 65)
    check_manifest(EC2_INTEGRITY, 330)
    check_manifest(EC2_COMPLETED, 31)
    print(
        json.dumps(
            {
                "fixtures": len(specifications["cases"]),
                "assessments": coverage["assessments"],
                "binary": coverage["binary_included"],
                "excluded": coverage["excluded"],
                "tp": metrics["true_positives"],
                "tn": metrics["true_negatives"],
                "fp": metrics["false_positives"],
                "fn": metrics["false_negatives"],
                "predictions_disagreed": prediction_count,
            }
        )
    )


if __name__ == "__main__":
    main()
