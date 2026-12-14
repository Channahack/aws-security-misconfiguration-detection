"""Offline EC2 fixture evaluation. It does not call AWS and it does not launch an instance."""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.ec2_experiment import (  # noqa: E402
    MEASURED_ITERATIONS,
    OFFLINE_EVIDENCE_LABEL,
    WARMUP_ITERATIONS,
    assessment_coverage,
    classify_binary_assessment,
    compare_case,
    evaluate_case,
    load_json,
    measure_case,
    summarise_samples,
)

BINARY_LABELS = {"PASS", "FAIL"}
from src.aws_security.vpc_experiment import binary_metrics  # noqa: E402

OUT = Path(__file__).resolve().parent
SPECIFICATIONS = OUT / "ec2_fixture_specifications.json"
EXPECTED = OUT / "ec2_expected_outcomes.json"
SCOPE = OUT.parent / "ec2_experiment_scope.json"
FIXTURES = OUT.parent / "ec2_offline_fixtures"
HASH_MANIFEST = ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv"
S3_MANIFEST = OUT.parent / "s3_completed_research_hashes.csv"
VPC_A_MANIFEST = OUT.parent / "vpc_exp_a_evidence_hashes.csv"


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_manifest(path: Path, expected_count: int) -> None:
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    if len(rows) != expected_count:
        raise RuntimeError(f"{path.name} has {len(rows)} rows, expected {expected_count}.")
    for row in rows:
        file_path = ROOT / row["relative_path"]
        if digest(file_path) != row["sha256"] or file_path.stat().st_size != int(row["bytes"]):
            raise RuntimeError(f"Integrity mismatch: {row['relative_path']}")


def write_csv(path: Path, fieldnames: list[str], rows: list[dict]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def rate_text(value: float | None, numerator: int, denominator: int) -> str:
    if value is None:
        return "undefined"
    return f"{value:.3f} ({numerator}/{denominator})"


def _binary_disagreement(expected_status: str, actual_status: str) -> str:
    if expected_status == "PASS" and actual_status == "FAIL":
        return "FP"
    if expected_status == "FAIL" and actual_status == "PASS":
        return "FN"
    return ""


def partition_case_review(case_id: str, actual_rows: list[dict], expected_rows: list[dict]) -> dict:
    """Separate schema and configuration defects from detector-label disagreements.

    A binary label disagreement is a false positive or false negative. It does
    not block metric generation. A resource-set mismatch is a schema error. A
    matching label with a different finding class or score is a configuration
    disagreement. Non-binary disagreements stay out of the confusion matrix.
    """
    actual_keys = {(row["rule_id"], row["resource_id"]) for row in actual_rows}
    expected_keys = {(row["rule_id"], row["resource_id"]) for row in expected_rows}
    schema_errors = []
    if actual_keys != expected_keys:
        schema_errors.append(
            {
                "case_id": case_id,
                "problem": "resource_set_mismatch",
                "actual": sorted(map(str, actual_keys)),
                "expected": sorted(map(str, expected_keys)),
            }
        )
    actual_index = {(row["rule_id"], row["resource_id"]): row for row in actual_rows}
    configuration_errors = []
    prediction_disagreements = []
    non_binary_disagreements = []
    for expected in expected_rows:
        key = (expected["rule_id"], expected["resource_id"])
        found = actual_index.get(key)
        if found is None:
            continue
        actual_status = str(found["assessment_status"])
        expected_status = str(expected["status"])
        if actual_status != expected_status:
            if actual_status in BINARY_LABELS and expected_status in BINARY_LABELS:
                prediction_disagreements.append(
                    {
                        "case_id": case_id,
                        "rule_id": expected["rule_id"],
                        "resource_id": expected["resource_id"],
                        "expected_status": expected_status,
                        "actual_status": actual_status,
                        "classification": _binary_disagreement(expected_status, actual_status),
                    }
                )
            else:
                label = classify_binary_assessment(expected_status, actual_status, metrics=str(expected.get("metrics") or ""))
                non_binary_disagreements.append(
                    {
                        "case_id": case_id,
                        "rule_id": expected["rule_id"],
                        "resource_id": expected["resource_id"],
                        "expected_status": expected_status,
                        "actual_status": actual_status,
                        "exclusion_reason": label["exclusion_reason"],
                    }
                )
            continue
        if found.get("finding_class") != expected.get("finding_class"):
            configuration_errors.append(
                {
                    "case_id": case_id,
                    "rule_id": expected["rule_id"],
                    "problem": "finding_class",
                    "expected": expected.get("finding_class"),
                    "actual": found.get("finding_class"),
                }
            )
        elif expected.get("priority_score") is not None and found.get("priority_score") != expected.get("priority_score"):
            configuration_errors.append(
                {
                    "case_id": case_id,
                    "rule_id": expected["rule_id"],
                    "problem": "priority_score",
                    "expected": expected.get("priority_score"),
                    "actual": found.get("priority_score"),
                }
            )
    return {
        "case_id": case_id,
        "schema_errors": schema_errors,
        "configuration_errors": configuration_errors,
        "prediction_disagreements": prediction_disagreements,
        "non_binary_disagreements": non_binary_disagreements,
    }


def review_blocks_generation(reviews: list[dict]) -> bool:
    """Schema and configuration defects block generation. Wrong binary labels do not."""
    return any(item["schema_errors"] or item["configuration_errors"] for item in reviews)


def main() -> None:
    scope = load_json(SCOPE)
    if scope.get("operator_approved") is not False or scope.get("live_execution_authorised") is not False:
        raise RuntimeError("The EC2 scope is not closed.")
    check_manifest(HASH_MANIFEST, 109)
    check_manifest(S3_MANIFEST, 61)
    check_manifest(VPC_A_MANIFEST, 7)
    specifications = load_json(SPECIFICATIONS)
    expected_document = load_json(EXPECTED)
    expected_by_case = {item["case_id"]: item for item in expected_document["cases"]}
    actual_rows = []
    comparisons = []
    prepared = []
    reviews = []
    for case in specifications["cases"]:
        actual = evaluate_case(case)
        expected_rows = expected_by_case[case["case_id"]]["expected"]
        review = partition_case_review(case["case_id"], actual, expected_rows)
        reviews.append(review)
        compared = compare_case(actual, expected_rows)
        prepared.append((case, actual, expected_rows, compared))
        actual_index = {(row["rule_id"], row["resource_id"]): row for row in actual}
        for item in compared:
            item["case_id"] = case["case_id"]
            found = actual_index.get((item["rule_id"], item["resource_id"]))
            actual_rows.append(
                {
                    "evidence_label": OFFLINE_EVIDENCE_LABEL,
                    "case_id": case["case_id"],
                    "rule_id": item["rule_id"],
                    "resource_id": item["resource_id"],
                    "actual_status": item["actual_status"],
                    "finding_class": "" if found is None else found["finding_class"],
                    "priority_score": "" if found is None or found["priority_score"] is None else found["priority_score"],
                    "priority_band": "" if found is None else found["priority_band"],
                    "exposure": "" if found is None else found["exposure"],
                }
            )
        comparisons.extend(compared)
    blocking = [item for item in reviews if item["schema_errors"] or item["configuration_errors"]]
    if blocking:
        (OUT / "ec2_generator_review.json").write_text(
            json.dumps({"blocked": True, "reviews": blocking}, indent=2) + "\n",
            encoding="utf-8",
        )
        raise RuntimeError(
            "Fixture schema or configuration errors blocked generation. "
            "Binary prediction disagreements are not schema errors and were not the cause."
        )
    timing_rows = []
    for case, actual, _expected_rows, _compared in prepared:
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
        (destination / "actual_outcomes.json").write_text(json.dumps({"evidence_label": OFFLINE_EVIDENCE_LABEL, "outcomes": actual}, indent=2) + "\n", encoding="utf-8")
        (destination / "timing_samples.json").write_text(json.dumps({"warmup_iterations": WARMUP_ITERATIONS, "measured_iterations": MEASURED_ITERATIONS, "samples": measured["samples"]}, indent=2) + "\n", encoding="utf-8")
    included = [row for row in comparisons if row["metrics_inclusion"] == "binary"]
    coverage = assessment_coverage(comparisons)
    prediction_count = sum(len(item["prediction_disagreements"]) for item in reviews)
    metrics = binary_metrics(included)
    by_rule = []
    for rule_id in ("EC2-001", "EC2-002", "EC2-003"):
        subset = [row for row in included if row["rule_id"] == rule_id]
        rule_metrics = binary_metrics(subset)
        by_rule.append(
            {
                "rule_id": rule_id,
                "true_positives": rule_metrics["true_positives"],
                "true_negatives": rule_metrics["true_negatives"],
                "false_positives": rule_metrics["false_positives"],
                "false_negatives": rule_metrics["false_negatives"],
                "recall": rate_text(rule_metrics["recall"], rule_metrics["true_positives"], rule_metrics["true_positives"] + rule_metrics["false_negatives"]),
                "specificity": rate_text(rule_metrics["specificity"], rule_metrics["true_negatives"], rule_metrics["true_negatives"] + rule_metrics["false_positives"]),
            }
        )
    write_csv(OUT / "ec2_actual_results.csv", list(actual_rows[0].keys()), actual_rows)
    write_csv(OUT / "ec2_expected_vs_actual.csv", list(comparisons[0].keys()), comparisons)
    write_csv(
        OUT / "ec2_classification_metrics.csv",
        ["metric", "value"],
        [{"metric": key, "value": metrics[key]} for key in ("true_positives", "true_negatives", "false_positives", "false_negatives", "accuracy", "precision", "recall", "f1_score", "specificity", "false_positive_rate", "false_negative_rate")],
    )
    write_csv(OUT / "ec2_per_rule_metrics.csv", list(by_rule[0].keys()), by_rule)
    write_csv(OUT / "ec2_local_processing_times.csv", list(timing_rows[0].keys()), timing_rows)
    risk_fields = ["case_id", "rule_id", "resource_id", "finding_class", "priority_score", "priority_band", "exposure"]
    risk_rows = [{key: row[key] for key in risk_fields} for row in actual_rows if row["priority_score"] != ""]
    write_csv(OUT / "ec2_risk_findings.csv", risk_fields, risk_rows)
    excluded = sum(row["metrics_inclusion"] == "excluded" for row in comparisons)
    report = f"""# Offline EC2 fixture evaluation

This report describes offline fixtures only. It is not a live AWS accuracy figure. No AWS call was made. `operator_approved` remains false.

The positive class is FAIL and the negative class is PASS. UNKNOWN, ERROR and NOT_APPLICABLE rows stay out of the rates. An error is not counted as a pass.

## Offline classification

Assessment coverage: {coverage['assessments']} assessments, {coverage['binary_included']} binary, {coverage['excluded']} excluded. Binary prediction disagreements retained in the metrics: {prediction_count}. Those disagreements are false positives or false negatives. They do not block generation. A resource-set mismatch is a schema error. A matching label with a different finding class or priority score is a configuration error. Either blocks generation before timing files are written.

Comparable assessments: {len(included)}. Excluded assessments: {excluded}.

| | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| Ground truth FAIL | {metrics['true_positives']} | {metrics['false_negatives']} |
| Ground truth PASS | {metrics['false_positives']} | {metrics['true_negatives']} |

Accuracy {rate_text(metrics['accuracy'], metrics['true_positives'] + metrics['true_negatives'], len(included))}. Precision {rate_text(metrics['precision'], metrics['true_positives'], metrics['true_positives'] + metrics['false_positives'])}. Recall {rate_text(metrics['recall'], metrics['true_positives'], metrics['true_positives'] + metrics['false_negatives'])}. These rates describe the hand-specified fixtures. They do not describe the AWS catalogue.

## Per-rule metrics

| Rule | TP | TN | FP | FN | Recall | Specificity |
| --- | --- | --- | --- | --- | --- | --- |
| EC2-001 | {by_rule[0]['true_positives']} | {by_rule[0]['true_negatives']} | {by_rule[0]['false_positives']} | {by_rule[0]['false_negatives']} | {by_rule[0]['recall']} | {by_rule[0]['specificity']} |
| EC2-002 | {by_rule[1]['true_positives']} | {by_rule[1]['true_negatives']} | {by_rule[1]['false_positives']} | {by_rule[1]['false_negatives']} | {by_rule[1]['recall']} | {by_rule[1]['specificity']} |
| EC2-003 | {by_rule[2]['true_positives']} | {by_rule[2]['true_negatives']} | {by_rule[2]['false_positives']} | {by_rule[2]['false_negatives']} | {by_rule[2]['recall']} | {by_rule[2]['specificity']} |

## Risk prioritisation

Scored rows are FAIL findings only. EC2-001 scores 33 Medium, EC2-002 scores 30 Medium, and EC2-003 scores 23 Low. The contextual cap of 24 does not bind at 23. PASS rows are not scored. The fixtures do not set a production environment, so the production-context weight is absent.

## Local processing time

Each case discarded {WARMUP_ITERATIONS} warm-up iterations and then recorded {MEASURED_ITERATIONS} iterations. The same counts were used for every case. The sample standard deviation uses the n−1 divisor across those iterations. It describes local Python time. It is not AWS latency and it is not a confidence interval. The values are in `ec2_local_processing_times.csv`.

## Live AWS detection time

No live EC2 measurement exists. This section stays empty until a later approval names an instance, a read is taken, and the timing is stored separately from these fixture samples.

## Research limitations

The fixtures are not independent instances. Loopback and site-local IPv6 rows test the written prefix heuristic, not global reachability. A public-address FAIL is a contextual indicator, not evidence of exploitation. Collection errors are excluded from the rates and are not treated as compliance. Live and offline rows are not added together.
"""
    (OUT / "EC2_OFFLINE_EVALUATION.md").write_text(report, encoding="utf-8")
    check_manifest(HASH_MANIFEST, 109)
    check_manifest(S3_MANIFEST, 61)
    check_manifest(VPC_A_MANIFEST, 7)
    print(json.dumps({"comparable": len(included), "excluded": excluded, "tp": metrics["true_positives"], "tn": metrics["true_negatives"], "fp": metrics["false_positives"], "fn": metrics["false_negatives"]}))


if __name__ == "__main__":
    main()
