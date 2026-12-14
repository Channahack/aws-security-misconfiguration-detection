"""Offline evaluation of the three completed controlled S3 experiments.

The script reads saved run directories. It does not call AWS, does not create
a cloud client, and does not modify the source evidence, the detection rules,
or the risk-scoring formula.
"""

from __future__ import annotations

import csv
import hashlib
import json
import statistics
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_UP
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch
from PIL import Image as PILImage

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.aws_security.risk_prioritisation import (  # noqa: E402
    CLASS_SCORE_CAPS,
    DEFAULT_THRESHOLDS,
    DEFAULT_WEIGHTS,
    IMPACT_BY_RULE,
    METHODOLOGY_NOTE,
    RESOURCE_BY_RULE,
    WHY_BANDS_DIFFER,
    band_for_score,
)
from src.aws_security.s3_experiment import aggregate_experiments, load_json  # noqa: E402

OUT = Path(__file__).resolve().parent
FIGURES = OUT / "figures"
RUNS = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "runs"
GROUND = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "s3_expected_outcomes.json"
SCOPE = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "s3_experiment_scope.json"
AGGREGATE_SCRIPT = ROOT / "research_results" / "aws_multiservice" / "aggregate_s3_experiments.py"
HASH_MANIFEST = ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv"
RESTORATION = ROOT / "research_results" / "aws_multiservice" / "evidence" / "S3" / "EXP_S3_04_Secure_Configuration_Restored.png"

RUN_SPECS = (
    ("EXP-S3-A", "20261207T004303Z"),
    ("EXP-S3-B", "20261207T005014Z"),
    ("EXP-S3-C", "20261207T010635Z"),
)
EVIDENCE_FILES = (
    "execution_summary.json",
    "configuration_evidence.json",
    "actual_rule_outcomes.csv",
    "expected_vs_actual.csv",
    "risk_findings.csv",
    "api_performance.csv",
)
RULES = ("S3-001", "S3-002", "S3-003")
MS = Decimal("0.001")
NAVY = "#1B3A4B"
TEAL = "#1F7A6B"
CRIMSON = "#8C2F39"
GOLD = "#C4A35A"
SLATE = "#5C6B73"
SAND = "#E7E1D6"
PAPER = "#F7F5F2"
EXPERIMENT_COLOURS = {"EXP-S3-A": NAVY, "EXP-S3-B": TEAL, "EXP-S3-C": "#A15C07"}

# Transcribed from visual inspection of the restoration screenshot. The script
# does not interpret pixels and does not treat this list as an API result.
RESTORATION_SHOWN = (
    "Properties tab for bucket dissertation-security-lab-20261207",
    "AWS Region Europe (London) eu-west-2",
    "Creation date December 7, 2026, 00:25:53 (UTC+00:00)",
    "Bucket Versioning Enabled",
    "Multi-factor authentication (MFA) delete Disabled",
    "ABAC status Disabled",
    "User-defined tags (3): Environment = Research, Experiment = S3-Versioning, Project = Dissertation",
    "An informational console note about tagging API actions is visible and is not a recorded permission failure",
)
RESTORATION_NOT_SHOWN = (
    "Block Public Access",
    "bucket policy",
    "ACL grants",
    "default encryption",
    "Object Lock",
    "stored object count",
    "static website hosting",
    "transfer acceleration",
    "a scanner execution or an AWS API response",
)

VERIFICATION = {
    "EXP-S3-A": {
        "versioning": "Disabled",
        "S3-001": "PASS",
        "S3-002": "PASS",
        "S3-003": "FAIL",
        "priority_score": "18",
        "priority_band": "Low",
        "end_to_end_ms": Decimal("1528.840"),
        "scored_findings": 1,
    },
    "EXP-S3-B": {
        "versioning": "Enabled",
        "S3-001": "PASS",
        "S3-002": "PASS",
        "S3-003": "PASS",
        "priority_score": "",
        "priority_band": "not_scored",
        "end_to_end_ms": Decimal("1473.575"),
        "scored_findings": 0,
    },
    "EXP-S3-C": {
        "versioning": "Suspended",
        "S3-001": "PASS",
        "S3-002": "PASS",
        "S3-003": "FAIL",
        "priority_score": "18",
        "priority_band": "Low",
        "end_to_end_ms": Decimal("2909.882"),
        "scored_findings": 1,
    },
}


def quant(value: Decimal) -> str:
    return format(value.quantize(MS, rounding=ROUND_HALF_UP), "f")


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load_json_decimal(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"), parse_float=Decimal)


def read_csv(path: Path) -> list[dict[str, str]]:
    with path.open(encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def write_csv(path: Path, rows: list[dict[str, object]]) -> None:
    fieldnames: list[str] = []
    for row in rows:
        for key in row:
            if key not in fieldnames:
                fieldnames.append(key)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: "" if row.get(key) is None else row.get(key) for key in fieldnames})


def json_ready(value):
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(key): json_ready(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [json_ready(item) for item in value]
    return value


def ratio(numerator: int, denominator: int) -> Decimal | None:
    if denominator == 0:
        return None
    return Decimal(numerator) / Decimal(denominator)


def f1_score(precision: Decimal | None, recall: Decimal | None) -> Decimal | None:
    if precision is None or recall is None or precision + recall == 0:
        return None
    return (Decimal(2) * precision * recall) / (precision + recall)


def rate_text(value: Decimal | None, numerator: int, denominator: int) -> str:
    if value is None:
        return "undefined"
    shown = format(value.quantize(Decimal("0.001"), rounding=ROUND_HALF_UP), "f")
    return f"{shown} ({numerator}/{denominator})"


def describe(values: list[Decimal]) -> dict[str, str]:
    ordered = sorted(values)
    middle = ordered[len(ordered) // 2] if len(ordered) % 2 else (ordered[len(ordered) // 2 - 1] + ordered[len(ordered) // 2]) / 2
    deviation = statistics.stdev(values) if len(values) >= 2 else None
    return {
        "n": str(len(values)),
        "mean_ms": quant(sum(values) / Decimal(len(values))),
        "median_ms": quant(middle),
        "minimum_ms": quant(min(values)),
        "maximum_ms": quant(max(values)),
        "range_ms": quant(max(values) - min(values)),
        "sample_standard_deviation_ms": "" if deviation is None else quant(deviation),
    }


def source_paths() -> list[Path]:
    paths: list[Path] = []
    for experiment_id, stamp in RUN_SPECS:
        directory = RUNS / experiment_id / stamp
        for name in EVIDENCE_FILES:
            paths.append(directory / name)
    return paths


def hash_sources() -> dict[str, str]:
    return {str(path.relative_to(ROOT)).replace("\\", "/"): sha256_file(path) for path in source_paths()}


def load_runs() -> list[dict]:
    loaded = []
    for experiment_id, stamp in RUN_SPECS:
        directory = RUNS / experiment_id / stamp
        missing = [name for name in EVIDENCE_FILES if not (directory / name).is_file()]
        if missing:
            raise FileNotFoundError(f"{directory} is missing {', '.join(missing)}")
        summary = load_json_decimal(directory / "execution_summary.json")
        configuration = load_json_decimal(directory / "configuration_evidence.json")
        loaded.append(
            {
                "experiment_id": experiment_id,
                "stamp": stamp,
                "directory": directory,
                "summary": summary,
                "configuration": configuration,
                "actual": read_csv(directory / "actual_rule_outcomes.csv"),
                "comparison": read_csv(directory / "expected_vs_actual.csv"),
                "risk": read_csv(directory / "risk_findings.csv"),
                "api": read_csv(directory / "api_performance.csv"),
            }
        )
    return loaded


def scored_rows(run: dict) -> list[dict[str, str]]:
    return [row for row in run["risk"] if row.get("priority_score")]


def actual_status(run: dict, rule_id: str) -> str:
    matches = [row["assessment_status"] for row in run["actual"] if row["rule_id"] == rule_id]
    if len(matches) != 1:
        raise ValueError(f"{run['experiment_id']} has {len(matches)} rows for {rule_id}")
    return matches[0]


def check_runs(runs: list[dict]) -> list[dict[str, str]]:
    checks: list[dict[str, str]] = []

    def add(name: str, expected: str, observed: str) -> None:
        checks.append(
            {
                "check": name,
                "expected": expected,
                "observed": observed,
                "match": "yes" if expected == observed else "no",
            }
        )

    for run in runs:
        experiment_id = run["experiment_id"]
        summary = run["summary"]
        configuration = run["configuration"]
        target = VERIFICATION[experiment_id]
        prefix = experiment_id
        add(f"{prefix} authenticated", "authenticated", str(summary["identity"]["status"]))
        add(f"{prefix} account matched", "True", str(summary["identity"]["account_matched"]))
        add(f"{prefix} scanner user", "dissertation-scanner", str(summary["identity"]["user_name"]))
        add(f"{prefix} region", "eu-west-2", str(summary["region"]))
        add(f"{prefix} bucket", "dissertation-security-lab-20261207", str(summary["bucket_name"]))
        add(f"{prefix} observation status", "observed", str(summary["observation_status_at_run"]))
        add(f"{prefix} expected versioning", target["versioning"], str(summary["versioning_expected"]))
        add(f"{prefix} observed versioning", target["versioning"], str(summary["versioning_observed"]))
        add(f"{prefix} configuration versioning", target["versioning"], str(configuration["observed_versioning"]))
        add(f"{prefix} valid for accuracy", "True", str(summary["valid_for_accuracy"]))
        add(f"{prefix} invalid reason empty", "", str(summary["invalid_reason"]))
        add(f"{prefix} live evidence", "True", str(summary["live_aws_evidence"]))
        for rule_id in RULES:
            add(f"{prefix} {rule_id}", target[rule_id], actual_status(run, rule_id))
            compared = next(row for row in run["comparison"] if row["rule_id"] == rule_id)
            add(f"{prefix} {rule_id} comparison", target[rule_id], compared["actual_status"])
            add(f"{prefix} {rule_id} expected label", target[rule_id], compared["expected_status"])
        scored = scored_rows(run)
        add(f"{prefix} scored finding count", str(target["scored_findings"]), str(len(scored)))
        if target["scored_findings"]:
            add(f"{prefix} priority score", target["priority_score"], scored[0]["priority_score"])
            add(f"{prefix} priority band", target["priority_band"], scored[0]["priority_band"])
            add(f"{prefix} finding class", "control_gap", scored[0]["finding_class"])
            add(f"{prefix} cap applied", "", scored[0]["priority_cap_applied"])
        else:
            add(f"{prefix} all bands unscored", "yes", "yes" if all(row["priority_band"] == "not_scored" for row in run["risk"]) else "no")
        add(f"{prefix} end-to-end ms", quant(target["end_to_end_ms"]), quant(summary["end_to_end_ms"]))
        api_sum = sum(Decimal(row["elapsed_ms"]) for row in run["api"])
        add(f"{prefix} API sum matches summary", quant(summary["api_duration_sum_ms"]), quant(api_sum))
        stages = (
            summary["authentication_ms"]
            + summary["configuration_collection_ms"]
            + summary["rule_evaluation_ms"]
            + summary["risk_scoring_ms"]
        )
        residual = summary["end_to_end_ms"] - stages
        add(f"{prefix} residual non-negative", "yes", "yes" if residual >= 0 else "no")
        block = configuration["public_access_block"]
        flags_enabled = all(block.get(flag) is True for flag in ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"))
        add(f"{prefix} bucket BPA fully enabled", "True", str(flags_enabled))
        add(f"{prefix} policy absent", "True", str(configuration["policy_absent"]))
        add(f"{prefix} policy error empty", "None", str(configuration["policy_error"]))
        add(f"{prefix} account BPA absent", "True", str(configuration["account_public_access_block"]["absent"]))
        add(f"{prefix} account BPA error empty", "None", str(configuration["account_public_access_block"]["error"]))
        add(f"{prefix} encryption", "AES256", str(configuration["encryption_algorithm"]))
        add(f"{prefix} public ACL grant", "False", str(summary["public_acl_grant_seen"]))
        unexpected = [
            row for row in run["api"] if row["outcome"] == "error" and row["error_class"] != "not_found"
        ]
        add(f"{prefix} unexpected API errors", "0", str(len(unexpected)))
        denied = [row for row in run["api"] if row["error_class"] == "access_denied"]
        add(f"{prefix} access denied", "0", str(len(denied)))
    return checks


def classification_block(rows: list[dict[str, str]]) -> dict:
    counts = {"TP": 0, "TN": 0, "FP": 0, "FN": 0}
    for row in rows:
        label = row["classification"]
        if label not in counts:
            raise ValueError(f"Unexpected classification {label}")
        counts[label] += 1
    true_positive = counts["TP"]
    true_negative = counts["TN"]
    false_positive = counts["FP"]
    false_negative = counts["FN"]
    precision = ratio(true_positive, true_positive + false_positive)
    recall = ratio(true_positive, true_positive + false_negative)
    specificity = ratio(true_negative, true_negative + false_positive)
    return {
        "true_positives": true_positive,
        "true_negatives": true_negative,
        "false_positives": false_positive,
        "false_negatives": false_negative,
        "assessments": true_positive + true_negative + false_positive + false_negative,
        "accuracy": ratio(true_positive + true_negative, true_positive + true_negative + false_positive + false_negative),
        "precision": precision,
        "recall": recall,
        "f1_score": f1_score(precision, recall),
        "specificity": specificity,
        "false_positive_rate": ratio(false_positive, false_positive + true_negative),
        "false_negative_rate": ratio(false_negative, false_negative + true_positive),
        "positive_ground_truth": true_positive + false_negative,
        "negative_ground_truth": true_negative + false_positive,
        "agreement": sum(1 for row in rows if row["match"] == "yes"),
    }


def per_rule(rows: list[dict[str, str]]) -> list[dict]:
    grouped: dict[str, list[dict[str, str]]] = defaultdict(list)
    for row in rows:
        grouped[row["rule_id"]].append(row)
    results = []
    for rule_id in RULES:
        block = classification_block(grouped[rule_id])
        note = ""
        if block["positive_ground_truth"] == 0:
            note = "No positive ground-truth case. Positive-class recall, false-negative rate, precision and F1 are undefined."
        block["rule_id"] = rule_id
        block["note"] = note
        results.append(block)
    return results


def timing_block(runs: list[dict]) -> dict:
    by_experiment = []
    for run in runs:
        summary = run["summary"]
        stages = (
            summary["authentication_ms"]
            + summary["configuration_collection_ms"]
            + summary["rule_evaluation_ms"]
            + summary["risk_scoring_ms"]
        )
        residual = summary["end_to_end_ms"] - stages
        non_sts = [row for row in run["api"] if row["service"] != "sts"]
        collection_api = sum(Decimal(row["elapsed_ms"]) for row in non_sts)
        by_experiment.append(
            {
                "experiment_id": run["experiment_id"],
                "authentication_ms": summary["authentication_ms"],
                "configuration_collection_ms": summary["configuration_collection_ms"],
                "rule_evaluation_ms": summary["rule_evaluation_ms"],
                "risk_scoring_ms": summary["risk_scoring_ms"],
                "inter_stage_residual_ms": residual,
                "end_to_end_ms": summary["end_to_end_ms"],
                "api_duration_sum_ms": summary["api_duration_sum_ms"],
                "collection_share": summary["configuration_collection_ms"] / summary["end_to_end_ms"],
                "collection_minus_named_api_ms": summary["configuration_collection_ms"] - collection_api,
                "end_to_end_minus_api_sum_ms": summary["end_to_end_ms"] - summary["api_duration_sum_ms"],
            }
        )
    measures = {
        "end_to_end": [item["end_to_end_ms"] for item in by_experiment],
        "authentication": [item["authentication_ms"] for item in by_experiment],
        "configuration_collection": [item["configuration_collection_ms"] for item in by_experiment],
        "rule_evaluation": [item["rule_evaluation_ms"] for item in by_experiment],
        "risk_scoring": [item["risk_scoring_ms"] for item in by_experiment],
        "inter_stage_residual": [item["inter_stage_residual_ms"] for item in by_experiment],
        "api_duration_sum": [item["api_duration_sum_ms"] for item in by_experiment],
    }
    summary = {name: describe(values) for name, values in measures.items()}
    call_keys = [(row["call_index"], row["service"], row["operation"]) for row in runs[0]["api"]]
    api_rows = []
    increases = []
    classes_identical = True
    for call_index, service, operation in call_keys:
        triple = []
        for run in runs:
            row = next(item for item in run["api"] if item["call_index"] == call_index and item["service"] == service and item["operation"] == operation)
            triple.append(row)
            api_rows.append(
                {
                    "experiment_id": run["experiment_id"],
                    "versioning_observed": str(run["summary"]["versioning_observed"]),
                    "call_index": row["call_index"],
                    "service": row["service"],
                    "operation": row["operation"],
                    "outcome": row["outcome"],
                    "error_class": row["error_class"],
                    "elapsed_ms": row["elapsed_ms"],
                }
            )
        if not (triple[0]["outcome"] == triple[1]["outcome"] == triple[2]["outcome"] and triple[0]["error_class"] == triple[1]["error_class"] == triple[2]["error_class"]):
            classes_identical = False
        delta = Decimal(triple[2]["elapsed_ms"]) - Decimal(triple[0]["elapsed_ms"])
        increases.append(
            {
                "call_index": call_index,
                "operation": operation,
                "service": service,
                "label": f"{service} {operation}",
                "experiment_a_ms": Decimal(triple[0]["elapsed_ms"]),
                "experiment_b_ms": Decimal(triple[1]["elapsed_ms"]),
                "experiment_c_ms": Decimal(triple[2]["elapsed_ms"]),
                "c_minus_a_ms": delta,
                "outcome": triple[0]["outcome"],
                "error_class": triple[0]["error_class"],
            }
        )
    increases.sort(key=lambda item: item["c_minus_a_ms"], reverse=True)
    return {
        "by_experiment": by_experiment,
        "summary": summary,
        "api_rows": api_rows,
        "operation_comparison": increases,
        "outcome_classes_identical": classes_identical,
    }


def risk_block() -> dict:
    resource_weight = Decimal(DEFAULT_WEIGHTS[RESOURCE_BY_RULE["S3-003"]])
    impact_weight = Decimal(DEFAULT_WEIGHTS[IMPACT_BY_RULE["S3-003"]])
    raw = resource_weight + impact_weight
    cap = Decimal(CLASS_SCORE_CAPS["control_gap"])
    score = min(raw, cap)
    low, high = next((item[1], item[2]) for item in DEFAULT_THRESHOLDS if item[0] == "Low")
    return {
        "resource_component": RESOURCE_BY_RULE["S3-003"],
        "resource_weight": int(resource_weight),
        "impact_component": IMPACT_BY_RULE["S3-003"],
        "impact_weight": int(impact_weight),
        "raw_score": int(raw),
        "control_gap_cap": int(cap),
        "cap_applied": raw > cap,
        "formula_score": int(score),
        "formula_band": band_for_score(int(score)),
        "low_band_lower": low,
        "low_band_upper": high,
        "methodology_note": METHODOLOGY_NOTE,
        "why_bands_differ": WHY_BANDS_DIFFER,
    }


def restoration_block() -> dict:
    if not RESTORATION.is_file():
        return {"status": "pending", "path": str(RESTORATION.relative_to(ROOT)).replace("\\", "/")}
    return {
        "status": "present",
        "path": str(RESTORATION.relative_to(ROOT)).replace("\\", "/"),
        "sha256": sha256_file(RESTORATION),
        "bytes": RESTORATION.stat().st_size,
        "shown": list(RESTORATION_SHOWN),
        "not_shown": list(RESTORATION_NOT_SHOWN),
        "api_verified": False,
    }


def protected_rows() -> list[dict[str, str]]:
    rows = []
    for row in read_csv(HASH_MANIFEST):
        path = ROOT / row["relative_path"]
        actual = sha256_file(path)
        size = path.stat().st_size
        rows.append(
            {
                "category": row["category"],
                "relative_path": row["relative_path"],
                "expected_sha256": row["sha256"],
                "actual_sha256": actual,
                "expected_bytes": row["bytes"],
                "actual_bytes": str(size),
                "match": "yes" if actual == row["sha256"] and str(size) == row["bytes"] else "no",
            }
        )
    return rows


def metric_rows(block: dict, scope: str) -> list[dict[str, object]]:
    definitions = [
        ("true_positives", block["true_positives"], block["true_positives"], 1, "Scanner FAIL and ground truth FAIL"),
        ("true_negatives", block["true_negatives"], block["true_negatives"], 1, "Scanner PASS and ground truth PASS"),
        ("false_positives", block["false_positives"], block["false_positives"], 1, "Scanner FAIL and ground truth PASS"),
        ("false_negatives", block["false_negatives"], block["false_negatives"], 1, "Scanner PASS and ground truth FAIL"),
        ("accuracy", block["accuracy"], block["true_positives"] + block["true_negatives"], block["assessments"], "(TP + TN) / all comparable assessments"),
        ("precision", block["precision"], block["true_positives"], block["true_positives"] + block["false_positives"], "TP / (TP + FP). Undefined when no positive prediction was made."),
        ("recall", block["recall"], block["true_positives"], block["true_positives"] + block["false_negatives"], "TP / (TP + FN). Undefined when the ground truth has no positive case."),
        ("f1_score", block["f1_score"], "", "", "Harmonic mean of precision and recall. Undefined when either rate is undefined or both are zero."),
        ("specificity", block["specificity"], block["true_negatives"], block["true_negatives"] + block["false_positives"], "TN / (TN + FP)."),
        ("false_positive_rate", block["false_positive_rate"], block["false_positives"], block["false_positives"] + block["true_negatives"], "FP / (FP + TN)."),
        ("false_negative_rate", block["false_negative_rate"], block["false_negatives"], block["false_negatives"] + block["true_positives"], "FN / (FN + TP). Undefined when the ground truth has no positive case."),
        ("assessment_coverage", ratio(block["assessments"], 9), block["assessments"], 9, "Comparable repeated assessments divided by the nine pre-registered assessments of one bucket."),
        ("agreement", ratio(block["agreement"], block["assessments"]), block["agreement"], block["assessments"], "Assessments whose expected and actual labels match."),
    ]
    output = []
    for name, value, numerator, denominator, definition in definitions:
        if name in {"true_positives", "true_negatives", "false_positives", "false_negatives"}:
            shown = str(value)
        elif value is None:
            shown = "undefined"
        elif isinstance(value, Decimal):
            shown = format(value.quantize(Decimal("0.001"), rounding=ROUND_HALF_UP), "f")
        else:
            shown = str(value)
        output.append(
            {
                "scope": scope,
                "metric": name,
                "value": shown,
                "numerator": "" if numerator == "" else numerator,
                "denominator": "" if denominator == "" else denominator,
                "definition": definition,
                "positive_class": "FAIL",
                "negative_class": "PASS",
                "sample_note": "Nine repeated assessments of one bucket across three versioning states. Not nine independent resources.",
            }
        )
    return output


def build_tables(runs, comparisons, pooled, rules, timing, hashes_before, protected) -> dict[str, list[dict]]:
    summary_rows = []
    for run, times in zip(runs, timing["by_experiment"]):
        summary_rows.append(
            {
                "experiment_id": run["experiment_id"],
                "run_stamp": run["stamp"],
                "started_at_utc": run["summary"]["started_at_utc"],
                "finished_at_utc": run["summary"]["finished_at_utc"],
                "identity_status": run["summary"]["identity"]["status"],
                "user_name": run["summary"]["identity"]["user_name"],
                "account_matched": run["summary"]["identity"]["account_matched"],
                "region": run["summary"]["region"],
                "bucket_name": run["summary"]["bucket_name"],
                "observation_status": run["summary"]["observation_status_at_run"],
                "versioning_expected": run["summary"]["versioning_expected"],
                "versioning_observed": run["summary"]["versioning_observed"],
                "valid_for_accuracy": run["summary"]["valid_for_accuracy"],
                "S3-001": actual_status(run, "S3-001"),
                "S3-002": actual_status(run, "S3-002"),
                "S3-003": actual_status(run, "S3-003"),
                "scored_findings": len(scored_rows(run)),
                "priority_score": scored_rows(run)[0]["priority_score"] if scored_rows(run) else "",
                "priority_band": scored_rows(run)[0]["priority_band"] if scored_rows(run) else "",
                "authentication_ms": quant(times["authentication_ms"]),
                "configuration_collection_ms": quant(times["configuration_collection_ms"]),
                "rule_evaluation_ms": quant(times["rule_evaluation_ms"]),
                "risk_scoring_ms": quant(times["risk_scoring_ms"]),
                "inter_stage_residual_ms": quant(times["inter_stage_residual_ms"]),
                "end_to_end_ms": quant(times["end_to_end_ms"]),
                "api_duration_sum_ms": quant(times["api_duration_sum_ms"]),
                "policy_absent": run["configuration"]["policy_absent"],
                "account_public_access_block_absent": run["configuration"]["account_public_access_block"]["absent"],
                "encryption_algorithm": run["configuration"]["encryption_algorithm"],
                "public_acl_grant_seen": run["summary"]["public_acl_grant_seen"],
            }
        )
    combined = []
    for run in runs:
        for row in sorted(run["comparison"], key=lambda item: item["rule_id"]):
            combined.append({"run_stamp": run["stamp"], **row})
    confusion = [
        {"ground_truth_class": "FAIL", "scanner_class": "FAIL", "count": pooled["true_positives"], "cell": "TP"},
        {"ground_truth_class": "FAIL", "scanner_class": "PASS", "count": pooled["false_negatives"], "cell": "FN"},
        {"ground_truth_class": "PASS", "scanner_class": "FAIL", "count": pooled["false_positives"], "cell": "FP"},
        {"ground_truth_class": "PASS", "scanner_class": "PASS", "count": pooled["true_negatives"], "cell": "TN"},
    ]
    per_rule_rows = []
    for block in rules:
        per_rule_rows.append(
            {
                "rule_id": block["rule_id"],
                "assessments": block["assessments"],
                "true_positives": block["true_positives"],
                "true_negatives": block["true_negatives"],
                "false_positives": block["false_positives"],
                "false_negatives": block["false_negatives"],
                "agreement_count": block["agreement"],
                "positive_ground_truth_count": block["positive_ground_truth"],
                "accuracy": rate_text(block["accuracy"], block["true_positives"] + block["true_negatives"], block["assessments"]),
                "precision": rate_text(block["precision"], block["true_positives"], block["true_positives"] + block["false_positives"]),
                "recall": rate_text(block["recall"], block["true_positives"], block["true_positives"] + block["false_negatives"]),
                "f1_score": "undefined" if block["f1_score"] is None else format(block["f1_score"].quantize(Decimal("0.001"), rounding=ROUND_HALF_UP), "f"),
                "specificity": rate_text(block["specificity"], block["true_negatives"], block["true_negatives"] + block["false_positives"]),
                "false_positive_rate": rate_text(block["false_positive_rate"], block["false_positives"], block["false_positives"] + block["true_negatives"]),
                "false_negative_rate": rate_text(block["false_negative_rate"], block["false_negatives"], block["false_negatives"] + block["true_positives"]),
                "note": block["note"],
            }
        )
    time_rows = []
    for measure, stats in timing["summary"].items():
        time_rows.append({"measure": measure, "unit": "ms", "divisor": "n-1 for the sample standard deviation", **stats})
    stage_rows = []
    for item in timing["by_experiment"]:
        end_to_end = item["end_to_end_ms"]
        for stage, key in (
            ("authentication", "authentication_ms"),
            ("configuration_collection", "configuration_collection_ms"),
            ("rule_evaluation", "rule_evaluation_ms"),
            ("risk_scoring", "risk_scoring_ms"),
            ("inter_stage_residual", "inter_stage_residual_ms"),
        ):
            duration = item[key]
            stage_rows.append(
                {
                    "experiment_id": item["experiment_id"],
                    "stage": stage,
                    "duration_ms": quant(duration),
                    "percent_of_end_to_end": quant((duration / end_to_end) * Decimal(100)),
                    "partition_note": "These five rows sum to the recorded end-to-end time. The API duration sum is a separate measurement and is not one of these stages.",
                }
            )
    risk_rows = []
    for run in runs:
        for row in run["risk"]:
            risk_rows.append(
                {
                    "experiment_id": run["experiment_id"],
                    "versioning_observed": run["summary"]["versioning_observed"],
                    "rule_id": row["rule_id"],
                    "assessment_status": row["assessment_status"],
                    "finding_class": row["finding_class"],
                    "priority_score": row["priority_score"],
                    "priority_band": row["priority_band"],
                    "priority_cap_applied": row["priority_cap_applied"],
                }
            )
    inventory = []
    for path in source_paths():
        relative = str(path.relative_to(ROOT)).replace("\\", "/")
        inventory.append(
            {
                "relative_path": relative,
                "sha256": hashes_before[relative],
                "bytes": path.stat().st_size,
                "role": "original controlled-experiment evidence",
            }
        )
    if RESTORATION.is_file():
        inventory.append(
            {
                "relative_path": str(RESTORATION.relative_to(ROOT)).replace("\\", "/"),
                "sha256": sha256_file(RESTORATION),
                "bytes": RESTORATION.stat().st_size,
                "role": "console screenshot of a later versioning setting; not a scanner run",
            }
        )
    return {
        "experiment_summary": summary_rows,
        "combined_expected_vs_actual": combined,
        "classification_metrics": metric_rows(pooled, "pooled"),
        "confusion_matrix": confusion,
        "per_rule_metrics": per_rule_rows,
        "detection_time_summary": time_rows,
        "processing_stage_breakdown": stage_rows,
        "api_performance_combined": timing["api_rows"],
        "risk_prioritisation_results": risk_rows,
        "evidence_inventory": inventory,
        "protected_hash_verification": protected,
    }


def apply_style() -> None:
    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 11,
            "axes.titlesize": 13,
            "axes.labelsize": 11,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "axes.edgecolor": NAVY,
            "axes.labelcolor": NAVY,
            "xtick.color": NAVY,
            "ytick.color": NAVY,
            "text.color": NAVY,
            "axes.spines.top": False,
            "axes.spines.right": False,
            "svg.fonttype": "none",
        }
    )


def save_figure(figure: plt.Figure, stem: str) -> None:
    figure.savefig(FIGURES / f"{stem}.png", dpi=300, bbox_inches="tight", facecolor="white")
    figure.savefig(FIGURES / f"{stem}.svg", bbox_inches="tight", facecolor="white")
    plt.close(figure)


def draw_box(axis, x, y, width, height, text, face) -> None:
    patch = FancyBboxPatch(
        (x, y),
        width,
        height,
        boxstyle="round,pad=0.012,rounding_size=0.02",
        facecolor=face,
        edgecolor=NAVY,
        linewidth=1.2,
        mutation_aspect=0.6,
    )
    axis.add_patch(patch)
    axis.text(x + width / 2, y + height / 2, text, ha="center", va="center", fontsize=8.5, color="white", linespacing=1.35)


def figure_methodology() -> None:
    figure, axis = plt.subplots(figsize=(12.6, 5.0))
    axis.set_xlim(0, 1)
    axis.set_ylim(0, 1)
    axis.axis("off")
    boxes = [
        (0.02, "1  Console change\nOperator sets versioning.\nThe scanner does not write."),
        (0.22, "2  Ground truth\nState and labels are\nrecorded before the scan."),
        (0.42, "3  Read-only collection\nIdentity, named bucket,\nand account block."),
        (0.62, "4  Existing evaluator\nS3-001, S3-002, S3-003\nand the multi-service score."),
        (0.82, "5  Saved comparison\nThis evaluation reads\nthe three completed runs."),
    ]
    for x, text in boxes:
        draw_box(axis, x, 0.36, 0.15, 0.38, text, NAVY if x < 0.7 else TEAL)
    for left, right in zip(boxes, boxes[1:]):
        axis.add_patch(FancyArrowPatch((left[0] + 0.155, 0.55), (right[0] - 0.005, 0.55), arrowstyle="-|>", mutation_scale=11, color=GOLD, linewidth=1.3))
    axis.text(0.5, 0.86, "Controlled S3 experimental method", ha="center", fontsize=14, color=NAVY)
    axis.text(
        0.5,
        0.18,
        "One bucket, dissertation-security-lab-20261207, in eu-west-2.\nThree repeated versioning states. Nine rule assessments. No object body was read.",
        ha="center",
        va="center",
        fontsize=9,
        color=SLATE,
    )
    save_figure(figure, "fig_s3_methodology")


def figure_heatmap(runs: list[dict]) -> None:
    figure, axis = plt.subplots(figsize=(8.4, 5.2))
    matrix = []
    annotations = []
    for run in runs:
        row = []
        notes = []
        for rule_id in RULES:
            compared = next(item for item in run["comparison"] if item["rule_id"] == rule_id)
            row.append(1 if compared["actual_status"] == "FAIL" else 0)
            notes.append(f"{compared['actual_status']}\n{compared['classification']}\nexpected {compared['expected_status']}")
        matrix.append(row)
        annotations.append(notes)
    image = axis.imshow(matrix, cmap=matplotlib.colors.ListedColormap([TEAL, CRIMSON]), vmin=0, vmax=1, aspect="auto")
    image.set_clim(0, 1)
    axis.set_xticks(range(3), ["S3-001\nPublic access", "S3-002\nEncryption", "S3-003\nVersioning"])
    axis.set_yticks(
        range(3),
        [f"{run['experiment_id']}\n{run['summary']['versioning_observed']}" for run in runs],
    )
    for i, notes in enumerate(annotations):
        for j, note in enumerate(notes):
            axis.text(j, i, note, ha="center", va="center", color="white", fontsize=8.5, linespacing=1.35)
    axis.set_title("Expected and actual rule outcomes\nNine repeated assessments of one bucket", pad=12)
    axis.spines[:].set_visible(False)
    axis.tick_params(length=0)
    save_figure(figure, "fig_s3_outcome_heatmap")


def figure_confusion(pooled: dict) -> None:
    figure, axis = plt.subplots(figsize=(6.8, 5.4))
    values = [
        [pooled["true_positives"], pooled["false_negatives"]],
        [pooled["false_positives"], pooled["true_negatives"]],
    ]
    labels = [["True positive", "False negative"], ["False positive", "True negative"]]
    axis.imshow([[0, 1], [1, 2]], cmap=matplotlib.colors.ListedColormap([CRIMSON, SAND, TEAL]), vmin=0, vmax=2)
    axis.set_xticks([0, 1], ["Scanner FAIL", "Scanner PASS"])
    axis.set_yticks([0, 1], ["Ground truth FAIL", "Ground truth PASS"])
    for i in range(2):
        for j in range(2):
            axis.text(j, i, f"{labels[i][j]}\n{values[i][j]}", ha="center", va="center", color=NAVY, fontsize=12)
    axis.set_title("Confusion matrix for the repeated S3 sample\nPositive class: FAIL. One bucket, three states.", pad=12)
    axis.tick_params(length=0)
    save_figure(figure, "fig_s3_confusion_matrix")


def figure_performance(pooled: dict) -> None:
    figure, axes = plt.subplots(1, 2, figsize=(11.2, 5.2))
    counts = [pooled["true_positives"], pooled["true_negatives"], pooled["false_positives"], pooled["false_negatives"]]
    count_labels = ["TP", "TN", "FP", "FN"]
    axes[0].bar(count_labels, counts, color=[CRIMSON, TEAL, GOLD, SLATE])
    axes[0].set_ylabel("Assessments")
    axes[0].set_title("Pooled counts")
    axes[0].set_ylim(0, 9)
    for index, value in enumerate(counts):
        axes[0].text(index, value + 0.2, str(value), ha="center", color=NAVY)
    rate_names = ["Accuracy", "Precision", "Recall", "F1", "Specificity"]
    rate_values = [pooled["accuracy"], pooled["precision"], pooled["recall"], pooled["f1_score"], pooled["specificity"]]
    shown = [float(value) if value is not None else 0 for value in rate_values]
    axes[1].bar(rate_names, shown, color=NAVY)
    axes[1].set_ylim(0, 1.25)
    axes[1].tick_params(axis="x", rotation=20)
    axes[1].set_ylabel("Within-sample rate")
    axes[1].set_title("Defined pooled rates")
    for index, value in enumerate(rate_values):
        label = "undefined" if value is None else format(value.quantize(Decimal("0.001"), rounding=ROUND_HALF_UP), "f")
        axes[1].text(index, 1.05 if value is None else min(float(value) + 0.04, 1.18), label, ha="center", fontsize=8, color=NAVY)
    figure.suptitle("Classification performance is a within-sample description, not a general AWS accuracy claim", fontsize=11, color=NAVY)
    figure.text(0.5, 0.02, "Nine repeated assessments of one bucket. Positive class: FAIL. TP true positive, TN true negative, FP false positive, FN false negative.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.18, top=0.82, wspace=0.28)
    save_figure(figure, "fig_s3_classification_performance")


def figure_end_to_end(timing: dict) -> None:
    figure, axis = plt.subplots(figsize=(7.6, 4.8))
    labels = []
    values = []
    colours = []
    for item in timing["by_experiment"]:
        labels.append(item["experiment_id"])
        values.append(float(item["end_to_end_ms"]))
        colours.append(EXPERIMENT_COLOURS[item["experiment_id"]])
    axis.bar(labels, values, color=colours, width=0.62)
    offset = max(values) * 0.04
    for index, value in enumerate(values):
        axis.text(index, value + offset, f"{value:.3f} ms", ha="center", fontsize=9)
    median = statistics.median(values)
    axis.axhline(median, color=SLATE, linestyle="--", linewidth=1, label=f"Median of three runs ({median:.3f} ms)")
    axis.set_ylabel("End-to-end time (ms)")
    axis.set_title("Recorded end-to-end detection time")
    axis.legend(frameon=False, loc="upper left")
    axis.set_ylim(0, max(values) * 1.22)
    figure.text(0.5, 0.01, "n = 3 repeated runs of one bucket. Sample dispersion is described in the table, not drawn as an inferential interval.", ha="center", fontsize=8, color=SLATE)
    save_figure(figure, "fig_s3_end_to_end_time")


def figure_stages(timing: dict) -> None:
    figure, axis = plt.subplots(figsize=(8.2, 5.0))
    stages = [
        ("authentication_ms", "Authentication", NAVY),
        ("configuration_collection_ms", "Configuration collection", TEAL),
        ("rule_evaluation_ms", "Rule evaluation", GOLD),
        ("risk_scoring_ms", "Risk scoring", SLATE),
        ("inter_stage_residual_ms", "Residual inside end-to-end", "#C8B89A"),
    ]
    labels = [item["experiment_id"] for item in timing["by_experiment"]]
    bottoms = [0.0] * len(labels)
    for key, label, colour in stages:
        heights = [float(item[key]) for item in timing["by_experiment"]]
        axis.bar(labels, heights, bottom=bottoms, color=colour, label=label, width=0.62)
        bottoms = [base + height for base, height in zip(bottoms, heights)]
    axis.set_ylabel("Duration (ms)")
    axis.set_title("Processing-stage composition of end-to-end time\nRule evaluation and risk scoring remain below 1 ms")
    axis.legend(frameon=False, bbox_to_anchor=(1.02, 1), loc="upper left")
    figure.text(0.46, 0.01, "The API duration sum is not a stack segment. n = 3 repeated runs.", ha="center", fontsize=8, color=SLATE)
    save_figure(figure, "fig_s3_stage_breakdown")


def figure_api(timing: dict) -> None:
    figure, axis = plt.subplots(figsize=(12.2, 6.2))
    ordered = sorted(timing["operation_comparison"], key=lambda item: int(item["call_index"]))
    short = {
        ("sts", "get_caller_identity"): "GetCaller\nIdentity",
        ("s3", "get_bucket_location"): "GetBucket\nLocation",
        ("s3", "get_public_access_block"): "Bucket\npublic block",
        ("s3", "get_bucket_policy_status"): "Policy\nstatus",
        ("s3", "get_bucket_policy"): "Bucket\npolicy",
        ("s3", "get_bucket_acl"): "Bucket\nACL",
        ("s3", "get_bucket_encryption"): "Encryption\nconfiguration",
        ("s3", "get_bucket_versioning"): "Bucket\nversioning",
        ("s3control", "get_public_access_block"): "Account\npublic block",
    }
    operations = [short[(item["service"], item["operation"])] for item in ordered]
    width = 0.24
    positions = list(range(len(operations)))
    series = (
        ("EXP-S3-A", "experiment_a_ms", NAVY),
        ("EXP-S3-B", "experiment_b_ms", TEAL),
        ("EXP-S3-C", "experiment_c_ms", "#A15C07"),
    )
    for offset, (label, key, colour) in enumerate(series):
        heights = [float(item[key]) for item in ordered]
        axis.bar([position + (offset - 1) * width for position in positions], heights, width=width, color=colour, label=label)
    axis.set_xticks(positions, operations, fontsize=8)
    axis.set_ylabel("Elapsed time (ms)")
    axis.set_title("Recorded API elapsed time by operation")
    axis.legend(frameon=False, ncol=3, loc="upper left")
    figure.text(0.5, 0.02, "Calls are shown in recorded order. Outcome class was the same across runs. n = 3. No network cause is inferred.", ha="center", fontsize=8, color=SLATE)
    figure.subplots_adjust(bottom=0.18, top=0.88)
    save_figure(figure, "fig_s3_api_latency")


def figure_transition(runs: list[dict], restoration: dict) -> None:
    figure, axis = plt.subplots(figsize=(11.2, 4.6))
    axis.set_xlim(0, 1)
    axis.set_ylim(0, 1)
    axis.axis("off")
    nodes = []
    for index, run in enumerate(runs):
        scored = scored_rows(run)
        if scored:
            detail = f"S3-003 control gap\nscore {scored[0]['priority_score']}  {scored[0]['priority_band']}"
            face = CRIMSON
        else:
            detail = "No scored finding"
            face = TEAL
        nodes.append((0.05 + index * 0.24, f"{run['experiment_id']}\nVersioning {run['summary']['versioning_observed']}\n{detail}", face))
    if restoration["status"] == "present":
        nodes.append((0.77, "Screenshot only\nVersioning Enabled\nNot an API scan", SLATE))
    else:
        nodes.append((0.77, "Restoration evidence\npending", SLATE))
    for x, text, face in nodes:
        draw_box(axis, x, 0.34, 0.18, 0.38, text, face)
    for start in (0.23, 0.47, 0.71):
        axis.add_patch(FancyArrowPatch((start, 0.53), (start + 0.06, 0.53), arrowstyle="-|>", mutation_scale=12, color=GOLD, linewidth=1.4))
    axis.text(0.5, 0.86, "Versioning state and risk-finding transition", ha="center", fontsize=14)
    axis.text(0.5, 0.16, "The first three nodes are scanner results. The fourth node is a console screenshot and was not verified by an AWS API call.", ha="center", fontsize=8, color=SLATE)
    save_figure(figure, "fig_s3_versioning_risk_transition")


def draw_figures(runs, pooled, timing, restoration) -> None:
    apply_style()
    FIGURES.mkdir(parents=True, exist_ok=True)
    figure_methodology()
    figure_heatmap(runs)
    figure_confusion(pooled)
    figure_performance(pooled)
    figure_end_to_end(timing)
    figure_stages(timing)
    figure_api(timing)
    figure_transition(runs, restoration)


def md_table(headers: list[str], rows: list[list[object]]) -> str:
    head = "| " + " | ".join(headers) + " |"
    rule = "| " + " | ".join("---" for _ in headers) + " |"
    body = ["| " + " | ".join(str(cell) for cell in row) + " |" for row in rows]
    return "\n".join([head, rule, *body])


def write_reports(facts: dict) -> None:
    pooled = facts["pooled"]
    timing = facts["timing"]
    risk = facts["risk_formula"]
    end = timing["summary"]["end_to_end"]
    collection = timing["summary"]["configuration_collection"]
    largest = timing["operation_comparison"][0]
    f1_shown = "undefined" if pooled["f1_score"] is None else format(pooled["f1_score"].quantize(Decimal("0.001"), rounding=ROUND_HALF_UP), "f")
    shares = ", ".join(
        f"{item['experiment_id']} {quant(item['collection_share'] * Decimal(100))}%" for item in timing["by_experiment"]
    )
    residuals = ", ".join(f"{item['experiment_id']} {quant(item['inter_stage_residual_ms'])} ms" for item in timing["by_experiment"])
    api_gap = ", ".join(f"{item['experiment_id']} {quant(item['end_to_end_minus_api_sum_ms'])} ms" for item in timing["by_experiment"])
    operation_rows = [
        [
            item["label"],
            quant(item["experiment_a_ms"]),
            quant(item["experiment_b_ms"]),
            quant(item["experiment_c_ms"]),
            quant(item["c_minus_a_ms"]),
            item["outcome"] if item["outcome"] == "success" else f"error ({item['error_class']})",
        ]
        for item in timing["operation_comparison"]
    ]
    rule_rows = []
    for block in facts["per_rule"]:
        rule_rows.append(
            [
                block["rule_id"],
                block["true_positives"],
                block["true_negatives"],
                block["false_positives"],
                block["false_negatives"],
                rate_text(block["recall"], block["true_positives"], block["true_positives"] + block["false_negatives"]),
                rate_text(block["specificity"], block["true_negatives"], block["true_negatives"] + block["false_positives"]),
                f"{block['agreement']}/{block['assessments']}",
            ]
        )
    experiment_rows = [
        [
            row["experiment_id"],
            row["versioning_observed"],
            row["S3-001"],
            row["S3-002"],
            row["S3-003"],
            row["priority_score"] or "none",
            row["priority_band"] or "not scored",
            row["end_to_end_ms"],
        ]
        for row in facts["tables"]["experiment_summary"]
    ]
    restoration = facts["restoration"]
    if restoration["status"] == "present":
        restoration_text = (
            f"The file `{restoration['path']}` is present (SHA-256 `{restoration['sha256']}`). "
            "Visual inspection of that console screenshot shows: "
            + "; ".join(restoration["shown"])
            + ". The same screenshot does not show: "
            + "; ".join(restoration["not_shown"])
            + ". Restoration was not verified through an AWS API call, and the screenshot is not a fourth experimental run."
        )
    else:
        restoration_text = "Restoration evidence is pending. The expected screenshot file was not present, and no AWS API call was made to check the later bucket state."
    mismatch = [row for row in facts["checks"] if row["match"] != "yes"]
    if mismatch:
        verification_text = "The following verification checks did not match the saved evidence and were left unchanged: " + "; ".join(
            f"{row['check']} expected {row['expected']} but the file records {row['observed']}" for row in mismatch
        ) + "."
    else:
        verification_text = (
            "Every pre-specified verification check matched the value parsed from the saved evidence. "
            "The source files were not altered to produce that agreement."
        )
    evaluation = f"""# Controlled S3 experimental evaluation

## 1. Design and claim boundary

The evaluation uses three completed read-only runs against one general-purpose bucket, `dissertation-security-lab-20261207`, in `eu-west-2`. The runs are `EXP-S3-A` (versioning Disabled), `EXP-S3-B` (versioning Enabled) and `EXP-S3-C` (versioning Suspended). Each run assessed S3-001, S3-002 and S3-003. The nine results are repeated assessments of that bucket, not nine independent resources.

FAIL is the positive class and PASS is the negative class. The pooled counts below describe this repeated-measures sample. They do not establish a generalisable detection accuracy for Amazon Web Services, for other buckets, or for rules that were not placed in a failing state.

The scanner remained read-only. No object body was read, and no exploitation was performed. This offline evaluation did not call AWS and did not rerun the experiments. `operator_approved` in the checked-in scope file remains `{str(facts['operator_approved']).lower()}`.

## 2. Evidence verification

The source directories are:

- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-A/20261207T004303Z`
- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-B/20261207T005014Z`
- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-C/20261207T010635Z`

Each directory contains six evidence files. Identity status was `authenticated` for `dissertation-scanner`, with `account_matched` true. The account identifier is not stored in the evidence. The region was `eu-west-2`, the bucket name matched the authorised research bucket, the observation status was `observed`, and `valid_for_accuracy` was true with an empty invalid-reason field. Expected versioning matched observed versioning in every run.

{verification_text}

{md_table(['Experiment', 'Versioning', 'S3-001', 'S3-002', 'S3-003', 'Score', 'Band', 'End-to-end (ms)'], experiment_rows)}

SHA-256 hashes of these eighteen files were taken before the tables and figures were written and again after writing. The two sets match. The hash list is in `evidence_inventory.csv`.

## 3. Classification

The existing aggregator was executed without a change to its counting rule. It accepts a row only when the run is marked valid for accuracy and the classification is TP, TN, FP or FN. An independent count of the nine saved comparison rows produced the same pooled counts. No assessment was excluded.

{md_table(['Ground truth', 'Scanner FAIL', 'Scanner PASS'], [['FAIL', pooled['true_positives'], pooled['false_negatives']], ['PASS', pooled['false_positives'], pooled['true_negatives']]])}

The pooled counts are {pooled['true_positives']} true positives, {pooled['true_negatives']} true negatives, {pooled['false_positives']} false positives and {pooled['false_negatives']} false negatives.

| Metric | Result |
| --- | --- |
| Accuracy | {rate_text(pooled['accuracy'], pooled['true_positives'] + pooled['true_negatives'], pooled['assessments'])} |
| Precision | {rate_text(pooled['precision'], pooled['true_positives'], pooled['true_positives'] + pooled['false_positives'])} |
| Recall | {rate_text(pooled['recall'], pooled['true_positives'], pooled['true_positives'] + pooled['false_negatives'])} |
| F1-score | {f1_shown} |
| Specificity | {rate_text(pooled['specificity'], pooled['true_negatives'], pooled['true_negatives'] + pooled['false_positives'])} |
| False-positive rate | {rate_text(pooled['false_positive_rate'], pooled['false_positives'], pooled['false_positives'] + pooled['true_negatives'])} |
| False-negative rate | {rate_text(pooled['false_negative_rate'], pooled['false_negatives'], pooled['false_negatives'] + pooled['true_positives'])} |
| Assessment coverage | {pooled['assessments']}/9 repeated assessments |

Coverage of 9/9 means that every pre-registered repeated assessment entered the binary matrix. It does not mean that nine resources, or the wider AWS catalogue, were covered. A within-sample rate of 1 is a point description of these nine rows. It is not a claim of perfect detection outside this bucket and these three states.

## 4. Per-rule agreement

{md_table(['Rule', 'TP', 'TN', 'FP', 'FN', 'Recall', 'Specificity', 'Agreement'], rule_rows)}

S3-003 was the only rule with positive ground-truth cases: Disabled and Suspended were expected failures, and Enabled was an expected pass. Both failures were detected and the enabled state was cleared, so recall for S3-003 is defined.

S3-001 and S3-002 had no positive ground-truth case. Positive-class recall is therefore undefined for those rules, as are the false-negative rate, precision and F1-score. Undefined is not the same quantity as zero. Specificity is defined for both rules because each had three negative ground-truth cases, and all three were assessed PASS. Agreement between the expected label and the scanner label was complete for every rule in this sample.

## 5. Detection time

End-to-end time is the runner interval from the start of authentication through the end of risk scoring. The saved timer definition states that writing the result files is excluded. The sum of API durations is a different measurement: it adds the elapsed time of the recorded calls and does not include local work between those calls.

For the three runs, end-to-end time minus the API duration sum was {api_gap}. That gap is local processing inside the end-to-end interval, not a second copy of the API time.

| Measure | Mean | Median | Minimum | Maximum | Range | Sample SD |
| --- | --- | --- | --- | --- | --- | --- |
| End-to-end | {end['mean_ms']} | {end['median_ms']} | {end['minimum_ms']} | {end['maximum_ms']} | {end['range_ms']} | {end['sample_standard_deviation_ms']} |
| Authentication | {timing['summary']['authentication']['mean_ms']} | {timing['summary']['authentication']['median_ms']} | {timing['summary']['authentication']['minimum_ms']} | {timing['summary']['authentication']['maximum_ms']} | {timing['summary']['authentication']['range_ms']} | {timing['summary']['authentication']['sample_standard_deviation_ms']} |
| Configuration collection | {collection['mean_ms']} | {collection['median_ms']} | {collection['minimum_ms']} | {collection['maximum_ms']} | {collection['range_ms']} | {collection['sample_standard_deviation_ms']} |
| Rule evaluation | {timing['summary']['rule_evaluation']['mean_ms']} | {timing['summary']['rule_evaluation']['median_ms']} | {timing['summary']['rule_evaluation']['minimum_ms']} | {timing['summary']['rule_evaluation']['maximum_ms']} | {timing['summary']['rule_evaluation']['range_ms']} | {timing['summary']['rule_evaluation']['sample_standard_deviation_ms']} |
| Risk scoring | {timing['summary']['risk_scoring']['mean_ms']} | {timing['summary']['risk_scoring']['median_ms']} | {timing['summary']['risk_scoring']['minimum_ms']} | {timing['summary']['risk_scoring']['maximum_ms']} | {timing['summary']['risk_scoring']['range_ms']} | {timing['summary']['risk_scoring']['sample_standard_deviation_ms']} |
| Inter-stage residual | {timing['summary']['inter_stage_residual']['mean_ms']} | {timing['summary']['inter_stage_residual']['median_ms']} | {timing['summary']['inter_stage_residual']['minimum_ms']} | {timing['summary']['inter_stage_residual']['maximum_ms']} | {timing['summary']['inter_stage_residual']['range_ms']} | {timing['summary']['inter_stage_residual']['sample_standard_deviation_ms']} |
| API duration sum | {timing['summary']['api_duration_sum']['mean_ms']} | {timing['summary']['api_duration_sum']['median_ms']} | {timing['summary']['api_duration_sum']['minimum_ms']} | {timing['summary']['api_duration_sum']['maximum_ms']} | {timing['summary']['api_duration_sum']['range_ms']} | {timing['summary']['api_duration_sum']['sample_standard_deviation_ms']} |

All values are milliseconds. The sample standard deviation uses the n−1 divisor. With three observations it is a description of dispersion, not evidence of a stable latency distribution and not a significance test.

Configuration collection accounted for {shares} of end-to-end time. Local rule evaluation and risk scoring remained below one millisecond in every run. The inter-stage residual, which is the part of the end-to-end timer not assigned to the four named stages, was {residuals}. In the runner that residual contains client construction and the versioning-validity check. It is similar across the three runs and does not account for the longer third run.

The measured interval excludes result-file writing, as stated by the saved timer definition. MFA credential acquisition, the manual console changes, and analyst reading time are not fields in the execution summary, so they sit outside the measured interval.

### API durations

{md_table(['Operation', 'EXP-S3-A', 'EXP-S3-B', 'EXP-S3-C', 'C minus A', 'Outcome class'], operation_rows)}

The outcome class of each operation was the same in all three runs: successful calls remained successful, and the three `not_found` responses remained `not_found`. There was no `access_denied` outcome and no unexpected error class. The longer Experiment C collection time is therefore visible in the recorded elapsed times, not in a new failure mode.

The largest increase from Experiment A to Experiment C was `{largest['operation']}` ({quant(largest['c_minus_a_ms'])} ms; {quant(largest['experiment_a_ms'])} ms to {quant(largest['experiment_c_ms'])} ms). Other S3 reads were also slower in Experiment C, while `get_bucket_policy` stayed close to the earlier runs. No network-level cause is inferred from these durations. Three observations are not sufficient to separate a transient service delay from a stable difference.

`not_found` on `get_bucket_policy_status`, `get_bucket_policy` and the account `get_public_access_block` is the expected sign of a missing configuration. The configuration evidence records `policy_absent` true with a null policy error, and account Block Public Access `absent` true with a null error. Those responses are not permission failures.

## 6. Risk prioritisation

Both versioning failures were recorded as finding class `control_gap`, priority score 18 and band Low. The cap field is blank on both rows, so the class cap was not applied. Experiment B recorded no scored finding: all three rules are PASS and the priority band is `not_scored`. Enabling versioning removed the finding. Suspending versioning caused the same finding to reappear.

The unchanged multi-service configuration assigns `{risk['resource_component']}` = {risk['resource_weight']} and `{risk['impact_component']}` = {risk['impact_weight']}. Their sum is {risk['raw_score']}. The `control_gap` cap is {risk['control_gap_cap']}, which is above 18, so the formula score remains {risk['formula_score']}. That score falls in the Low band ({risk['low_band_lower']}–{risk['low_band_upper']}). The recorded scores match this calculation. The calculation was read from the current configuration; the weights were not changed.

A control gap is a missing recovery control. The rule text states that disabled or suspended versioning is not, by itself, an exploitable vulnerability. The score of 18 must not be read as confirmation that the bucket was exploited or exposed.

{risk['methodology_note']}

{risk['why_bands_differ']}

The weights and bands are a heuristic proposal. This experiment does not externally validate them. The multi-service scale is separate from the original IAM notebook risk engine, and a Low band on one scale is not a Low band on the other.

## 7. Public access, encryption and carried-forward labels

In every run the four bucket Block Public Access flags were true, the bucket policy was absent, no public ACL grant was recorded, and the encryption algorithm was AES256. S3-001 passed because the bucket block was fully enabled and neither a public policy nor a public ACL grant was present. The absent account-level block is consulted by the rule when a public grant exists. No such grant was present, so the pass decision did not depend on an account-level block.

The pre-registered PASS labels for S3-001 and S3-002 in Experiments B and C were assumptions carried forward from Experiment A, and Experiment B had itself carried them forward from the earlier operator review. Those labels were not independently re-verified by the versioning screenshots. The scanner did collect public-access and encryption evidence during each run, and that collected evidence agreed with the carried-forward labels. Agreement on a carried-forward negative label is weaker evidence than agreement on a control that was independently re-observed.

## 8. Later console screenshot

{restoration_text}

## 9. Figures

The figures are stored in `figures/` as 300 DPI PNG files and as SVG files.

1. `fig_s3_methodology` — experimental method.
2. `fig_s3_outcome_heatmap` — expected and actual outcomes.
3. `fig_s3_confusion_matrix` — pooled confusion matrix.
4. `fig_s3_classification_performance` — counts and within-sample rates.
5. `fig_s3_end_to_end_time` — end-to-end comparison.
6. `fig_s3_stage_breakdown` — stage composition.
7. `fig_s3_api_latency` — API elapsed times.
8. `fig_s3_versioning_risk_transition` — versioning state and finding transition.

Each figure is labelled as a repeated-measures sample of one bucket.
"""
    critical = f"""# Critical analysis of the controlled S3 experiment

## What the manipulation shows

Versioning was the only control the operator changed between the three runs. The saved evidence records Disabled, then Enabled, then Suspended, and each observed value matched the pre-registered state. S3-003 followed that sequence: FAIL, PASS, FAIL. Both failures received the same control-gap score of 18 and the Low band, and the enabled state removed the scored finding. That sequence is a successful manipulation check for this bucket. It shows that the existing rule and the existing scoring function track the versioning field that the collector stored.

The result is also a narrow one. S3-003 is a deterministic function of the collected versioning status. Once the collector has stored Disabled, Enabled or Suspended, the rule has little room to disagree with a ground truth written from that same status. Perfect agreement on S3-003 therefore supports pipeline integrity for this field. It does not, by itself, show that the detector would perform as well on a bucket whose configuration was ambiguous, partial, or denied.

## What the pooled matrix conceals

Seven of the nine assessments were pre-registered negatives. S3-001 and S3-002 were never presented with a failing configuration. Their three PASS results each increase the true-negative count and the pooled accuracy. Pooling them with the two true positives produces a matrix that looks uniformly correct while saying nothing about detection of a public bucket or of weak encryption. Recall for those two rules is undefined because the denominator of recall, the number of positive ground-truth cases, is zero. Reporting that undefined rate as zero, or folding it into a headline accuracy of 1, would overstate what was tested.

The positive class that was actually tested is a versioning control gap, not a confirmed exposure. There was no public policy, no public ACL grant, and no object retrieval. A true positive in this matrix means that a missing recovery control was labelled FAIL. It does not mean that an exploitable vulnerability was found or confirmed.

## Dependence

The nine rows share one bucket, one account, one scanner identity, and the same non-versioning configuration. An error in collection would have been able to affect several rows together. The rows are not independent Bernoulli trials, and a confidence interval that assumed independence would be misleading. No such interval is reported. The sample standard deviation of the three end-to-end times describes dispersion only.

## Ground truth for the controls that were not changed

Experiment A had an operator-verified configuration for public access and encryption. Experiments B and C kept those expected PASS labels as assumptions. The versioning screenshots do not show Block Public Access, the bucket policy, ACL grants, or default encryption. The limitation is real and is stated in the ground-truth record.

There is a partial counterweight. Each live run collected those settings again. All four bucket block flags were true, the policy call returned the expected `not_found` absence, encryption was AES256, and no public ACL grant was seen. The collected evidence agrees with the carried-forward labels. That agreement is useful, but it is not a fresh console verification, and it still only covers the passing side of S3-001 and S3-002.

## Account Block Public Access and expected absence

The account-level `get_public_access_block` call returned `not_found` in every run. The collector maps `NoSuchPublicAccessBlockConfiguration` to an absent configuration with a null error. The bucket policy calls were handled in the same way. None of these responses was `access_denied`. Treating expected absence as a permission failure would have been a misclassification, and the saved evidence does not do so.

Absence of the account block is not the same as ignorance of it. The rule treats a collected absence as an account path that does not block public grants. In these runs that distinction did not decide S3-001, because no public grant existed and the bucket block was fully enabled. The experiment therefore does not show how S3-001 behaves when a public policy is present, when only the account block stands in its way, or when the account call is denied.

## Time

Local rule evaluation stayed at about {timing['summary']['rule_evaluation']['mean_ms']} ms and risk scoring at about {timing['summary']['risk_scoring']['mean_ms']} ms. Almost all of the measured end-to-end time was authentication and configuration collection, and collection was dominated by the AWS call durations. Experiment C was longer because several of those recorded durations were longer, most of all `{largest['operation']}`. The outcome class did not change. Inferring a network fault, a throttle, or a regional incident would go beyond the evidence. With three runs, the sample cannot support a claim of statistical significance or of a stable latency distribution.

The end-to-end figure must stay separate from the API sum. The difference, about {quant(timing['by_experiment'][0]['end_to_end_minus_api_sum_ms'])} to {quant(timing['by_experiment'][2]['end_to_end_minus_api_sum_ms'])} ms, is local work inside the runner interval. Result-file writing is outside that interval by the timer definition. Credential acquisition, console editing, and human review were not instrumented.

## Risk score

The score of 18 is the sum of two configured weights, {risk['resource_weight']} and {risk['impact_weight']}, under a cap of {risk['control_gap_cap']} that did not bind. The transition from a finding, to no finding, and back to a finding shows that the score follows the rule. It does not show that 18 is the right priority relative to other findings, or that Low is the right operational severity. The multi-service bands are a different instrument from the IAM notebook engine. Quoting 18 as if it were an IAM-notebook score would mix two scales that the risk module itself keeps apart.

## Restoration

The later screenshot shows versioning Enabled again, together with MFA delete Disabled, ABAC Disabled, and three user-defined tags. It does not show public access or encryption, and no fourth scanner run was performed. A claim that the full secure configuration had been restored would be stronger than the image. The appropriate claim is that the console showed versioning Enabled at the time of the screenshot, and that this display was not checked through the API.
"""
    limitations = """# Research limitations of the controlled S3 experiment

The limitations below bound the claims in the evaluation report. They are features of the design and of the saved evidence, not defects discovered by rewriting that evidence.

1. The resource sample is one AWS bucket observed in three configuration states.
2. The nine rule rows are repeated assessments of that bucket. They are not nine independent resources, and they must not be analysed as independent trials.
3. The only positive live cases were versioning control gaps. S3-003 FAIL for Disabled and Suspended is the entire positive class that the live sample contains.
4. Public-access and encryption rules were evaluated only under passing configurations. The sample contains no public bucket and no failing encryption state, so positive-class recall for S3-001 and S3-002 is undefined.
5. The expected PASS labels for public access and encryption in Experiments B and C were carried forward from Experiment A. Experiment B had already recorded those settings as assumptions rather than as a new observation. Each scan did collect the corresponding configuration, and the collected values agreed with those labels, but the versioning screenshots did not independently re-verify them.
6. Account-level Block Public Access was absent. All four bucket-level Block Public Access settings were enabled. The account absence was a collected configuration fact, not an unknown field and not an access denial.
7. A missing bucket policy and an absent account-level Block Public Access response were returned as `not_found` and stored as configuration absence, with a null error. They were not permission failures. No unexpected API error class and no `access_denied` outcome appear in the three API tables.
8. Three timing observations are not sufficient for a strong statistical generalisation. The sample standard deviation is descriptive. No significance test and no confidence interval are reported, because either would imply more stability than three dependent runs can support.
9. The risk score is a heuristic sum of proposal weights and a proposal band. The experiment checks that the saved score matches that formula. It does not externally validate the weights or the severity bands.
10. No object contents were accessed. The runs did not list object bodies and did not call GetObject.
11. No exploitation was performed. A PASS or FAIL result is a configuration assessment. It is not evidence that an attack succeeded or failed.
12. The experiment does not establish effectiveness across all AWS services. EC2, VPC, CloudTrail and any service other than the S3 checks in these three runs remain outside this evaluation.
13. The later restoration screenshot, where present, shows only the properties visible on that page. It is not an API verification of the restored bucket.
14. End-to-end time excludes result-file writing and does not include MFA acquisition, manual configuration changes, or analyst reading time.
15. The multi-service risk scale is not the original IAM risk engine. Findings from this experiment must not be entered into the published IAM results as if the scales were interchangeable.
"""
    guide = f"""# Reproducibility guide for the controlled S3 evaluation

## Scope of reproduction

This guide reproduces the offline evaluation. It does not reproduce the live AWS calls. The three run directories are preserved evidence and must not be overwritten or regenerated.

The checked-in scope file keeps `operator_approved` false. A reproduction of this evaluation must leave that flag false and must not pass `--execute` to the experiment runner.

## Inputs

- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-A/20261207T004303Z`
- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-B/20261207T005014Z`
- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-C/20261207T010635Z`
- `research_results/aws_multiservice/controlled_experiments/s3_expected_outcomes.json`
- `research_results/aws_multiservice/aggregate_s3_experiments.py`
- `backups/pre_aws_multiservice_20261206/protected_hashes_before.csv`
- `research_results/aws_multiservice/evidence/S3/EXP_S3_04_Secure_Configuration_Restored.png`, if still present

Each run directory is expected to contain `execution_summary.json`, `configuration_evidence.json`, `actual_rule_outcomes.csv`, `expected_vs_actual.csv`, `risk_findings.csv` and `api_performance.csv`.

## Command

From the project directory:

```powershell
Set-Location -LiteralPath "E:\\desertation'"
python .\\research_results\\aws_multiservice\\controlled_experiments\\final_evaluation\\generate_s3_final_evaluation.py
```

The command uses the Python environment that provides `matplotlib`, `reportlab` and `Pillow`. It does not install packages, does not read cloud credentials, and does not open a network connection by design. The generator imports the existing aggregator and also runs `aggregate_s3_experiments.py` so that the pooled counts come from that entry point. Calculated rates are computed from the parsed files. The verification constants in the generator are checks against the task statement. They are not written into the result tables in place of the parsed values.

This run used Python `{facts['python_version'].split()[0]}`.

## Metric definitions

- Positive class: FAIL. Negative class: PASS.
- True positive: expected FAIL and actual FAIL. True negative: expected PASS and actual PASS. False positive: expected PASS and actual FAIL. False negative: expected FAIL and actual PASS.
- Accuracy = (TP + TN) / (TP + TN + FP + FN).
- Precision = TP / (TP + FP), undefined when TP + FP = 0.
- Recall = TP / (TP + FN), undefined when TP + FN = 0.
- F1 = 2PR / (P + R), undefined when precision or recall is undefined.
- Specificity = TN / (TN + FP), undefined when TN + FP = 0.
- False-positive rate = FP / (FP + TN). False-negative rate = FN / (FN + TP), undefined when the positive ground-truth count is zero.
- Assessment coverage = comparable assessments / 9. The denominator is the nine repeated assessments of one bucket.
- Sample standard deviation uses the n−1 divisor.

An undefined rate must stay undefined. It must not be replaced by zero.

## Integrity

`evidence_inventory.csv` records the SHA-256 digest of each original evidence file. `protected_hash_verification.csv` records the comparison of all 109 protected research files with `protected_hashes_before.csv`. A reproduction that changes a source run, a detection rule, the risk formula, the IAM dataset, the notebook, a trained model, the dashboard, or a published IAM result is outside this procedure.

The generator writes only inside `research_results/aws_multiservice/controlled_experiments/final_evaluation/`.

## What a matching reproduction will show

If the source files are unchanged, the independent count and the aggregator output will report {pooled['true_positives']} true positives, {pooled['true_negatives']} true negatives, {pooled['false_positives']} false positives and {pooled['false_negatives']} false negatives. S3-001 and S3-002 will keep an undefined positive-class recall. The end-to-end times parsed from the summaries will be {quant(facts['timing']['by_experiment'][0]['end_to_end_ms'])} ms, {quant(facts['timing']['by_experiment'][1]['end_to_end_ms'])} ms and {quant(facts['timing']['by_experiment'][2]['end_to_end_ms'])} ms. Those figures are descriptions of this sample, not a general accuracy or latency claim.
"""
    (OUT / "S3_CONTROLLED_EXPERIMENT_EVALUATION.md").write_text(evaluation, encoding="utf-8")
    (OUT / "S3_CRITICAL_ANALYSIS.md").write_text(critical, encoding="utf-8")
    (OUT / "S3_RESEARCH_LIMITATIONS.md").write_text(limitations, encoding="utf-8")
    (OUT / "S3_REPRODUCIBILITY_GUIDE.md").write_text(guide, encoding="utf-8")
    write_pdf(evaluation)


def write_pdf(markdown: str) -> None:
    from reportlab.lib.enums import TA_JUSTIFY
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import cm
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    from reportlab.platypus import Image, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    from reportlab.lib import colors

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
        "fig_s3_methodology",
        "fig_s3_outcome_heatmap",
        "fig_s3_confusion_matrix",
        "fig_s3_classification_performance",
        "fig_s3_end_to_end_time",
        "fig_s3_stage_breakdown",
        "fig_s3_api_latency",
        "fig_s3_versioning_risk_transition",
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
            if line.startswith("## 9."):
                inserted = True
                story.append(Paragraph(escape(line[3:]), styles["H2x"]))
                for stem in figure_stems:
                    image_path = FIGURES / f"{stem}.png"
                    with PILImage.open(image_path) as image:
                        width, height = image.size
                    display_w = 16 * cm
                    display_h = display_w * height / width
                    story.append(Spacer(1, 6))
                    story.append(Image(str(image_path), width=display_w, height=display_h))
                    story.append(Paragraph(escape(stem.replace("_", " ")), styles["Caption"]))
            else:
                story.append(Paragraph(escape(line[3:]), styles["H2x"]))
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
                        ("FONTNAME", (0, 0), (-1, 0), "DejaVuBold"),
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
        elif line.startswith("```"):
            index += 1
            continue
        elif line.strip():
            story.append(Paragraph(escape(line).replace("`", ""), styles["BodyJust"]))
        index += 1
    if not inserted:
        raise RuntimeError("The PDF figure section was not written.")

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("DejaVu", 8)
        canvas.setFillColor(colors.HexColor(SLATE))
        canvas.drawString(2 * cm, 1.2 * cm, "Controlled S3 evaluation. Repeated measures of one bucket. Not a general AWS accuracy claim.")
        canvas.drawRightString(A4[0] - 2 * cm, 1.2 * cm, str(doc.page))
        canvas.restoreState()

    document = SimpleDocTemplate(
        str(OUT / "S3_CONTROLLED_EXPERIMENT_EVALUATION.pdf"),
        pagesize=A4,
        leftMargin=1.8 * cm,
        rightMargin=1.8 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.8 * cm,
        title="Controlled S3 experimental evaluation",
    )
    document.build(story, onFirstPage=footer, onLaterPages=footer)


def assert_language() -> None:
    import re

    pattern = re.compile(r"\b(I|me|we|my|our|us)\b", re.IGNORECASE)
    for name in (
        "S3_CONTROLLED_EXPERIMENT_EVALUATION.md",
        "S3_CRITICAL_ANALYSIS.md",
        "S3_RESEARCH_LIMITATIONS.md",
        "S3_REPRODUCIBILITY_GUIDE.md",
    ):
        text = (OUT / name).read_text(encoding="utf-8")
        found = sorted(set(pattern.findall(text)))
        if found:
            raise RuntimeError(f"{name} contains a first-person pronoun: {found}")


def main() -> int:
    OUT.mkdir(parents=True, exist_ok=True)
    before = hash_sources()
    runs = load_runs()
    scope = load_json(SCOPE)
    if scope.get("operator_approved") is not False:
        raise RuntimeError("operator_approved is not false. The evaluation will not continue.")
    checks = check_runs(runs)
    comparisons = [row for run in runs for row in run["comparison"]]
    if any(row["classification"] not in {"TP", "TN", "FP", "FN"} for row in comparisons):
        raise RuntimeError("A comparison row is outside the binary classes.")
    pooled = classification_block(comparisons)
    rules = per_rule(comparisons)
    completed = subprocess.run(
        [
            sys.executable,
            str(AGGREGATE_SCRIPT),
            "--ground-truth",
            str(GROUND),
            "--runs-dir",
            str(RUNS),
            "--output",
            str(OUT / "aggregation_status.json"),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    aggregate_report = json.loads((OUT / "aggregation_status.json").read_text(encoding="utf-8"))
    function_report = aggregate_experiments(RUNS, load_json(GROUND))
    metrics = aggregate_report["metrics"]
    aggregator_match = (
        metrics["true_positives"] == pooled["true_positives"]
        and metrics["true_negatives"] == pooled["true_negatives"]
        and metrics["false_positives"] == pooled["false_positives"]
        and metrics["false_negatives"] == pooled["false_negatives"]
        and function_report["metrics"]["true_positives"] == pooled["true_positives"]
        and aggregate_report["metrics_calculated"] is True
        and aggregate_report["excluded_count"] == 0
        and aggregate_report["unexecuted_or_not_yet_valid"] == []
    )
    timing = timing_block(runs)
    formula = risk_block()
    if formula["formula_score"] != 18 or formula["formula_band"] != "Low":
        checks.append(
            {
                "check": "formula still yields 18 Low",
                "expected": "18 Low",
                "observed": f"{formula['formula_score']} {formula['formula_band']}",
                "match": "no",
            }
        )
    restoration = restoration_block()
    protected = protected_rows()
    tables = build_tables(runs, comparisons, pooled, rules, timing, before, protected)
    for name, rows in tables.items():
        write_csv(OUT / f"{name}.csv", rows)
    draw_figures(runs, pooled, timing, restoration)
    after = hash_sources()
    facts = {
        "label": "OFFLINE S3 CONTROLLED-EXPERIMENT EVALUATION. Computed from saved evidence. Not a new AWS observation.",
        "generated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "python_version": sys.version.replace("\n", " "),
        "aws_calls_made": False,
        "live_experiments_rerun": False,
        "operator_approved": scope["operator_approved"],
        "positive_class": "FAIL",
        "negative_class": "PASS",
        "repeated_observation_note": aggregate_report["repeated_observation_note"],
        "generalisability_statement": "The pooled rates describe nine repeated assessments of one bucket. They do not establish generalisable AWS detection accuracy.",
        "checks": checks,
        "discrepancies": [row for row in checks if row["match"] != "yes"],
        "aggregator_stdout": completed.stdout,
        "aggregator_match": aggregator_match,
        "aggregator_metrics": metrics,
        "pooled": pooled,
        "per_rule": rules,
        "timing": timing,
        "risk_formula": formula,
        "restoration": restoration,
        "source_hashes_before": before,
        "source_hashes_after": after,
        "source_hashes_unchanged": before == after,
        "protected_file_count": len(protected),
        "protected_hashes_match": all(row["match"] == "yes" for row in protected),
        "tables": {"experiment_summary": tables["experiment_summary"]},
    }
    (OUT / "evaluation_facts.json").write_text(json.dumps(json_ready(facts), indent=2) + "\n", encoding="utf-8")
    write_reports(facts)
    assert_language()
    required = [
        "S3_CONTROLLED_EXPERIMENT_EVALUATION.md",
        "S3_CONTROLLED_EXPERIMENT_EVALUATION.pdf",
        "S3_CRITICAL_ANALYSIS.md",
        "S3_RESEARCH_LIMITATIONS.md",
        "S3_REPRODUCIBILITY_GUIDE.md",
        "experiment_summary.csv",
        "combined_expected_vs_actual.csv",
        "classification_metrics.csv",
        "confusion_matrix.csv",
        "per_rule_metrics.csv",
        "detection_time_summary.csv",
        "processing_stage_breakdown.csv",
        "api_performance_combined.csv",
        "risk_prioritisation_results.csv",
        "evidence_inventory.csv",
        "protected_hash_verification.csv",
        "evaluation_facts.json",
    ]
    missing = [name for name in required if not (OUT / name).is_file() or (OUT / name).stat().st_size == 0]
    figure_missing = [
        f"{stem}{suffix}"
        for stem in (
            "fig_s3_methodology",
            "fig_s3_outcome_heatmap",
            "fig_s3_confusion_matrix",
            "fig_s3_classification_performance",
            "fig_s3_end_to_end_time",
            "fig_s3_stage_breakdown",
            "fig_s3_api_latency",
            "fig_s3_versioning_risk_transition",
        )
        for suffix in (".png", ".svg")
        if not (FIGURES / f"{stem}{suffix}").is_file()
    ]
    if missing or figure_missing or not facts["source_hashes_unchanged"] or not facts["protected_hashes_match"] or not aggregator_match:
        print(json.dumps({"missing": missing, "figures": figure_missing, "hashes": facts["source_hashes_unchanged"], "protected": facts["protected_hashes_match"], "aggregator": aggregator_match}, indent=2))
        return 1
    if facts["discrepancies"]:
        print("Verification discrepancies:")
        for row in facts["discrepancies"]:
            print(f"- {row['check']}: expected {row['expected']}, observed {row['observed']}")
        return 1
    print("Offline S3 evaluation written. No AWS calls were made.")
    print(f"TP={pooled['true_positives']} TN={pooled['true_negatives']} FP={pooled['false_positives']} FN={pooled['false_negatives']}")
    print(f"Protected hashes matched: {len(protected)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
