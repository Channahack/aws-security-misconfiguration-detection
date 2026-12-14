"""Calculate the live-validation statistics and write the research outputs.

This script reads the preserved evidence file. It does not call AWS, does not
read credentials, and does not overwrite ``live_validation_evidence.json``.
Synthetic fixture results are not an input.
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from collections import Counter
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from src.aws_security.rule_engine import RULES

EVIDENCE_PATH = ROOT / "research_results" / "aws_multiservice" / "live_validation_evidence.json"
OUT_DIR = EVIDENCE_PATH.parent
ARCHIVE_DIR = OUT_DIR / "archive"
FIGURE_DIR = OUT_DIR / "figures"
RECORD_PATH = ARCHIVE_DIR / "ARCHIVE_RECORD.json"
EVIDENCE_LABEL = "ACTUAL LIVE AWS VALIDATION EVIDENCE"

OUTCOME_COLOURS = {
    "PASS": "#2e7d4f",
    "FAIL": "#9b2226",
    "NOT_APPLICABLE": "#c45911",
    "NOT_EVALUATED": "#7a7a7a",
    "UNKNOWN": "#5b8def",
    "ERROR": "#6b4c9a",
}
API_COLOURS = {
    "success": "#1f4e79",
    "not_found": "#c45911",
    "access_denied": "#9b2226",
    "other": "#6b4c9a",
}


def main() -> int:
    original = EVIDENCE_PATH.read_bytes()
    digest = hashlib.sha256(original).hexdigest()
    record = _preserve(original, digest)
    if record["sha256"] != digest:
        print("The original evidence no longer matches the archive. Derived files were not rewritten.")
        return 2
    payload = json.loads(original.decode("utf-8"), parse_float=Decimal)
    summary = _summarise(payload, record)
    _write_json(OUT_DIR / "live_validation_summary.json", summary)
    _write_api_csv(OUT_DIR / "live_api_performance.csv", summary)
    _write_rule_csv(OUT_DIR / "live_rule_outcomes.csv", summary)
    _write_service_csv(OUT_DIR / "live_service_coverage.csv", summary)
    _write_figures(summary)
    (OUT_DIR / "AWS_LIVE_VALIDATION_REPORT.md").write_text(_report(summary), encoding="utf-8")
    print(f"sha256 {digest}")
    print(f"archive {record['archive_file']}")
    print(f"api_calls {summary['api_calls']['total']}")
    return 0


def _preserve(original: bytes, digest: str) -> dict[str, object]:
    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)
    if RECORD_PATH.exists():
        record = json.loads(RECORD_PATH.read_text(encoding="utf-8"))
        archived = ARCHIVE_DIR / str(record["archive_file"])
        archived_digest = hashlib.sha256(archived.read_bytes()).hexdigest()
        if archived_digest != record["sha256"] or hashlib.sha256(original).hexdigest() != record["sha256"]:
            raise SystemExit("Preserved evidence hash mismatch. The archive was not overwritten.")
        return record
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    name = f"live_validation_evidence_{stamp}.json"
    destination = ARCHIVE_DIR / name
    if destination.exists() or destination.resolve() == EVIDENCE_PATH.resolve():
        raise SystemExit("Refusing to overwrite an evidence file.")
    destination.write_bytes(original)
    if hashlib.sha256(destination.read_bytes()).hexdigest() != digest:
        destination.unlink()
        raise SystemExit("The archive copy did not match the original hash.")
    record = {
        "label": EVIDENCE_LABEL,
        "source_file": "research_results/aws_multiservice/live_validation_evidence.json",
        "archive_file": name,
        "sha256": digest,
        "bytes": len(original),
        "archived_at_utc": stamp,
        "note": "Byte-for-byte copy of the first authorised live read-only validation. Do not overwrite this file or the source evidence.",
    }
    _write_json(RECORD_PATH, record)
    (ARCHIVE_DIR / f"{name}.sha256").write_text(f"{digest}  {name}\n", encoding="utf-8")
    return record


def _summarise(payload: dict, record: dict[str, object]) -> dict[str, object]:
    calls = list(payload["api_calls"])
    durations = [call["elapsed_ms"] for call in calls]
    if any(not isinstance(item, Decimal) for item in durations):
        raise SystemExit("API durations were not read as exact decimals.")
    successful = [call for call in calls if call.get("outcome") == "success"]
    not_found = [call for call in calls if call.get("outcome") == "error" and call.get("error_class") == "not_found"]
    permission = [call for call in calls if call.get("error_class") == "access_denied"]
    classified = {id(call) for call in successful + not_found + permission}
    unexpected = [call for call in calls if id(call) not in classified]
    if len(successful) + len(not_found) + len(permission) + len(unexpected) != len(calls):
        raise SystemExit("API outcome partition does not cover every call.")
    ordered = sorted(durations)
    midpoint = len(ordered) // 2
    median = (ordered[midpoint - 1] + ordered[midpoint]) / Decimal(2)
    rules = _rules(payload)
    counts = Counter(row["outcome_category"] for row in rules)
    return {
        "evidence_label": EVIDENCE_LABEL,
        "scanner_evidence_label": payload["evidence_label"],
        "source_file": record["source_file"],
        "archive_file": f"research_results/aws_multiservice/archive/{record['archive_file']}",
        "sha256": record["sha256"],
        "bytes": record["bytes"],
        "archived_at_utc": record["archived_at_utc"],
        "region": payload["region"],
        "identity_status": payload["identity"]["status"],
        "scanner_user": payload["identity"]["user_name"],
        "account_matched": payload["identity"]["account_matched"],
        "executed": payload["executed"],
        "end_to_end_execution_time_ms": None,
        "detection_accuracy": None,
        "api_calls": {
            "total": len(calls),
            "successful": len(successful),
            "expected_not_found": len(not_found),
            "unexpected_errors": len(unexpected),
            "permission_errors": len(permission),
            "duration_ms": {
                "minimum": _decimal(min(durations)),
                "maximum": _decimal(max(durations)),
                "mean": _decimal(sum(durations) / Decimal(len(durations))),
                "median": _decimal(median),
                "sum": _decimal(sum(durations)),
                "median_lower": _decimal(ordered[midpoint - 1]),
                "median_upper": _decimal(ordered[midpoint]),
                "unit": "milliseconds",
                "rounding_note": "Values are the scanner's recorded elapsed_ms figures, already rounded to 3 decimal places. Mean and median are exact ratios of those recorded figures.",
            },
        },
        "inventory_wrappers_ms": _wrappers(payload),
        "rule_outcome_counts": {key: counts.get(key, 0) for key in OUTCOME_COLOURS},
        "applicable_rules": [row["rule_id"] for row in rules if row["applicability"] == "applicable"],
        "not_applicable_rules": [row["rule_id"] for row in rules if row["applicability"] == "not_applicable"],
        "not_evaluated_absent_resources": [
            row["rule_id"] for row in rules if row["evaluation_state"] == "not_evaluated_absent_resources"
        ],
        "rules": rules,
        "api_call_rows": [
            {
                "call_index": index,
                "operation": call["operation"],
                "outcome": call["outcome"],
                "error_class": call["error_class"],
                "elapsed_ms": _decimal(call["elapsed_ms"]),
            }
            for index, call in enumerate(calls, start=1)
        ],
        "services": _services(rules, payload),
    }


def _rules(payload: dict) -> list[dict[str, object]]:
    recorded: dict[str, dict] = {}
    for row in payload.get("iam_findings") or []:
        recorded[row["rule_id"]] = row
    for row in (payload.get("security_groups") or {}).get("findings") or []:
        recorded[row["rule_id"]] = row
    for row in (payload.get("cloudtrail") or {}).get("findings") or []:
        recorded[row["rule_id"]] = row
    s3_absent = _absent_inventory(payload.get("s3_inventory"))
    ec2_absent = _absent_inventory(payload.get("ec2_inventory"))
    rows = []
    for spec in RULES:
        found = recorded.get(spec.rule_id)
        if found is not None:
            status = found["assessment_status"]
            applicability = "not_applicable" if status == "NOT_APPLICABLE" else "applicable" if status in {"PASS", "FAIL"} else "evaluated_inconclusive"
            rows.append(
                {
                    "rule_id": spec.rule_id,
                    "service": spec.service,
                    "resource_type": spec.resource_type,
                    "evaluation_state": "evaluated",
                    "assessment_status": status,
                    "finding_class": found["finding_class"],
                    "resource": found["resource"],
                    "outcome_category": status,
                    "applicability": applicability,
                    "analysis_note": "Scanner finding recorded in the live evidence.",
                }
            )
            continue
        if spec.service == "S3" and s3_absent:
            rows.append(_not_evaluated(spec, "S3 ListBuckets succeeded and the bucket count was 0. Bucket configuration rules were not run."))
            continue
        if spec.service == "EC2" and ec2_absent:
            rows.append(_not_evaluated(spec, "EC2 DescribeInstances in eu-west-2 succeeded and the instance count was 0. Instance rules were not run."))
            continue
        raise SystemExit(f"No evidence interpretation is defined for {spec.rule_id}.")
    return rows


def _not_evaluated(spec, note: str) -> dict[str, object]:
    return {
        "rule_id": spec.rule_id,
        "service": spec.service,
        "resource_type": spec.resource_type,
        "evaluation_state": "not_evaluated_absent_resources",
        "assessment_status": "",
        "finding_class": "",
        "resource": "",
        "outcome_category": "NOT_EVALUATED",
        "applicability": "not_evaluated",
        "analysis_note": note + " NOT_EVALUATED is an analysis label, not a scanner assessment status.",
    }


def _absent_inventory(section: dict | None) -> bool:
    return bool(section) and section.get("inventory") == "empty" and section.get("count") == 0 and section.get("error_class") is None


def _services(rules: list[dict[str, object]], payload: dict) -> list[dict[str, object]]:
    inspection = {
        "IAM": "Named user dissertation-scanner was collected.",
        "S3": "ListBuckets count only. Inventory empty, count 0. Configuration rules were not run.",
        "EC2": "DescribeInstances count in eu-west-2 only. Inventory empty, count 0. Instance rules were not run.",
        "VPC": f"Default security group inspected. default_group_count={payload['security_groups']['default_group_count']}.",
        "CloudTrail": f"Account trail list inspected. trail_count={payload['cloudtrail']['trail_count']}. status_skipped_count={payload['cloudtrail']['status_skipped_count']}.",
    }
    rows = []
    for service in ("IAM", "S3", "EC2", "VPC", "CloudTrail"):
        selected = [row for row in rules if row["service"] == service]
        rows.append(
            {
                "service": service,
                "catalogue_rules": len(selected),
                "evaluated_rules": sum(1 for row in selected if row["evaluation_state"] == "evaluated"),
                "applicable_rules": sum(1 for row in selected if row["applicability"] == "applicable"),
                "not_applicable_rules": sum(1 for row in selected if row["applicability"] == "not_applicable"),
                "not_evaluated_absent_resources": sum(
                    1 for row in selected if row["evaluation_state"] == "not_evaluated_absent_resources"
                ),
                "pass_count": sum(1 for row in selected if row["outcome_category"] == "PASS"),
                "fail_count": sum(1 for row in selected if row["outcome_category"] == "FAIL"),
                "unknown_count": sum(1 for row in selected if row["outcome_category"] == "UNKNOWN"),
                "error_count": sum(1 for row in selected if row["outcome_category"] == "ERROR"),
                "inspection": inspection[service],
            }
        )
    return rows


def _wrappers(payload: dict) -> dict[str, str]:
    s3_api = _single(payload, "list_buckets")
    ec2_api = _single(payload, "describe_instances")
    s3_wrap = payload["s3_inventory"]["elapsed_ms"]
    ec2_wrap = payload["ec2_inventory"]["elapsed_ms"]
    return {
        "s3_list_buckets_api_ms": _decimal(s3_api),
        "s3_inventory_wrapper_ms": _decimal(s3_wrap),
        "s3_wrapper_minus_api_ms": _decimal(s3_wrap - s3_api),
        "ec2_describe_instances_api_ms": _decimal(ec2_api),
        "ec2_inventory_wrapper_ms": _decimal(ec2_wrap),
        "ec2_wrapper_minus_api_ms": _decimal(ec2_wrap - ec2_api),
        "note": "The inventory timers wrap the same successful list calls. They are not additional API calls and they are not end-to-end scanner time.",
    }


def _single(payload: dict, operation: str) -> Decimal:
    matches = [call["elapsed_ms"] for call in payload["api_calls"] if call["operation"] == operation]
    if len(matches) != 1:
        raise SystemExit(f"Expected one {operation} call.")
    return matches[0]


def _write_api_csv(path: Path, summary: dict) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["evidence_label", "call_index", "operation", "outcome", "error_class", "elapsed_ms"],
        )
        writer.writeheader()
        for row in summary["api_call_rows"]:
            writer.writerow(
                {
                    "evidence_label": EVIDENCE_LABEL,
                    "call_index": row["call_index"],
                    "operation": row["operation"],
                    "outcome": row["outcome"],
                    "error_class": "" if row["error_class"] is None else row["error_class"],
                    "elapsed_ms": row["elapsed_ms"],
                }
            )


def _write_rule_csv(path: Path, summary: dict) -> None:
    fields = [
        "evidence_label",
        "rule_id",
        "service",
        "resource_type",
        "evaluation_state",
        "assessment_status",
        "finding_class",
        "resource",
        "applicability",
        "analysis_note",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in summary["rules"]:
            writer.writerow({"evidence_label": EVIDENCE_LABEL, **{key: row[key] for key in fields if key != "evidence_label"}})


def _write_service_csv(path: Path, summary: dict) -> None:
    fields = [
        "evidence_label",
        "service",
        "catalogue_rules",
        "evaluated_rules",
        "applicable_rules",
        "not_applicable_rules",
        "not_evaluated_absent_resources",
        "pass_count",
        "fail_count",
        "unknown_count",
        "error_count",
        "inspection",
    ]
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields)
        writer.writeheader()
        for row in summary["services"]:
            writer.writerow({"evidence_label": EVIDENCE_LABEL, **row})


def _write_figures(summary: dict) -> None:
    FIGURE_DIR.mkdir(parents=True, exist_ok=True)
    _api_figure(summary, FIGURE_DIR / "fig_live_api_response_times.png")
    _outcome_figure(summary, FIGURE_DIR / "fig_live_rule_outcomes.png")
    _coverage_figure(summary, FIGURE_DIR / "fig_live_rule_coverage_by_service.png")


def _api_figure(summary: dict, path: Path) -> None:
    rows = list(reversed(summary["api_call_rows"]))
    labels = [f"{row['call_index']:02d}  {row['operation']}" for row in rows]
    values = [float(row["elapsed_ms"]) for row in rows]
    colours = [_api_colour(row) for row in rows]
    figure, axis = plt.subplots(figsize=(11, 8))
    axis.barh(labels, values, color=colours)
    axis.set_xlabel("Recorded API duration (milliseconds)")
    axis.set_title("Actual live AWS validation evidence\nAPI response times")
    axis.set_xlim(0, max(values) * 1.18)
    for bar, value in zip(axis.patches, values):
        axis.text(value + 8, bar.get_y() + bar.get_height() / 2, f"{value:.3f}", va="center", fontsize=8)
    _legend(axis, [("Successful response", API_COLOURS["success"]), ("Expected not-found", API_COLOURS["not_found"])])
    _finish(figure, axis, path, "n = 16 recorded API calls. The sum of these durations is not end-to-end scanner execution time.")


def _outcome_figure(summary: dict, path: Path) -> None:
    order = ["PASS", "FAIL", "NOT_APPLICABLE", "NOT_EVALUATED", "UNKNOWN", "ERROR"]
    labels = ["PASS", "FAIL", "NOT_APPLICABLE", "Not evaluated\n(absent resources)", "UNKNOWN", "ERROR"]
    values = [summary["rule_outcome_counts"][key] for key in order]
    figure, axis = plt.subplots(figsize=(10, 5.8))
    bars = axis.bar(labels, values, color=[OUTCOME_COLOURS[key] for key in order])
    axis.set_ylabel("Rules (of 15)")
    axis.set_title("Actual live AWS validation evidence\nRule outcome distribution")
    axis.set_ylim(0, max(values) + 1.5)
    for bar, value in zip(bars, values):
        axis.text(bar.get_x() + bar.get_width() / 2, value + 0.15, str(value), ha="center", va="bottom")
    _finish(
        figure,
        axis,
        path,
        "Not evaluated is an analysis label. The scanner did not emit that status. Synthetic fixtures are excluded.",
    )


def _coverage_figure(summary: dict, path: Path) -> None:
    services = [row["service"] for row in summary["services"]]
    stacks = ["PASS", "FAIL", "NOT_APPLICABLE", "NOT_EVALUATED"]
    figure, axis = plt.subplots(figsize=(10, 6))
    bottoms = [0] * len(services)
    for category in stacks:
        values = []
        for row in summary["services"]:
            if category == "PASS":
                values.append(row["pass_count"])
            elif category == "FAIL":
                values.append(row["fail_count"])
            elif category == "NOT_APPLICABLE":
                values.append(row["not_applicable_rules"])
            else:
                values.append(row["not_evaluated_absent_resources"])
        axis.bar(services, values, bottom=bottoms, color=OUTCOME_COLOURS[category], label=category.replace("_", " ").title())
        bottoms = [base + value for base, value in zip(bottoms, values)]
    axis.set_ylabel("Rules")
    axis.set_ylim(0, 4.2)
    axis.set_title("Actual live AWS validation evidence\nLive rule coverage by service")
    axis.legend(frameon=False, ncol=2)
    _finish(figure, axis, path, "Each service has three catalogue rules. S3 and EC2 were inventoried and their rules were not evaluated.")


def _api_colour(row: dict) -> str:
    if row["outcome"] == "success":
        return API_COLOURS["success"]
    if row["error_class"] == "not_found":
        return API_COLOURS["not_found"]
    if row["error_class"] == "access_denied":
        return API_COLOURS["access_denied"]
    return API_COLOURS["other"]


def _legend(axis, entries: list[tuple[str, str]]) -> None:
    handles = [plt.Rectangle((0, 0), 1, 1, color=colour) for _, colour in entries]
    axis.legend(handles, [label for label, _ in entries], frameon=False, loc="lower right")


def _finish(figure, axis, path: Path, footnote: str) -> None:
    axis.spines["top"].set_visible(False)
    axis.spines["right"].set_visible(False)
    figure.text(0.01, 0.01, footnote, fontsize=8, color="#333333")
    figure.tight_layout(rect=(0, 0.04, 1, 1))
    figure.savefig(path, dpi=200)
    plt.close(figure)


def _report(summary: dict) -> str:
    duration = summary["api_calls"]["duration_ms"]
    counts = summary["rule_outcome_counts"]
    wrappers = summary["inventory_wrappers_ms"]
    applicable = ", ".join(summary["applicable_rules"])
    not_applicable = ", ".join(summary["not_applicable_rules"])
    absent = ", ".join(summary["not_evaluated_absent_resources"])
    service_table = "\n".join(
        "| {service} | {catalogue_rules} | {evaluated_rules} | {applicable_rules} | {not_applicable_rules} | {not_evaluated_absent_resources} | {pass_count} | {fail_count} |".format(**row)
        for row in summary["services"]
    )
    api_table = "\n".join(
        f"| {row['call_index']} | `{row['operation']}` | {row['outcome']} | {row['error_class'] or ''} | {row['elapsed_ms']} |"
        for row in summary["api_call_rows"]
    )
    return f"""# Live AWS validation report

**{EVIDENCE_LABEL}.** This report is calculated from the first authorised read-only scanner execution. It is not a synthetic fixture result. Synthetic results remain in `tests/aws_security/fixtures/` and are not combined with these counts.

The source file is `{summary['source_file']}`. A byte-for-byte archive is `{summary['archive_file']}`. SHA-256 `{summary['sha256']}`. Size {summary['bytes']} bytes. Archived at {summary['archived_at_utc']} UTC. The analysis reads that evidence and does not overwrite it.

Region `{summary['region']}`. Identity status `{summary['identity_status']}`. Scanner user `{summary['scanner_user']}`. Account match recorded as `{str(summary['account_matched']).lower()}`. The account id is not present in the evidence file.

## API calls

The evidence contains {summary['api_calls']['total']} recorded API calls.

| Measure | Count |
| --- | ---: |
| Total API calls | {summary['api_calls']['total']} |
| Successful API responses | {summary['api_calls']['successful']} |
| Expected not-found responses | {summary['api_calls']['expected_not_found']} |
| Permission errors | {summary['api_calls']['permission_errors']} |
| Unexpected errors | {summary['api_calls']['unexpected_errors']} |

A successful response has `outcome` `success`. The expected not-found response is the one call with `outcome` `error` and `error_class` `not_found`. A permission error would have `error_class` `access_denied`. Every remaining call would be an unexpected error. These four counts sum to {summary['api_calls']['total']}.

| Call | Operation | Outcome | Error class | Duration (ms) |
| ---: | --- | --- | --- | ---: |
{api_table}

## API duration

These durations are the scanner's per-call `elapsed_ms` values. The scanner had already rounded each value to three decimal places. Mean and median are calculated from those recorded values.

| Statistic | Milliseconds |
| --- | ---: |
| Minimum | {duration['minimum']} |
| Maximum | {duration['maximum']} |
| Mean | {duration['mean']} |
| Median | {duration['median']} |
| Sum | {duration['sum']} |

There are 16 durations, so the median is the mean of the 8th and 9th values after sorting: {duration['median_lower']} ms and {duration['median_upper']} ms.

The minimum is `describe_security_groups` at call 14. The maximum is `get_user` at call 2. Two `describe_security_groups` calls are separate measurements, 310.777 ms and 72.361 ms, and both are included.

### Duration is not end-to-end execution time

The evidence file has no end-to-end scanner execution time. `end_to_end_execution_time_ms` is null in `live_validation_summary.json`. The sum of API durations, {duration['sum']} ms, is only the sum of the 16 per-call measurements. It excludes client construction, identity handling outside an individual call, local rule evaluation, risk scoring, result writing, and any gap between calls.

The S3 and EC2 inventory blocks also carry elapsed times. Those timers wrap the same successful calls:

| Measurement | Milliseconds |
| --- | ---: |
| `list_buckets` API duration | {wrappers['s3_list_buckets_api_ms']} |
| S3 inventory wrapper | {wrappers['s3_inventory_wrapper_ms']} |
| Wrapper minus API | {wrappers['s3_wrapper_minus_api_ms']} |
| `describe_instances` API duration | {wrappers['ec2_describe_instances_api_ms']} |
| EC2 inventory wrapper | {wrappers['ec2_inventory_wrapper_ms']} |
| Wrapper minus API | {wrappers['ec2_wrapper_minus_api_ms']} |

The wrapper figures are not extra API calls and are not added to the sum above.

`GetTrailStatus` does not appear in the API list. `status_skipped_count` is 0 because the trail list was empty, so there was no trail whose home region could be skipped. That count does not mean a trail was logging.

## Rule outcomes

The catalogue contains 15 rules. Nine have a scanner finding. Six have no finding because the corresponding inventory was empty.

| Outcome | Rules |
| --- | ---: |
| PASS | {counts['PASS']} |
| FAIL | {counts['FAIL']} |
| NOT_APPLICABLE | {counts['NOT_APPLICABLE']} |
| Not evaluated, absent resources | {counts['NOT_EVALUATED']} |
| UNKNOWN | {counts['UNKNOWN']} |
| ERROR | {counts['ERROR']} |

Applicable rules, meaning a recorded PASS or FAIL: {applicable}.

Non-applicable rules, meaning a recorded NOT_APPLICABLE: {not_applicable}.

Rules not evaluated because the authorised inventory count was zero: {absent}.

`NOT_EVALUATED` is an analysis label. It is not one of the scanner's assessment statuses.

| Service | Catalogue | Evaluated | Applicable | Not applicable | Not evaluated | PASS | FAIL |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
{service_table}

S3 and EC2 were reached by a successful count API. Their six rules were not evaluated. IAM, VPC, and CloudTrail produced rule findings. A successful service call is therefore not the same thing as rule coverage.

## IAM GetLoginProfile and IAM-001

`get_login_profile` is call 3. Its outcome is `error` and its error class is `not_found`. It is the only non-success call. `list_mfa_devices` succeeded on the next call, so the not-found result is not an MFA failure. No call has error class `access_denied`, so this is not a permission error. No call is in the unexpected-error class.

In this scanner, `not_found` is the class used for IAM `NoSuchEntity`. For `GetLoginProfile`, that response means the named user has no console login profile. The collector records console access as absent. IAM-001 applies only when a login profile was collected. With console access absent, the recorded assessment is `NOT_APPLICABLE` for `dissertation-scanner`. The rule does not turn `NoSuchEntity` into a FAIL, and it does not turn any other `GetLoginProfile` error into `NOT_APPLICABLE`.

The evidence does not include a console password, an MFA device serial, or a claim that MFA is missing. IAM-001 was not applicable because there was no console login profile to assess.

## CloudTrail control gaps

`describe_trails` succeeded. `trail_count` is 0 and `error_class` is null. CT-001 and CT-002 are both `FAIL` with finding class `control_gap` on resource `account`. Both outcomes come from that one empty account trail list.

CT-001 fails because a complete account list contained no trail. CT-002 fails because that same empty list contains no trail that is both multi-region and logging. They are two rule results about one condition: no configured trail. They are not evidence of two separately broken trails.

CT-003 is `NOT_APPLICABLE` for the same absence. Log-file validation applies to a trail. With no trail, the validation rule does not fail; absence remains the CT-001 result.

The API list contains no `lookup_events` call and no other event-history query. This evidence does not say whether CloudTrail event history is enabled or disabled. A missing configured trail is a control gap in trail delivery. It is not a measurement of event history.

## What this evidence cannot support

Detection accuracy is not calculated. `detection_accuracy` is null. The live findings do not have an independently established experimental ground truth. A PASS or FAIL in this file is an observation from one read-only run, not a true-positive or false-positive label. Accuracy remains a question for the controlled experiment, where the expected outcome is defined before the scanner result is used.

## Figures

All three figures contain only this live evidence.

- `research_results/aws_multiservice/figures/fig_live_api_response_times.png`
- `research_results/aws_multiservice/figures/fig_live_rule_outcomes.png`
- `research_results/aws_multiservice/figures/fig_live_rule_coverage_by_service.png`

## Outputs

- `research_results/aws_multiservice/live_api_performance.csv`
- `research_results/aws_multiservice/live_rule_outcomes.csv`
- `research_results/aws_multiservice/live_service_coverage.csv`
- `research_results/aws_multiservice/live_validation_summary.json`
"""


def _decimal(value: Decimal) -> str:
    text = format(value, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    raise SystemExit(main())
