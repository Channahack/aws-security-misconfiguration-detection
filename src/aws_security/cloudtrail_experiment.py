"""Offline CloudTrail fixtures and a closed-by-default read-only live runner.

Importing this module does not contact AWS. Expected statuses are read from
the independent ground-truth file. This module calls ``evaluate_cloudtrail``
and ``apply_severity``. It does not reimplement CT-001, CT-002 or CT-003.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import statistics
import time
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.aws_security.authentication import authenticate_session
from src.aws_security.cloudtrail_checks import evaluate_cloudtrail
from src.aws_security.collector import collect_cloudtrail
from src.aws_security.live_validation import temporary_status
from src.aws_security.risk_prioritisation import apply_severity
from src.aws_security.schemas import (
    API_FAILURE_CLASSES,
    EXPECTED_REGION,
    EXPECTED_SCANNER_USER,
    EvaluationConfig,
    section,
)
from src.aws_security.vpc_experiment import binary_metrics

CONFIRMATION_PHRASE = "I APPROVE READ-ONLY CLOUDTRAIL EXPERIMENT FOR THE AUTHORISED ACCOUNT"
WARMUP_ITERATIONS = 5
MEASURED_ITERATIONS = 30
LIVE_EXPERIMENT_ID = "EXP-CT-LIVE"
AUTHORISED_HOME_REGION = "eu-west-2"
OFFLINE_EVIDENCE_LABEL = (
    "OFFLINE CLOUDTRAIL FIXTURE EVIDENCE. Not a live AWS read. Not IAM, S3, VPC or EC2 evidence."
)
LIVE_EVIDENCE_LABEL = (
    "CONTROLLED CLOUDTRAIL EXPERIMENT EVIDENCE. Not an offline fixture. Not IAM, S3, VPC or EC2 evidence."
)
RULE_IDS = ("CT-001", "CT-002", "CT-003")
BINARY_STATUSES = frozenset({"PASS", "FAIL"})
_NON_BINARY = ("UNKNOWN", "ERROR", "NOT_APPLICABLE")
_ACCOUNT = re.compile(r"\b\d{12}\b")
_SECRET = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
MUTATING_OPERATIONS = frozenset(
    {
        "create_trail",
        "update_trail",
        "delete_trail",
        "start_logging",
        "stop_logging",
        "put_event_selectors",
        "put_insight_selectors",
        "add_tags",
        "remove_tags",
        "create_bucket",
        "put_bucket_logging",
        "create_log_group",
        "create_role",
        "create_key",
    }
)
REQUIRED_LIVE_OPERATIONS = ("list_trails", "describe_trails", "get_trail_status")
NOT_REQUIRED_OPERATIONS = ("get_trail", "get_event_selectors")


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def redact_text(value: str) -> str:
    value = _SECRET.sub("[access-key]", value)
    return _ACCOUNT.sub("[account]", value)


def build_section(case: Mapping[str, Any]) -> dict[str, Any]:
    """Build the collector-shaped section for one fixture. This does not call AWS."""
    mode = str(case.get("section_mode") or "account")
    errors = [dict(item) for item in case.get("section_errors") or []]
    if mode == "none":
        return section("none", scope_description="CloudTrail collection was not authorised for this fixture.")
    resources = [dict(item) for item in case.get("trails") or []]
    complete = bool(case.get("account_level_complete"))
    description = str(case.get("scope_description") or "Offline CloudTrail configuration fixture. No AWS call.")
    return section(mode, resources, account_level_complete=complete, errors=errors, scope_description=description)


def _rows_from_ranked(case_id: str, ranked: list[Any]) -> list[dict[str, Any]]:
    rows = []
    for item in ranked:
        rows.append(
            {
                "case_id": case_id,
                "rule_id": item.finding.rule_id,
                "resource_id": item.finding.resource_identifier,
                "assessment_status": item.finding.assessment_status,
                "finding_class": item.finding.finding_class,
                "exposure": item.finding.exposure_indicator,
                "priority_score": item.score,
                "priority_band": item.band,
                "priority_cap_applied": item.cap_applied or "",
                "components": dict(item.components),
            }
        )
    return rows


def evaluate_case(case: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Return one actual row per finding. The expected file is not an input."""
    config = EvaluationConfig(evidence_source="offline_cloudtrail_fixture", session_region=EXPECTED_REGION)
    return _rows_from_ranked(str(case["case_id"]), apply_severity(evaluate_cloudtrail(build_section(case), config)))


def measure_case(
    case: Mapping[str, Any],
    *,
    warmup_iterations: int = WARMUP_ITERATIONS,
    measured_iterations: int = MEASURED_ITERATIONS,
) -> dict[str, Any]:
    """Time repeated local evaluations. Warm-up samples are discarded."""
    if warmup_iterations < 1 or measured_iterations < 1:
        raise ValueError("Warm-up and measured iteration counts must be at least 1.")
    config = EvaluationConfig(evidence_source="offline_cloudtrail_fixture", session_region=EXPECTED_REGION)
    for _ in range(warmup_iterations):
        apply_severity(evaluate_cloudtrail(build_section(case), config))
    samples = []
    for _ in range(measured_iterations):
        started = time.perf_counter()
        construction_started = time.perf_counter()
        payload = build_section(case)
        construction_ms = round((time.perf_counter() - construction_started) * 1000, 3)
        evaluation_started = time.perf_counter()
        findings = evaluate_cloudtrail(payload, config)
        evaluation_ms = round((time.perf_counter() - evaluation_started) * 1000, 3)
        scoring_started = time.perf_counter()
        ranked = apply_severity(findings)
        scoring_ms = round((time.perf_counter() - scoring_started) * 1000, 3)
        samples.append(
            {
                "fixture_construction_ms": construction_ms,
                "rule_evaluation_ms": evaluation_ms,
                "risk_scoring_ms": scoring_ms,
                "end_to_end_local_ms": round((time.perf_counter() - started) * 1000, 3),
            }
        )
    return {
        "case_id": case["case_id"],
        "warmup_iterations": warmup_iterations,
        "measured_iterations": measured_iterations,
        "samples": samples,
        "outcomes": _rows_from_ranked(str(case["case_id"]), ranked),
        "timer_note": (
            f"{warmup_iterations} untimed warm-up iterations are excluded. "
            f"{measured_iterations} measured iterations follow. "
            "File writing and AWS calls are outside the samples. There were no AWS calls."
        ),
    }


def summarise_samples(samples: list[Mapping[str, float]], key: str) -> dict[str, float | int | None]:
    values = [float(item[key]) for item in samples]
    sd = statistics.stdev(values) if len(values) > 1 else None
    return {
        "n": len(values),
        "mean": statistics.fmean(values),
        "median": statistics.median(values),
        "minimum": min(values),
        "maximum": max(values),
        "range": max(values) - min(values),
        "sample_sd": sd,
    }


def classify_binary_assessment(expected_status: str, actual_status: str, *, metrics: str = "binary") -> dict[str, str]:
    """Label one assessment. A binary disagreement stays in the confusion matrix."""
    if actual_status in _NON_BINARY or expected_status in _NON_BINARY:
        status = actual_status if actual_status in _NON_BINARY else expected_status
        return _excluded(f"{status} is excluded from the binary confusion matrix")
    if metrics != "binary":
        return _excluded(f"{metrics or 'unspecified'} is excluded from the binary confusion matrix")
    if actual_status not in BINARY_STATUSES or expected_status not in BINARY_STATUSES:
        return _excluded("missing_result" if not actual_status else f"{actual_status} is excluded from the binary confusion matrix")
    if expected_status == "FAIL" and actual_status == "FAIL":
        label = "TP"
    elif expected_status == "PASS" and actual_status == "PASS":
        label = "TN"
    elif expected_status == "PASS" and actual_status == "FAIL":
        label = "FP"
    else:
        label = "FN"
    return {"classification": label, "metrics_inclusion": "binary", "exclusion_reason": ""}


def _excluded(reason: str) -> dict[str, str]:
    return {"classification": "", "metrics_inclusion": "excluded", "exclusion_reason": reason}


def assessment_coverage(rows: list[Mapping[str, Any]]) -> dict[str, Any]:
    counts = {label: 0 for label in ("TP", "TN", "FP", "FN")}
    included = 0
    reasons: dict[str, int] = {}
    for row in rows:
        if row.get("metrics_inclusion") == "binary" and row.get("classification") in counts:
            counts[str(row["classification"])] += 1
            included += 1
            continue
        reason = str(row.get("exclusion_reason") or "excluded")
        reasons[reason] = reasons.get(reason, 0) + 1
    correct = counts["TP"] + counts["TN"]
    return {
        "assessments": len(rows),
        "binary_included": included,
        "excluded": len(rows) - included,
        "true_positives": counts["TP"],
        "true_negatives": counts["TN"],
        "false_positives": counts["FP"],
        "false_negatives": counts["FN"],
        "accuracy_percent": None if included == 0 else round(100 * correct / included, 2),
        "exclusion_reasons": reasons,
    }


def compare_case(actual: list[Mapping[str, Any]], expected_rows: list[Mapping[str, Any]]) -> list[dict[str, str]]:
    actual_index = {(row["rule_id"], row["resource_id"]): row for row in actual}
    compared = []
    for expected in expected_rows:
        key = (expected["rule_id"], expected["resource_id"])
        found = actual_index.get(key)
        actual_status = "" if found is None else str(found["assessment_status"])
        expected_status = str(expected["status"])
        label = classify_binary_assessment(expected_status, actual_status, metrics=str(expected.get("metrics") or ""))
        compared.append(
            {
                "case_id": "",
                "rule_id": expected["rule_id"],
                "resource_id": expected["resource_id"],
                "expected_status": expected_status,
                "actual_status": actual_status,
                "classification": label["classification"],
                "metrics_inclusion": label["metrics_inclusion"],
                "exclusion_reason": label["exclusion_reason"],
            }
        )
    return compared


def _binary_disagreement(expected_status: str, actual_status: str) -> str:
    if expected_status == "PASS" and actual_status == "FAIL":
        return "FP"
    if expected_status == "FAIL" and actual_status == "PASS":
        return "FN"
    return ""


def partition_case_review(case_id: str, actual_rows: list[dict], expected_rows: list[dict]) -> dict:
    """Separate schema and configuration defects from detector-label disagreements."""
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
            if actual_status in BINARY_STATUSES and expected_status in BINARY_STATUSES:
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


def validate_scope(scope: Mapping[str, Any]) -> list[str]:
    problems = []
    if scope.get("region") != EXPECTED_REGION:
        problems.append("The scope region must be eu-west-2.")
    if scope.get("scanner_user") != EXPECTED_SCANNER_USER:
        problems.append("The scope must name the dissertation-scanner identity.")
    if scope.get("operator_approved") is not False:
        problems.append("The checked-in scope must keep operator_approved false.")
    if scope.get("live_execution_authorised") is not False:
        problems.append("The checked-in scope must keep live_execution_authorised false.")
    if scope.get("authorised_live_case") != LIVE_EXPERIMENT_ID:
        problems.append("The only planned live case is EXP-CT-LIVE.")
    if scope.get("scope_mode") != "account":
        problems.append("The live assessment lists the account trail configuration. A named subset is not the live case.")
    if scope.get("include_shadow_trails") is not True:
        problems.append("Shadow trails must be included. Omitting them can hide a trail homed outside eu-west-2.")
    if scope.get("authorised_home_regions") != [AUTHORISED_HOME_REGION]:
        problems.append("GetTrailStatus is authorised only for trails homed in eu-west-2.")
    offline = scope.get("offline_only_cases")
    if not isinstance(offline, list) or LIVE_EXPERIMENT_ID in offline:
        problems.append("EXP-CT-LIVE must not be listed as an offline-only case.")
    return problems


def validate_registered_ground_truth(document: Mapping[str, Any]) -> list[str]:
    """The checked-in file records the manual empty ListTrails transcript. It does not authorise execution."""
    problems = []
    if document.get("experiment_id") != LIVE_EXPERIMENT_ID:
        problems.append("The live ground-truth file is not EXP-CT-LIVE.")
    if document.get("observation_status") != "observed":
        problems.append("The manual CLI inventory must be registered as the observed account list.")
    if document.get("account_list_complete") is not True:
        problems.append("A finished ListTrails pagination is required before the account list is complete.")
    if document.get("ground_truth_ready") is not True:
        problems.append("The manual CLI registration is not marked ready.")
    if document.get("ready_for_execution") is not False:
        problems.append("Ground-truth registration does not authorise live execution.")
    if document.get("operator_inventory_supplied") is not True:
        problems.append("The manual AWS CLI ListTrails inventory must be the supplied transcript.")
    if document.get("derived_from_detector") is not False:
        problems.append("Expected outcomes must not be copied from detector predictions.")
    if document.get("cli_expected_outcomes_registered_manually") is not True:
        problems.append("Account expected outcomes must be registered from the CLI transcript before the detector runs.")
    problems.extend(manual_cli_registration_problems(document))
    cli = document.get("cli_inventory") if isinstance(document.get("cli_inventory"), Mapping) else {}
    if cli.get("configured_trail_count") != 0:
        problems.append("The supplied ListTrails transcript contains no trails.")
    if cli.get("transcript") != "evidence/CloudTrail/EXP_CT_LIVE_02_Account_Inventory.json":
        problems.append("The registration must cite the saved ListTrails transcript.")
    if cli.get("transcript_sha256") != "d1862edd7f71605a1ba34705a367c9cdf3cb325adc274927ca64cf2b13fa6303":
        problems.append("The ListTrails transcript hash does not match the saved evidence.")
    if document.get("screenshot") != "evidence/CloudTrail/EXP_CT_LIVE_01_Trail_Inventory.png":
        problems.append("The ground-truth screenshot must be the verified copy under evidence/CloudTrail/.")
    if document.get("screenshot_sha256") != "a0560931d92546fe844b2249c769285b35ec7f1221b74f4e8f58e386fd608018":
        problems.append("The London screenshot hash does not match the saved evidence.")
    if document.get("trails") != []:
        problems.append("The supplied transcript did not name a trail.")
    expected = [
        ("CT-001", "account", "FAIL", "binary", "control_gap", 31, "Medium"),
        ("CT-002", "account", "FAIL", "binary", "control_gap", 21, "Low"),
        ("CT-003", "account", "NOT_APPLICABLE", "excluded", "none", None, None),
    ]
    assessments = document.get("expected_assessments")
    if not isinstance(assessments, list) or len(assessments) != 3:
        problems.append("The registered expectations must be CT-001, CT-002 and CT-003.")
    else:
        for item, spec in zip(assessments, expected):
            rule_id, resource_id, status, metrics, finding_class, score, band = spec
            if (
                item.get("rule_id") != rule_id
                or item.get("resource_id") != resource_id
                or item.get("status") != status
                or item.get("metrics") != metrics
                or item.get("finding_class") != finding_class
                or item.get("priority_score") != score
                or item.get("priority_band") != band
            ):
                problems.append(f"{rule_id} is not registered with the label required for a complete empty account inventory.")
    if re.search(r"\b\d{12}\b", json.dumps(document)):
        problems.append("The ground-truth file must not contain an account id.")
    return problems


def validate_unobserved_ground_truth(document: Mapping[str, Any]) -> list[str]:
    """Backward-compatible name. The checked-in registration is no longer an empty unobserved file."""
    return validate_registered_ground_truth(document)


def execution_blockers(
    scope: Mapping[str, Any],
    *,
    expected_account_id: str | None,
    confirmation: str | None,
    experiment_id: str | None,
    ground_truth: Mapping[str, Any],
) -> list[str]:
    problems = []
    if scope.get("operator_approved") is not True:
        problems.append("operator_approved is not true. The checked-in scope does not authorise a live read.")
    if scope.get("live_execution_authorised") is not True:
        problems.append("live_execution_authorised is not true. No CloudTrail read is approved.")
    if scope.get("region") != EXPECTED_REGION:
        problems.append("The scope region must be eu-west-2.")
    if scope.get("scanner_user") != EXPECTED_SCANNER_USER:
        problems.append("The live read is limited to dissertation-scanner.")
    if scope.get("scope_mode") != "account" or scope.get("include_shadow_trails") is not True:
        problems.append("The live read must list the account trails and include shadow trails.")
    if scope.get("authorised_home_regions") != [AUTHORISED_HOME_REGION]:
        problems.append("The live read must not call GetTrailStatus outside eu-west-2.")
    if confirmation != CONFIRMATION_PHRASE:
        problems.append("The confirmation phrase does not match.")
    if not expected_account_id or re.fullmatch(r"\d{12}", expected_account_id) is None:
        problems.append("The expected account id must be a 12-digit value supplied on the command line.")
    if experiment_id != LIVE_EXPERIMENT_ID:
        problems.append("The only live case is EXP-CT-LIVE.")
    offline_only = set(scope.get("offline_only_cases") or [])
    if experiment_id and experiment_id in offline_only:
        problems.append(f"{experiment_id} is an offline fixture. A live read of that configuration is refused.")
    if experiment_id != scope.get("authorised_live_case"):
        problems.append("The selected case is not the authorised live case.")
    problems.extend(_ground_truth_ready(ground_truth))
    return problems


def _ground_truth_ready(document: Mapping[str, Any]) -> list[str]:
    problems = []
    if document.get("observation_status") == "regional_console_recorded" or document.get("account_list_complete") is False:
        problems.append(
            "The London console observation is recorded, but it is not an account-wide trail inventory. "
            "The manual AWS CLI ListTrails inventory has not been supplied. "
            "A live accuracy execution is refused until that transcript is registered by hand, before the detector runs."
        )
        return problems
    if document.get("observation_status") != "observed":
        problems.append(
            "Operator ground truth has not been recorded. "
            "An empty trail list in an earlier assessment is not evidence for this read."
        )
        return problems
    if document.get("experiment_id") != LIVE_EXPERIMENT_ID:
        problems.append("The observed ground-truth file is not EXP-CT-LIVE.")
    if document.get("region") != EXPECTED_REGION:
        problems.append("Operator ground truth must be recorded for eu-west-2.")
    if document.get("account_list_complete") is not True:
        problems.append("The operator has not confirmed that the finished CLI pagination is the account list.")
    assessments = document.get("expected_assessments")
    trails = document.get("trails")
    if not isinstance(trails, list):
        problems.append("Operator trails must be a list. An omitted list is not an empty account.")
    if not isinstance(assessments, list) or not assessments:
        problems.append("The operator expected-assessment list is empty. Expected labels are not invented by the scanner.")
    problems.extend(manual_cli_registration_problems(document))
    return problems


def _cli_method_problems(cli: Mapping[str, Any]) -> list[str]:
    """The permitted manual transcript uses the scanner identity. It is not a second principal and not a fully independent validation."""
    problems = []
    if cli.get("collection_method") != "manual_aws_cli":
        problems.append("The account inventory must be a manual AWS CLI transcript, kept separate from the Boto3 detector read.")
    if cli.get("identity") != EXPECTED_SCANNER_USER or cli.get("authentication") != "mfa_temporary_credentials":
        problems.append("The manual CLI inventory must use the existing MFA-authenticated dissertation-scanner identity.")
    if cli.get("region") != EXPECTED_REGION:
        problems.append("The manual CLI inventory must be requested in eu-west-2.")
    if cli.get("same_identity_as_detector") is not True or cli.get("same_api_as_detector") is not True:
        problems.append("The record must state that the CLI transcript and the detector share dissertation-scanner and ListTrails.")
    if cli.get("fully_independent_validation") is not False:
        problems.append("This comparison is not fully independent ground-truth validation.")
    return problems


def manual_cli_registration_problems(document: Mapping[str, Any]) -> list[str]:
    """Requirements for a finished manual CLI transcript. Execution approval is a separate gate."""
    cli = document.get("cli_inventory")
    if not isinstance(cli, Mapping):
        return ["The manual AWS CLI inventory record is missing."]
    problems = []
    if cli.get("status") != "complete":
        problems.append("The manual AWS CLI inventory is not complete.")
    if cli.get("pagination") != "complete":
        problems.append("ListTrails pagination did not finish. A partial transcript is not an account inventory.")
    if cli.get("collected_before_detector") is not True:
        problems.append("The manual CLI inventory must be collected and registered before the detector runs.")
    if document.get("derived_from_detector") is not False:
        problems.append("Expected outcomes must be registered from the CLI transcript and the written rules. Detector predictions are not that record.")
    if document.get("cli_expected_outcomes_registered_manually") is not True:
        problems.append("Expected outcomes must be registered by hand before the detector runs.")
    if document.get("account_list_complete") is not True:
        problems.append("A finished CLI pagination is required before the account list is marked complete.")
    detector = document.get("detector_evidence")
    if not isinstance(detector, Mapping) or detector.get("source") != "boto3" or detector.get("executed") is not False:
        problems.append("The Boto3 detector read must still be unexecuted when the CLI inventory is registered.")
    problems.extend(_cli_method_problems(cli))
    return problems


def plan_lines(
    scope: Mapping[str, Any],
    *,
    experiment_id: str | None,
    execute: bool,
    confirmation: str | None = None,
    expected_account_id: str | None = None,
    ground_truth: Mapping[str, Any] | None = None,
) -> list[str]:
    """Describe the loaded scope and this invocation. This does not call AWS."""
    document = ground_truth or {}
    selected = experiment_id if experiment_id else "not selected"
    if document.get("observation_status") == "regional_console_recorded":
        ground_truth_line = "operator ground truth: London console recorded; manual CLI inventory not supplied; account inventory incomplete"
    elif document.get("observation_status") == "observed" and document.get("account_list_complete") is True:
        ground_truth_line = "operator ground truth: empty account inventory registered; live execution is a separate authorisation"
    else:
        ground_truth_line = "operator ground truth: unobserved"
    calls_permitted = bool(execute) and not execution_blockers(
        scope,
        expected_account_id=expected_account_id,
        confirmation=confirmation,
        experiment_id=experiment_id,
        ground_truth=document,
    )
    if calls_permitted:
        read_lines = [
            "sts:GetCallerIdentity for dissertation-scanner is permitted for this live read",
            "cloudtrail:ListTrails is permitted in eu-west-2 and every pagination token is followed",
            "cloudtrail:DescribeTrails with includeShadowTrails true is permitted in eu-west-2",
            "cloudtrail:GetTrailStatus is permitted only when HomeRegion is eu-west-2",
        ]
    else:
        read_lines = [
            "sts:GetCallerIdentity is not called in this run",
            "cloudtrail:ListTrails is not called in this run",
            "cloudtrail:DescribeTrails is not called in this run",
            "cloudtrail:GetTrailStatus is not called in this run",
        ]
    return [
        "offline fixtures use evaluate_cloudtrail and apply_severity and are outside this AWS read",
        f"scanner identity: {scope.get('scanner_user') or 'not named'}",
        f"region: {scope.get('region') or 'not named'}",
        f"selected experiment: {selected}",
        f"operator approval: {'approved' if scope.get('operator_approved') is True else 'not approved'}",
        f"live execution authorisation: {'authorised' if scope.get('live_execution_authorised') is True else 'not authorised'}",
        ground_truth_line,
        f"execution mode: {'live' if execute else 'dry run'}",
        f"AWS API calls: {'permitted' if calls_permitted else 'not permitted'}",
        "positive misconfiguration cases remain restricted to offline fixtures",
        *read_lines,
        "not called: GetTrail, GetEventSelectors, CreateTrail, UpdateTrail, DeleteTrail, StartLogging, StopLogging, and any S3, IAM, CloudWatch or KMS write",
        "Account completeness comes from a finished ListTrails pagination. DescribeTrails is not an account inventory.",
    ]


def output_directory_allowed(path: Path, project_root: Path) -> str | None:
    resolved = path.resolve()
    controlled = project_root / "research_results" / "aws_multiservice" / "controlled_experiments"
    blocked = (
        project_root / "research_results" / "aws_multiservice" / "archive",
        controlled / "runs",
        controlled / "final_evaluation",
        controlled / "vpc_runs",
        controlled / "vpc_offline_fixtures",
        controlled / "vpc_final_evaluation",
        controlled / "ec2_runs",
        controlled / "ec2_offline_fixtures",
        controlled / "ec2_preparation",
        controlled / "ec2_final_evaluation",
        controlled / "cloudtrail_preparation",
        project_root / "supervisor_package",
        project_root / "backups",
        project_root / "models",
        project_root / "research_results" / "final_evaluation",
    )
    for parent in blocked:
        parent = parent.resolve()
        if resolved == parent or _is_relative_to(resolved, parent):
            return "Refusing to write into preserved research evidence."
    return None


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _elapsed(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 3)


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class _RecordingClient:
    def __init__(self, inner: Any, calls: list[dict[str, Any]], service: str):
        self._inner = inner
        self._calls = calls
        self._service = service

    def __getattr__(self, name: str):
        if name in MUTATING_OPERATIONS or name in NOT_REQUIRED_OPERATIONS:
            raise RuntimeError(f"Refusing CloudTrail operation {name}.")
        target = getattr(self._inner, name)
        if not callable(target):
            return target

        def wrapped(**kwargs: Any):
            started = time.perf_counter()
            try:
                result = target(**kwargs)
            except Exception as error:
                self._calls.append(
                    {
                        "call_index": len(self._calls) + 1,
                        "service": self._service,
                        "operation": name,
                        "outcome": "error",
                        "error_class": error.__class__.__name__,
                        "elapsed_ms": _elapsed(started),
                    }
                )
                raise
            self._calls.append(
                {
                    "call_index": len(self._calls) + 1,
                    "service": self._service,
                    "operation": name,
                    "outcome": "success",
                    "error_class": "",
                    "elapsed_ms": _elapsed(started),
                }
            )
            return result

        return wrapped


class _RecordingSession:
    def __init__(self, inner: Any, calls: list[dict[str, Any]]):
        self._inner = inner
        self._calls = calls

    def __getattr__(self, name: str):
        return getattr(self._inner, name)

    def client(self, name: str, **kwargs: Any):
        if name != "sts":
            raise RuntimeError("The identity check may create only an STS client.")
        if kwargs.get("region_name") not in (None, EXPECTED_REGION):
            raise RuntimeError("Refusing to create a client outside eu-west-2.")
        return _RecordingClient(self._inner.client(name, **kwargs), self._calls, "sts")


def configuration_problems(collected: Mapping[str, Any], ground_truth: Mapping[str, Any]) -> list[str]:
    """Compare collected trail fields with the operator record. Detector labels are not an input."""
    problems = []
    fatal = [item for item in collected.get("errors") or [] if isinstance(item, Mapping) and item.get("class") in API_FAILURE_CLASSES]
    if fatal:
        problems.append("Trail collection failed. The failure is not a compliant result and is not evidence that no trail exists.")
    if collected.get("account_level_complete") is not True:
        problems.append("The account trail list was not complete. Absence cannot be concluded.")
    resources = [item for item in collected.get("resources") or [] if isinstance(item, Mapping)]
    recorded = [item for item in ground_truth.get("trails") or [] if isinstance(item, Mapping)]
    collected_names = [str(item.get("name")) for item in resources]
    recorded_names = [str(item.get("name")) for item in recorded]
    if collected_names != recorded_names and set(collected_names) != set(recorded_names):
        problems.append("The collected trail names do not match the operator record.")
    recorded_index = {str(item.get("name")): item for item in recorded}
    for trail in resources:
        name = str(trail.get("name"))
        operator = recorded_index.get(name)
        if operator is None:
            problems.append(f"Collected trail {name} is not in the operator record.")
            continue
        for field in ("home_region", "is_multi_region", "log_file_validation_enabled"):
            if trail.get(field) != operator.get(field):
                problems.append(f"{name} {field} does not match the operator record.")
        home = trail.get("home_region")
        if home != AUTHORISED_HOME_REGION:
            if trail.get("status_skipped") != "home_region_outside_authorised_regions" or trail.get("is_logging") is not None:
                problems.append(f"{name} is homed outside eu-west-2 and its logging status was not left unread.")
        elif trail.get("is_logging") != operator.get("is_logging"):
            problems.append(f"{name} logging status does not match the operator record.")
    return problems


def _live_comparisons(
    outcomes: list[Mapping[str, Any]],
    ground_truth: Mapping[str, Any],
    *,
    accepted: bool,
    reason: str,
) -> list[dict[str, str]]:
    expected_rows = [item for item in ground_truth.get("expected_assessments") or [] if isinstance(item, Mapping)]
    if not expected_rows:
        return []
    actual = [
        {
            "rule_id": row.get("rule_id"),
            "resource_id": row.get("resource_id"),
            "assessment_status": row.get("assessment_status"),
        }
        for row in outcomes
    ]
    compared = compare_case(actual, list(expected_rows))
    if accepted:
        for row in compared:
            row["case_id"] = LIVE_EXPERIMENT_ID
        return compared
    excluded = _excluded(reason or "experiment_not_valid")
    for row in compared:
        row["case_id"] = LIVE_EXPERIMENT_ID
        row["classification"] = excluded["classification"]
        row["metrics_inclusion"] = excluded["metrics_inclusion"]
        row["exclusion_reason"] = excluded["exclusion_reason"]
    return compared


def execute_cloudtrail_read(
    scope: Mapping[str, Any],
    *,
    experiment_id: str | None,
    expected_account_id: str | None,
    confirmation: str | None,
    ground_truth: Mapping[str, Any],
    session: Any = None,
    credentials: Any = None,
    client_factory: Callable[[], Mapping[str, Any]] | None = None,
    output_dir: Path | None = None,
    run_stamp: str | None = None,
) -> dict[str, Any]:
    """Read account trail configuration, or return before any client is used."""
    blockers = execution_blockers(
        scope,
        expected_account_id=expected_account_id,
        confirmation=confirmation,
        experiment_id=experiment_id,
        ground_truth=ground_truth,
    )
    if blockers:
        return {"executed": False, "blockers": blockers, "aws_call_count": 0}
    refusal = temporary_status(credentials)
    if refusal:
        return {"executed": False, "blockers": [refusal], "aws_call_count": 0}
    if session is None or client_factory is None:
        return {"executed": False, "blockers": ["session_not_supplied"], "aws_call_count": 0}
    destination = None
    if output_dir is not None:
        stamp = run_stamp or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        destination = output_dir / LIVE_EXPERIMENT_ID / stamp
        try:
            destination.mkdir(parents=True, exist_ok=False)
        except FileExistsError:
            return {"executed": False, "blockers": [f"Refusing to overwrite {destination.name}."], "aws_call_count": 0}
    calls: list[dict[str, Any]] = []
    started_at = _utc()
    started = time.perf_counter()
    identity_started = time.perf_counter()
    identity = authenticate_session(
        _RecordingSession(session, calls),
        expected_account_id=expected_account_id,
        expected_region=EXPECTED_REGION,
        expected_iam_user_name=EXPECTED_SCANNER_USER,
    )
    authentication_ms = _elapsed(identity_started)
    collected: dict[str, Any] = {"errors": [], "resources": [], "account_level_complete": False}
    collection_ms = 0.0
    verification_ms = 0.0
    evaluation_ms = 0.0
    scoring_ms = 0.0
    outcomes: list[dict[str, Any]] = []
    problems: list[str] = []
    if not identity.ok:
        problems.append(identity.status or "identity_not_authenticated")
    else:
        clients = client_factory()
        cloudtrail = _RecordingClient(clients["cloudtrail"], calls, "cloudtrail")
        collection_started = time.perf_counter()
        collected = collect_cloudtrail(
            cloudtrail,
            scope_mode="account",
            authorised_home_regions=frozenset({AUTHORISED_HOME_REGION}),
        )
        collection_ms = _elapsed(collection_started)
        verification_started = time.perf_counter()
        problems.extend(configuration_problems(collected, ground_truth))
        verification_ms = _elapsed(verification_started)
        evaluation_started = time.perf_counter()
        findings = evaluate_cloudtrail(
            collected,
            EvaluationConfig(evidence_source="live_cloudtrail_read", session_region=EXPECTED_REGION),
        )
        evaluation_ms = _elapsed(evaluation_started)
        scoring_started = time.perf_counter()
        ranked = apply_severity(findings)
        scoring_ms = _elapsed(scoring_started)
        outcomes = _rows_from_ranked(LIVE_EXPERIMENT_ID, ranked)
    valid = not problems
    comparisons = _live_comparisons(
        outcomes,
        ground_truth,
        accepted=valid,
        reason="" if valid else "; ".join(problems),
    )
    report = {
        "executed": True,
        "evidence_label": LIVE_EVIDENCE_LABEL,
        "experiment_id": LIVE_EXPERIMENT_ID,
        "valid_for_accuracy": valid,
        "invalid_reason": "" if valid else "; ".join(problems),
        "outcomes": outcomes,
        "aws_call_count": len(calls),
        "identity": {
            "status": identity.status,
            "user_name": identity.iam_user_name,
            "account_matched": identity.status == "authenticated",
        },
        "started_at": started_at,
        "finished_at": _utc(),
        "authentication_ms": authentication_ms,
        "collection_ms": collection_ms,
        "verification_ms": verification_ms,
        "evaluation_ms": evaluation_ms,
        "scoring_ms": scoring_ms,
        "end_to_end_ms": _elapsed(started),
        "historical_evidence_modified": False,
        "offline_fixtures_combined": False,
        "comparisons": comparisons,
        "assessment_coverage": assessment_coverage(comparisons) if comparisons else None,
        "pagination": "ListTrails is paginated. The account inventory is complete only after every page. DescribeTrails has no continuation token and is not an account inventory.",
        "home_region_restriction": AUTHORISED_HOME_REGION,
    }
    if destination is not None:
        _write_live_evidence(destination, report=report, calls=calls, collected=collected, problems=problems)
        report["output_dir"] = str(destination)
    return report


def _write_live_evidence(
    destination: Path,
    *,
    report: Mapping[str, Any],
    calls: list[Mapping[str, Any]],
    collected: Mapping[str, Any],
    problems: list[str],
) -> None:
    _write_json(destination / "execution_summary.json", report)
    outcome_fields = [
        "case_id",
        "rule_id",
        "resource_id",
        "assessment_status",
        "finding_class",
        "priority_score",
        "priority_band",
        "exposure",
    ]
    _write_csv(destination / "actual_rule_outcomes.csv", outcome_fields, list(report.get("outcomes") or []))
    _write_csv(
        destination / "expected_vs_actual.csv",
        ["case_id", "rule_id", "resource_id", "expected_status", "actual_status", "classification", "metrics_inclusion", "exclusion_reason"],
        list(report.get("comparisons") or []),
    )
    scored = [row for row in report.get("outcomes") or [] if row.get("priority_score") is not None]
    _write_csv(
        destination / "risk_findings.csv",
        ["case_id", "rule_id", "resource_id", "finding_class", "priority_score", "priority_band", "exposure"],
        scored,
    )
    _write_csv(
        destination / "api_performance.csv",
        ["call_index", "service", "operation", "outcome", "error_class", "elapsed_ms"],
        list(calls),
    )
    resources = []
    for item in collected.get("resources") or []:
        if isinstance(item, Mapping):
            resources.append(
                {
                    "name": item.get("name"),
                    "home_region": item.get("home_region"),
                    "is_multi_region": item.get("is_multi_region"),
                    "log_file_validation_enabled": item.get("log_file_validation_enabled"),
                    "is_logging": item.get("is_logging"),
                    "status_skipped": item.get("status_skipped"),
                    "status_error_class": None if not item.get("status_error") else item["status_error"].get("class"),
                }
            )
    _write_json(
        destination / "configuration_evidence.json",
        {
            "evidence_label": LIVE_EVIDENCE_LABEL,
            "problems": problems,
            "account_level_complete": collected.get("account_level_complete"),
            "trails": resources,
            "not_read": [
                "CloudTrail event history.",
                "Log objects and digest files.",
                "Event selectors. IsLogging does not prove which events are selected.",
                "GetTrailStatus for a trail whose HomeRegion is not eu-west-2.",
            ],
        },
    )


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(redact_text(json.dumps(payload, indent=2, default=str)) + "\n", encoding="utf-8")


def _write_csv(path: Path, fieldnames: list[str], rows: list[Mapping[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: redact_text(str(row.get(key, "") if row.get(key) is not None else "")) for key in fieldnames})


def main(argv: list[str] | None = None, *, session_factory: Callable[..., Any] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only CloudTrail experiment. Does not create or change a trail.")
    parser.add_argument("--scope", required=True)
    parser.add_argument("--experiment", default="")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--confirm", default="")
    parser.add_argument("--expected-account-id", default="")
    parser.add_argument("--profile", default="")
    parser.add_argument("--output-dir", default="")
    parser.add_argument("--ground-truth", default="")
    args = parser.parse_args(argv)
    scope_path = Path(args.scope)
    expected_path = (
        Path(args.ground_truth)
        if args.ground_truth
        else scope_path.parent / "cloudtrail_preparation" / "cloudtrail_live_ground_truth.json"
    )
    try:
        scope = load_json(scope_path)
        ground_truth = load_json(expected_path)
    except (OSError, json.JSONDecodeError):
        print("The scope or ground-truth file could not be read. No AWS calls were made.")
        return 2
    print("CloudTrail experiment plan:")
    for line in plan_lines(
        scope,
        experiment_id=args.experiment or None,
        execute=bool(args.execute),
        confirmation=args.confirm or None,
        expected_account_id=args.expected_account_id or None,
        ground_truth=ground_truth,
    ):
        print(f"- {line}")
    if not args.execute:
        print("Dry run only. No AWS calls were made.")
        return 0
    blockers = execution_blockers(
        scope,
        expected_account_id=args.expected_account_id or None,
        confirmation=args.confirm or None,
        experiment_id=args.experiment or None,
        ground_truth=ground_truth,
    )
    if blockers:
        print("Execution refused. No AWS calls were made.")
        for item in blockers:
            print(f"- {item}")
        return 2
    project_root = Path(__file__).resolve().parents[2]
    output_dir = Path(args.output_dir) if args.output_dir else scope_path.parent / "cloudtrail_runs"
    unsafe = output_directory_allowed(output_dir, project_root)
    if unsafe:
        print(unsafe + " No AWS calls were made.")
        return 2
    if args.profile and os.environ.get("AWS_ACCESS_KEY_ID"):
        print("Both a profile and AWS_ACCESS_KEY_ID are set. Refusing to choose. No AWS calls were made.")
        return 2
    factory = session_factory or _session_for_read
    try:
        session = factory(profile_name=args.profile or None, region_name=EXPECTED_REGION)
        resolved = session.get_credentials()
        frozen = None if resolved is None else resolved.get_frozen_credentials()
    except Exception:
        print("The AWS session could not be prepared. The error text was not printed. No service calls were made.")
        return 2
    if frozen is None:
        print("Temporary credentials were not available. No service calls were made.")
        return 2
    try:
        report = execute_cloudtrail_read(
            scope,
            experiment_id=args.experiment or None,
            expected_account_id=args.expected_account_id,
            confirmation=args.confirm,
            ground_truth=ground_truth,
            session=session,
            credentials=frozen,
            client_factory=lambda: {"cloudtrail": session.client("cloudtrail", region_name=EXPECTED_REGION)},
            output_dir=output_dir,
        )
    except Exception:
        print("The CloudTrail experiment stopped. The error text was not printed.")
        return 1
    if not report.get("executed"):
        print("Execution refused. No further AWS calls were made.")
        for item in report.get("blockers") or []:
            print(f"- {item}")
        return 2
    print(f"Valid for accuracy evaluation: {report.get('valid_for_accuracy')}")
    print("Redacted experiment results were written to a new timestamped directory.")
    return 0


def _session_for_read(*, profile_name: str | None, region_name: str):
    from src.aws_security.authentication import default_session_factory

    if region_name != EXPECTED_REGION:
        raise RuntimeError("Refusing to create a session outside eu-west-2.")
    return default_session_factory(profile_name=profile_name, region_name=region_name)


if __name__ == "__main__":
    raise SystemExit(main())
