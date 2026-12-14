"""Read-only controlled S3 experiment runner.

Importing this module does not contact AWS and does not read credentials.
A live run requires an approved scope, the experiment confirmation phrase,
a caller-supplied account id, and temporary credentials. Expected outcomes
are read from the independent ground-truth file. This module does not
reimplement S3-001, S3-002, or S3-003.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.aws_security.authentication import authenticate_session
from src.aws_security.collector import (
    classify_client_error,
    collect_account_public_access_block,
    collect_s3,
)
from src.aws_security.live_validation import redact_object, temporary_status
from src.aws_security.risk_prioritisation import apply_severity
from src.aws_security.s3_checks import PUBLIC_URIS, evaluate_s3
from src.aws_security.schemas import EXPECTED_REGION, EXPECTED_SCANNER_USER, EvaluationConfig

CONFIRMATION_PHRASE = "I APPROVE READ-ONLY S3 EXPERIMENT FOR THE NAMED BUCKET"
BUCKET_NAME = "dissertation-security-lab-20261207"
EXPERIMENT_IDS = ("EXP-S3-A", "EXP-S3-B", "EXP-S3-C")
RULE_IDS = ("S3-001", "S3-002", "S3-003")
BINARY_STATUSES = frozenset({"PASS", "FAIL"})
CLASSIFICATION_COUNTS = ("TP", "TN", "FP", "FN")
ACCOUNT_ID = re.compile(r"^\d{12}$")
EVIDENCE_LABEL = (
    "CONTROLLED S3 EXPERIMENT EVIDENCE. Not initial live-validation evidence. Not a synthetic fixture."
)
REPEATED_OBSERVATION_NOTE = (
    "The nine planned rule assessments are repeated observations of one bucket across three "
    "configuration states, not nine independent resources."
)
SCOPE_KEYS = frozenset(
    {
        "label",
        "operator_approved",
        "region",
        "bucket_name",
        "collect_account_public_access_block",
        "notes",
    }
)
OUTPUT_FILES = (
    "configuration_evidence.json",
    "actual_rule_outcomes.csv",
    "expected_vs_actual.csv",
    "risk_findings.csv",
    "api_performance.csv",
    "execution_summary.json",
)
TIMER_DEFINITIONS = {
    "authentication_ms": "STS GetCallerIdentity and the scanner identity checks.",
    "configuration_collection_ms": "Named-bucket S3 configuration reads and the account Block Public Access read.",
    "rule_evaluation_ms": "evaluate_s3 only. This step does not call AWS and does not reimplement the rules.",
    "risk_scoring_ms": "apply_severity from aws_security.risk_prioritisation. This is not src.risk_engine.",
    "end_to_end_ms": (
        "authentication_ms + configuration_collection_ms + rule_evaluation_ms + risk_scoring_ms, "
        "including only the Python between those steps. Writing the result files is excluded. "
        "The sum of API durations is a different measurement."
    ),
}


def load_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError(f"{path.name} must be a JSON object.")
    return payload


def validate_scope(scope: Mapping[str, Any]) -> list[str]:
    problems: list[str] = []
    unknown = set(scope) - SCOPE_KEYS
    if unknown:
        problems.append("The scope contains fields this experiment does not run: " + ", ".join(sorted(unknown)))
    if scope.get("region") != EXPECTED_REGION:
        problems.append("The experiment region must be eu-west-2.")
    if scope.get("bucket_name") != BUCKET_NAME:
        problems.append(f"The only authorised bucket is {BUCKET_NAME}.")
    if scope.get("collect_account_public_access_block") is not True:
        problems.append("Account Block Public Access collection must be enabled.")
    if not isinstance(scope.get("operator_approved"), bool):
        problems.append("operator_approved must be a boolean.")
    notes = scope.get("notes", [])
    if not isinstance(notes, list) or any(not isinstance(item, str) for item in notes):
        problems.append("notes must be a list of strings.")
    return problems


def validate_ground_truth(payload: Mapping[str, Any]) -> list[str]:
    problems: list[str] = []
    if payload.get("bucket_name") != BUCKET_NAME:
        problems.append("Ground truth names a different bucket.")
    experiments = payload.get("experiments")
    if not isinstance(experiments, Mapping):
        return problems + ["Ground truth has no experiments object."]
    for experiment_id in EXPERIMENT_IDS:
        item = experiments.get(experiment_id)
        if not isinstance(item, Mapping):
            problems.append(f"{experiment_id} is missing from the ground truth.")
            continue
        if item.get("observation_status") not in {"observed", "planned"}:
            problems.append(f"{experiment_id} observation_status must be observed or planned.")
        if item.get("versioning") not in {"Disabled", "Enabled", "Suspended"}:
            problems.append(f"{experiment_id} versioning is not a recognised state.")
        expected = item.get("expected")
        if not isinstance(expected, Mapping) or set(expected) != set(RULE_IDS):
            problems.append(f"{experiment_id} must define S3-001, S3-002, and S3-003.")
        elif any(expected.get(rule_id) not in BINARY_STATUSES for rule_id in RULE_IDS):
            problems.append(f"{experiment_id} expected outcomes must be PASS or FAIL.")
    return problems


def execution_blockers(
    scope: Mapping[str, Any],
    ground_truth: Mapping[str, Any],
    *,
    experiment_id: str,
    expected_account_id: str | None,
    confirmation: str | None,
) -> list[str]:
    problems = validate_scope(scope)
    problems.extend(validate_ground_truth(ground_truth))
    if experiment_id not in EXPERIMENT_IDS:
        problems.append("The experiment id is not one of EXP-S3-A, EXP-S3-B, or EXP-S3-C.")
        return problems
    experiment = ground_truth["experiments"][experiment_id]
    if experiment.get("observation_status") != "observed":
        problems.append(
            f"{experiment_id} is planned. It cannot be executed until the operator confirms the new state."
        )
    if confirmation != CONFIRMATION_PHRASE:
        problems.append("The confirmation phrase was not accepted.")
    if not isinstance(expected_account_id, str) or ACCOUNT_ID.fullmatch(expected_account_id) is None:
        problems.append("An expected 12-digit account id must be supplied by the operator.")
    if scope.get("operator_approved") is not True:
        problems.append("operator_approved is not true.")
    return problems


def plan_operations(experiment_id: str) -> list[str]:
    return [
        f"experiment {experiment_id}",
        f"bucket {BUCKET_NAME} only",
        "sts:GetCallerIdentity for dissertation-scanner",
        "s3:GetBucketLocation, then bucket Block Public Access, policy status, bucket policy, ACL, encryption, and versioning",
        "s3:GetAccountPublicAccessBlock through the S3 Control client",
        "evaluate S3-001, S3-002, and S3-003 with the existing rule module",
        "score FAIL findings with the multi-service risk proposal",
        "not called: ListBucket, GetObject, PutObject, PutBucketVersioning, PutPublicAccessBlock, DeleteBucket, or any IAM write",
    ]


def output_directory_allowed(path: Path, project_root: Path) -> str | None:
    resolved = path.resolve()
    archive = (project_root / "research_results" / "aws_multiservice" / "archive").resolve()
    evidence = (project_root / "research_results" / "aws_multiservice" / "live_validation_evidence.json").resolve()
    fixtures = (project_root / "tests" / "aws_security" / "fixtures").resolve()
    if resolved == archive or _is_relative_to(resolved, archive):
        return "Refusing to write into the live-validation archive."
    if resolved == evidence or _is_relative_to(evidence, resolved):
        return "Refusing to write where the output directory contains the live-validation evidence."
    if resolved == fixtures or _is_relative_to(resolved, fixtures):
        return "Refusing to write into the synthetic fixtures."
    return None


def execute_s3_experiment(
    scope: Mapping[str, Any],
    ground_truth: Mapping[str, Any],
    *,
    experiment_id: str,
    expected_account_id: str | None,
    confirmation: str | None,
    session: Any = None,
    credentials: Any = None,
    client_factory: Callable[[], Mapping[str, Any]] | None = None,
    output_dir: Path | None = None,
    run_stamp: str | None = None,
    client_source: str = "injected_session",
) -> dict[str, Any]:
    """Run one read-only S3 experiment, or return before any client is used."""
    blockers = execution_blockers(
        scope,
        ground_truth,
        experiment_id=experiment_id,
        expected_account_id=expected_account_id,
        confirmation=confirmation,
    )
    if blockers:
        return {"executed": False, "blockers": blockers}
    refusal = temporary_status(credentials)
    if refusal:
        return {"executed": False, "identity": {"status": refusal}, "blockers": [refusal]}
    if session is None or client_factory is None or output_dir is None:
        return {"executed": False, "identity": {"status": "session_not_supplied"}, "blockers": ["session_not_supplied"]}
    if client_source not in {"injected_session", "boto3_session"}:
        return {"executed": False, "blockers": ["Unsupported client source."]}

    stamp = run_stamp or datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination = output_dir / experiment_id / stamp
    try:
        destination.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        return {
            "executed": False,
            "blockers": [f"Refusing to overwrite {destination.name}."],
        }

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
    experiment = ground_truth["experiments"][experiment_id]
    collection_ms = None
    evaluation_ms = None
    scoring_ms = None
    observed: dict[str, Any] = {}
    ranked: list[Any] = []
    invalid_reason = ""
    if not identity.ok:
        invalid_reason = "identity_not_authenticated"
    else:
        clients = client_factory()
        collection_started = time.perf_counter()
        observed = _collect(clients, calls, identity.account_id)
        collection_ms = _elapsed(collection_started)
        invalid_reason = _validity_reason(observed, experiment)
        config = EvaluationConfig(evidence_source="controlled_s3_experiment", session_region=EXPECTED_REGION)
        evaluation_started = time.perf_counter()
        findings = evaluate_s3(observed["section"], config)
        evaluation_ms = _elapsed(evaluation_started)
        scoring_started = time.perf_counter()
        ranked = apply_severity(findings)
        scoring_ms = _elapsed(scoring_started)
    end_to_end_ms = _elapsed(started)
    finished_at = _utc()
    valid = invalid_reason == ""
    comparisons = _comparisons(experiment, ranked, valid=valid, invalid_reason=invalid_reason)
    _write_outputs(
        destination,
        experiment_id=experiment_id,
        experiment=experiment,
        identity=identity,
        observed=observed,
        ranked=ranked,
        comparisons=comparisons,
        calls=calls,
        started_at=started_at,
        finished_at=finished_at,
        authentication_ms=authentication_ms,
        collection_ms=collection_ms,
        evaluation_ms=evaluation_ms,
        scoring_ms=scoring_ms,
        end_to_end_ms=end_to_end_ms,
        valid=valid,
        invalid_reason=invalid_reason,
        client_source=client_source,
    )
    return {
        "executed": True,
        "output_dir": str(destination),
        "valid_for_accuracy": valid,
        "invalid_reason": invalid_reason,
        "live_aws_evidence": client_source == "boto3_session",
    }


def binary_metrics(rows: list[Mapping[str, str]]) -> dict[str, Any]:
    """Calculate binary metrics for rows already accepted as comparable.

    FAIL is the positive class and PASS is the negative class. This function
    does not decide whether a research directory is complete.
    """
    counts = Counter(row.get("classification") for row in rows)
    tp = counts["TP"]
    tn = counts["TN"]
    fp = counts["FP"]
    fn = counts["FN"]
    used = tp + tn + fp + fn
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    return {
        "positive_class": "FAIL",
        "negative_class": "PASS",
        "true_positives": tp,
        "true_negatives": tn,
        "false_positives": fp,
        "false_negatives": fn,
        "assessments_in_metrics": used,
        "accuracy": _ratio(tp + tn, used),
        "precision": precision,
        "recall": recall,
        "f1_score": _f1(precision, recall),
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
        "repeated_observation_note": REPEATED_OBSERVATION_NOTE,
    }


def aggregate_experiments(runs_dir: Path, ground_truth: Mapping[str, Any]) -> dict[str, Any]:
    """Summarise completed run directories. Metrics stay unset when none qualify."""
    comparable: list[dict[str, str]] = []
    excluded: list[dict[str, str]] = []
    completed_runs: list[str] = []
    if runs_dir.exists():
        for summary_path in sorted(runs_dir.glob("*/*/execution_summary.json")):
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            if summary.get("evidence_label") != EVIDENCE_LABEL:
                continue
            completed_runs.append(str(summary_path.parent))
            table_path = summary_path.with_name("expected_vs_actual.csv")
            for row in csv.DictReader(table_path.open(encoding="utf-8")):
                if summary.get("valid_for_accuracy") is True and row.get("classification") in CLASSIFICATION_COUNTS:
                    comparable.append(row)
                else:
                    excluded.append(
                        {
                            "experiment_id": row.get("experiment_id", ""),
                            "rule_id": row.get("rule_id", ""),
                            "reason": row.get("exclusion_reason") or summary.get("invalid_reason") or "excluded",
                        }
                    )
    experiments = ground_truth.get("experiments") if isinstance(ground_truth.get("experiments"), Mapping) else {}
    valid_ids = {row.get("experiment_id") for row in comparable}
    unexecuted = [
        {
            "experiment_id": experiment_id,
            "observation_status": item.get("observation_status"),
            "reason": "planned" if item.get("observation_status") != "observed" else "observed_but_no_valid_completed_run",
        }
        for experiment_id, item in experiments.items()
        if isinstance(item, Mapping) and experiment_id not in valid_ids
    ]
    calculated = bool(comparable)
    metrics = binary_metrics(comparable) if calculated else {
        "positive_class": "FAIL",
        "negative_class": "PASS",
        "true_positives": None,
        "true_negatives": None,
        "false_positives": None,
        "false_negatives": None,
        "assessments_in_metrics": 0,
        "accuracy": None,
        "precision": None,
        "recall": None,
        "f1_score": None,
        "false_positive_rate": None,
        "false_negative_rate": None,
        "repeated_observation_note": REPEATED_OBSERVATION_NOTE,
    }
    return {
        "evidence_label": "S3 EXPERIMENT AGGREGATION. Metrics are omitted until a valid completed run exists.",
        "metrics_calculated": calculated,
        "metrics": metrics,
        "excluded_assessments": excluded,
        "excluded_count": len(excluded),
        "unexecuted_or_not_yet_valid": unexecuted,
        "completed_run_directories": completed_runs,
        "repeated_observation_note": REPEATED_OBSERVATION_NOTE,
    }


def main(argv: list[str] | None = None, *, session_factory: Callable[..., Any] | None = None) -> int:
    """Operator entry point. Returns a process status and does not print secrets."""
    parser = argparse.ArgumentParser(description="Read-only controlled S3 experiment. Does not change the bucket.")
    parser.add_argument("--scope", required=True)
    parser.add_argument("--ground-truth", default="")
    parser.add_argument("--experiment", required=True)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--confirm", default="")
    parser.add_argument("--expected-account-id", default="")
    parser.add_argument("--profile", default="")
    parser.add_argument("--output-dir", default="")
    args = parser.parse_args(argv)
    scope_path = Path(args.scope)
    try:
        scope = load_json(scope_path)
        ground_path = Path(args.ground_truth) if args.ground_truth else scope_path.with_name("s3_expected_outcomes.json")
        ground_truth = load_json(ground_path)
    except (OSError, ValueError, json.JSONDecodeError):
        print("The scope or ground-truth file could not be read. No AWS calls were made.")
        return 2

    print("Planned read-only S3 experiment:")
    for item in plan_operations(args.experiment):
        print(f"- {item}")
    problems = validate_scope(scope) + validate_ground_truth(ground_truth)
    if args.experiment not in EXPERIMENT_IDS:
        problems.append("The experiment id is not one of EXP-S3-A, EXP-S3-B, or EXP-S3-C.")
    if problems:
        print("Scope or ground truth rejected. No AWS calls were made.")
        for item in problems:
            print(f"- {item}")
        return 2
    if not args.execute:
        state = ground_truth["experiments"][args.experiment]["observation_status"]
        print(f"Observation status: {state}")
        print("Dry run only. No AWS calls were made.")
        return 0

    project_root = Path(__file__).resolve().parents[2]
    output_dir = Path(args.output_dir) if args.output_dir else scope_path.parent / "runs"
    unsafe = output_directory_allowed(output_dir, project_root)
    if unsafe:
        print(unsafe + " No AWS calls were made.")
        return 2
    blockers = execution_blockers(
        scope,
        ground_truth,
        experiment_id=args.experiment,
        expected_account_id=args.expected_account_id,
        confirmation=args.confirm,
    )
    if blockers:
        print("Execution refused. No AWS calls were made.")
        for item in blockers:
            print(f"- {item}")
        return 2
    if args.profile and _environment_has_access_key():
        print("Both a profile and AWS_ACCESS_KEY_ID are set. Refusing to choose. No AWS calls were made.")
        return 2

    factory = session_factory or _boto3_session
    client_source = "boto3_session" if session_factory is None else "injected_session"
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
        report = execute_s3_experiment(
            scope,
            ground_truth,
            experiment_id=args.experiment,
            expected_account_id=args.expected_account_id,
            confirmation=args.confirm,
            session=session,
            credentials=frozen,
            client_factory=lambda: _clients_for(session),
            output_dir=output_dir,
            client_source=client_source,
        )
    except Exception:
        print("The S3 experiment stopped. The error text was not printed.")
        return 1
    if not report.get("executed"):
        print("Execution refused. No further AWS calls were made.")
        return 2
    print(f"Valid for accuracy evaluation: {report.get('valid_for_accuracy')}")
    print("Redacted experiment results were written to a new timestamped directory.")
    return 0


def _collect(clients: Mapping[str, Any], calls: list[dict[str, Any]], account_id: str | None) -> dict[str, Any]:
    section = collect_s3(_RecordingClient(clients["s3"], calls, "s3"), [BUCKET_NAME])
    account_block = collect_account_public_access_block(
        _RecordingClient(clients["s3control"], calls, "s3control"),
        str(account_id or ""),
    )
    section["account_public_access_block"] = account_block
    resources = list(section.get("resources") or [])
    bucket = resources[0] if resources else {}
    return {"section": section, "bucket": bucket, "account_block": account_block}


def _validity_reason(observed: Mapping[str, Any], experiment: Mapping[str, Any]) -> str:
    bucket = observed.get("bucket") or {}
    if bucket.get("identity_error"):
        return "bucket_not_collected"
    if bucket.get("region") != EXPECTED_REGION:
        return "region_mismatch"
    if bucket.get("versioning_collected") is not True:
        return "missing_versioning_evidence"
    if bucket.get("versioning") != experiment.get("versioning"):
        return "versioning_state_mismatch"
    return ""


def _comparisons(experiment: Mapping[str, Any], ranked: list[Any], *, valid: bool, invalid_reason: str) -> list[dict[str, str]]:
    actual = {item.finding.rule_id: item for item in ranked}
    rows = []
    for rule_id in RULE_IDS:
        item = actual.get(rule_id)
        actual_status = item.finding.assessment_status if item is not None else ""
        expected = str(experiment["expected"][rule_id])
        if not valid:
            classification, exclusion = "", invalid_reason
        elif actual_status not in BINARY_STATUSES or expected not in BINARY_STATUSES:
            classification, exclusion = "", actual_status or "missing_result"
        else:
            classification = _label(expected, actual_status)
            exclusion = ""
        rows.append(
            {
                "experiment_id": str(experiment.get("experiment_id") or ""),
                "rule_id": rule_id,
                "expected_status": expected,
                "actual_status": actual_status,
                "versioning_expected": str(experiment.get("versioning") or ""),
                "versioning_observed": "",
                "match": "not_used" if not valid else ("yes" if classification in {"TP", "TN"} else "no"),
                "classification": classification,
                "exclusion_reason": exclusion,
            }
        )
    return rows


def _label(expected: str, actual: str) -> str:
    if expected == "FAIL" and actual == "FAIL":
        return "TP"
    if expected == "PASS" and actual == "PASS":
        return "TN"
    if expected == "PASS" and actual == "FAIL":
        return "FP"
    return "FN"


def _write_outputs(destination: Path, **details: Any) -> None:
    experiment = details["experiment"]
    observed_versioning = str((details["observed"].get("bucket") or {}).get("versioning") or "")
    for row in details["comparisons"]:
        row["experiment_id"] = details["experiment_id"]
        row["versioning_observed"] = observed_versioning
    _write_json(destination / "configuration_evidence.json", _configuration_payload(details, observed_versioning))
    _write_csv(
        destination / "actual_rule_outcomes.csv",
        ["experiment_id", "rule_id", "assessment_status", "finding_class", "resource"],
        [
            {
                "experiment_id": details["experiment_id"],
                "rule_id": item.finding.rule_id,
                "assessment_status": item.finding.assessment_status,
                "finding_class": item.finding.finding_class,
                "resource": BUCKET_NAME,
            }
            for item in details["ranked"]
        ],
    )
    _write_csv(
        destination / "expected_vs_actual.csv",
        [
            "experiment_id",
            "rule_id",
            "expected_status",
            "actual_status",
            "versioning_expected",
            "versioning_observed",
            "match",
            "classification",
            "exclusion_reason",
        ],
        details["comparisons"],
    )
    _write_csv(
        destination / "risk_findings.csv",
        [
            "experiment_id",
            "rule_id",
            "assessment_status",
            "finding_class",
            "priority_score",
            "priority_band",
            "priority_cap_applied",
        ],
        [
            {
                "experiment_id": details["experiment_id"],
                "rule_id": item.finding.rule_id,
                "assessment_status": item.finding.assessment_status,
                "finding_class": item.finding.finding_class,
                "priority_score": "" if item.score is None else item.score,
                "priority_band": item.band,
                "priority_cap_applied": item.cap_applied or "",
            }
            for item in details["ranked"]
        ],
    )
    _write_csv(
        destination / "api_performance.csv",
        ["call_index", "service", "operation", "outcome", "error_class", "elapsed_ms"],
        [
            {
                "call_index": index,
                "service": call.get("service") or "",
                "operation": call["operation"],
                "outcome": call["outcome"],
                "error_class": "" if call.get("error_class") is None else call["error_class"],
                "elapsed_ms": call["elapsed_ms"],
            }
            for index, call in enumerate(details["calls"], start=1)
        ],
    )
    bucket = details["observed"].get("bucket") or {}
    _write_json(
        destination / "execution_summary.json",
        {
            "evidence_label": EVIDENCE_LABEL,
            "experiment_id": details["experiment_id"],
            "bucket_name": BUCKET_NAME,
            "region": EXPECTED_REGION,
            "started_at_utc": details["started_at"],
            "finished_at_utc": details["finished_at"],
            "identity": {
                "status": details["identity"].status,
                "user_name": details["identity"].iam_user_name if details["identity"].ok else None,
                "account_matched": bool(details["identity"].ok),
            },
            "observation_status_at_run": experiment.get("observation_status"),
            "versioning_expected": experiment.get("versioning"),
            "versioning_observed": observed_versioning or None,
            "valid_for_accuracy": details["valid"],
            "invalid_reason": details["invalid_reason"],
            "expected_outcomes_used": dict(experiment.get("expected") or {}),
            "authentication_ms": details["authentication_ms"],
            "configuration_collection_ms": details["collection_ms"],
            "rule_evaluation_ms": details["evaluation_ms"],
            "risk_scoring_ms": details["scoring_ms"],
            "end_to_end_ms": details["end_to_end_ms"],
            "api_duration_sum_ms": round(sum(call["elapsed_ms"] for call in details["calls"]), 3),
            "timer_definitions": TIMER_DEFINITIONS,
            "client_source": details["client_source"],
            "live_aws_evidence": details["client_source"] == "boto3_session",
            "metrics_calculated": False,
            "repeated_observation_note": REPEATED_OBSERVATION_NOTE,
            "public_acl_grant_seen": _public_grant_seen(bucket),
            "policy_absent": bucket.get("policy_absent"),
        },
    )


def _configuration_payload(details: Mapping[str, Any], observed_versioning: str) -> dict[str, Any]:
    bucket = details["observed"].get("bucket") or {}
    account = details["observed"].get("account_block") or {}
    return {
        "evidence_label": EVIDENCE_LABEL,
        "experiment_id": details["experiment_id"],
        "bucket_name": BUCKET_NAME,
        "observed_region": bucket.get("region"),
        "observed_versioning": observed_versioning or None,
        "expected_versioning": details["experiment"].get("versioning"),
        "valid_for_accuracy": details["valid"],
        "invalid_reason": details["invalid_reason"],
        "public_access_block": bucket.get("public_access_block"),
        "public_access_block_absent": bucket.get("public_access_block_absent"),
        "public_access_block_error": _error_public(bucket.get("public_access_block_error")),
        "policy_absent": bucket.get("policy_absent"),
        "policy_is_public": bucket.get("policy_is_public"),
        "policy_error": _error_public(bucket.get("policy_error")),
        "acl_collected": bucket.get("acl_collected"),
        "acl_error": _error_public(bucket.get("acl_error")),
        "encryption_algorithm": bucket.get("encryption_algorithm"),
        "encryption_absent": bucket.get("encryption_absent"),
        "encryption_error": _error_public(bucket.get("encryption_error")),
        "versioning_collected": bucket.get("versioning_collected"),
        "versioning_error": _error_public(bucket.get("versioning_error")),
        "identity_error": _error_public(bucket.get("identity_error")),
        "account_public_access_block": {
            "collected": account.get("collected"),
            "absent": account.get("absent"),
            "configuration": account.get("configuration"),
            "error": _error_public(account.get("error")),
        },
    }


def _error_public(error: Any) -> dict[str, str] | None:
    if not isinstance(error, Mapping):
        return None
    return {"code": str(error.get("code") or ""), "class": str(error.get("class") or "")}


def _public_grant_seen(bucket: Mapping[str, Any]) -> bool:
    grants = bucket.get("acl_grants") or []
    return any(str(item.get("grantee_uri")) in PUBLIC_URIS for item in grants if isinstance(item, Mapping))


def _ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return numerator / denominator


def _f1(precision: float | None, recall: float | None) -> float | None:
    if precision is None or recall is None or precision + recall == 0:
        return None
    return 2 * precision * recall / (precision + recall)


def _utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _elapsed(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 3)


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.write_text(json.dumps(redact_object(payload), indent=2) + "\n", encoding="utf-8")


def _write_csv(path: Path, fieldnames: list[str], rows: list[Mapping[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames)
        writer.writeheader()
        for row in rows:
            writer.writerow({key: redact_object(row.get(key, "")) for key in fieldnames})


def _environment_has_access_key() -> bool:
    import os

    return bool(os.environ.get("AWS_ACCESS_KEY_ID"))


def _boto3_session(*, profile_name: str | None, region_name: str):
    import boto3

    if region_name != EXPECTED_REGION:
        raise RuntimeError("Refusing to create a session outside eu-west-2.")
    if profile_name:
        return boto3.Session(profile_name=profile_name, region_name=region_name)
    return boto3.Session(region_name=region_name)


def _clients_for(session: Any) -> dict[str, Any]:
    if getattr(session, "region_name", None) != EXPECTED_REGION:
        raise RuntimeError("Refusing to create a client outside eu-west-2.")
    return {
        "s3": session.client("s3", region_name=EXPECTED_REGION),
        "s3control": session.client("s3control", region_name=EXPECTED_REGION),
    }


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


class _RecordingClient:
    def __init__(self, inner: Any, calls: list[dict[str, Any]], service: str):
        self._inner = inner
        self._calls = calls
        self._service = service

    def __getattr__(self, name: str):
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
                        "service": self._service,
                        "operation": name,
                        "outcome": "error",
                        "error_class": classify_client_error(error),
                        "elapsed_ms": _elapsed(started),
                    }
                )
                raise
            self._calls.append(
                {
                    "service": self._service,
                    "operation": name,
                    "outcome": "success",
                    "error_class": None,
                    "elapsed_ms": _elapsed(started),
                }
            )
            return result

        return wrapped


class _RecordingSession:
    def __init__(self, inner: Any, calls: list[dict[str, Any]]):
        self._inner = inner
        self._calls = calls
        self.region_name = getattr(inner, "region_name", None)

    def client(self, name: str, **kwargs: Any):
        if name != "sts":
            raise RuntimeError("The experiment session may open only an STS client.")
        region = kwargs.get("region_name", self.region_name)
        if region != EXPECTED_REGION:
            raise RuntimeError("Refusing to create a client outside eu-west-2.")
        inner = self._inner.client(name, **kwargs) if kwargs else self._inner.client(name)
        return _RecordingClient(inner, self._calls, "sts")
