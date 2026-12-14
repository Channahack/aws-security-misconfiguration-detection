"""Read-only controlled VPC security-group experiment runner.

Importing this module does not contact AWS and does not read credentials.
A live run requires an approved scope, the experiment confirmation phrase,
a caller-supplied account id, and temporary credentials. Expected outcomes
are read from the independent ground-truth file. This module calls
``evaluate_network`` and ``apply_severity``. It does not reimplement
VPC-001, VPC-002, or VPC-003.
"""

from __future__ import annotations

import argparse
import csv
import json
import os
import re
import time
from collections import Counter
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.aws_security.authentication import authenticate_session
from src.aws_security.collector import (
    collect_interfaces_for_security_group,
    collect_network,
)
from src.aws_security.live_validation import temporary_status
from src.aws_security.network_checks import evaluate_network
from src.aws_security.risk_prioritisation import apply_severity
from src.aws_security.schemas import EXPECTED_REGION, EXPECTED_SCANNER_USER, EvaluationConfig, section

CONFIRMATION_PHRASE = "I APPROVE READ-ONLY VPC EXPERIMENT FOR THE NAMED SECURITY GROUP"
GROUP_ID = "sg-02abcab7b91af7dd5"
GROUP_NAME = "dissertation-vpc-security-lab"
VPC_ID = "vpc-07a1eb52264a86536"
EXPERIMENT_IDS = ("EXP-VPC-A", "EXP-VPC-B", "EXP-VPC-C", "EXP-VPC-D", "EXP-VPC-E")
PERMISSIVE_EXPERIMENT_IDS = ("EXP-VPC-B", "EXP-VPC-C", "EXP-VPC-D")
OFFLINE_FIXTURE_IDS = ("EXP-VPC-B", "EXP-VPC-C", "EXP-VPC-D", "EXP-VPC-E")
OFFLINE_EVIDENCE_LABEL = (
    "OFFLINE VPC FIXTURE EVIDENCE. Not a live AWS read. Not S3 experiment evidence. "
    "Not the preserved EXP-VPC-A baseline."
)
RULE_IDS = ("VPC-001", "VPC-002", "VPC-003")
INBOUND_STATES = frozenset({"none", "ssh_world", "rdp_world", "all_traffic_world"})
BINARY_STATUSES = frozenset({"PASS", "FAIL"})
CLASSIFICATION_COUNTS = ("TP", "TN", "FP", "FN")
ACCOUNT_ID = re.compile(r"^\d{12}$")
_ARN = re.compile(r"arn:aws[a-zA-Z0-9-]*:[^\s\"']+")
_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_ACCOUNT = re.compile(r"\b\d{12}\b")
_OTHER_RESOURCE = re.compile(r"\b(?:sg|vol|vpc|subnet|eni|i)-[0-9a-fA-F]{8,17}\b")
PRESERVED_IDS = frozenset({GROUP_ID, VPC_ID})
EVIDENCE_LABEL = (
    "CONTROLLED VPC EXPERIMENT EVIDENCE. Not S3 experiment evidence. Not a synthetic fixture."
)
REPEATED_OBSERVATION_NOTE = (
    "The fifteen rule assessments are repeated observations of one security group across five "
    "configuration states, not fifteen independent resources. A permissive rule finding does not "
    "demonstrate that a workload was exploited."
)
DROP_KEYS = frozenset(
    {
        "account_id",
        "arn",
        "user_id",
        "access_key",
        "access_key_id",
        "secret",
        "secret_access_key",
        "token",
        "session_token",
        "password",
        "credentials",
        "authorization",
        "message",
    }
)
OUTPUT_FILES = (
    "configuration_evidence.json",
    "isolation_verification.json",
    "actual_rule_outcomes.csv",
    "expected_vs_actual.csv",
    "risk_findings.csv",
    "api_performance.csv",
    "execution_summary.json",
)
WORLD_CIDRS = frozenset({"0.0.0.0/0", "::/0"})


def load_json(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("JSON object required")
    return payload


def redact_text(value: str) -> str:
    """Remove account ids, ARNs and access keys. Keep the named group and VPC."""
    value = _ARN.sub("[arn]", value)
    value = _ACCESS_KEY.sub("[access-key]", value)

    def keep_named(match: re.Match[str]) -> str:
        token = match.group(0)
        return token if token in PRESERVED_IDS else "[resource]"

    value = _OTHER_RESOURCE.sub(keep_named, value)
    return _ACCOUNT.sub("[account]", value)


def redact_object(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {str(key): redact_object(item) for key, item in value.items() if str(key) not in DROP_KEYS}
    if isinstance(value, list):
        return [redact_object(item) for item in value]
    return value


def validate_scope(scope: Mapping[str, Any]) -> list[str]:
    problems = []
    if scope.get("region") != EXPECTED_REGION:
        problems.append("The scope region must be eu-west-2.")
    if scope.get("security_group_id") != GROUP_ID:
        problems.append(f"The only security group this runner may read is {GROUP_ID}.")
    if scope.get("security_group_name") != GROUP_NAME:
        problems.append(f"The security group name must be {GROUP_NAME}.")
    if scope.get("vpc_id") != VPC_ID:
        problems.append(f"The VPC must be {VPC_ID}.")
    if str(scope.get("security_group_name", "")).lower() == "default":
        problems.append("The default security group is rejected.")
    return problems


def validate_ground_truth(payload: Mapping[str, Any]) -> list[str]:
    experiments = payload.get("experiments")
    problems = []
    if not isinstance(experiments, Mapping):
        return ["Ground truth must contain an experiments object."]
    for experiment_id in EXPERIMENT_IDS:
        item = experiments.get(experiment_id)
        if not isinstance(item, Mapping):
            problems.append(f"{experiment_id} is missing.")
            continue
        if item.get("observation_status") not in {"observed", "planned"}:
            problems.append(f"{experiment_id} observation_status must be observed or planned.")
        if item.get("inbound_state") not in INBOUND_STATES:
            problems.append(f"{experiment_id} inbound_state is not a registered state.")
        expected = item.get("expected")
        if not isinstance(expected, Mapping) or set(expected) != set(RULE_IDS):
            problems.append(f"{experiment_id} must name exactly VPC-001, VPC-002 and VPC-003.")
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
    problems = []
    if experiment_id not in EXPERIMENT_IDS:
        problems.append("The experiment id is not one of EXP-VPC-A through EXP-VPC-E.")
        return problems
    experiment = ground_truth["experiments"][experiment_id]
    if experiment_id in PERMISSIVE_EXPERIMENT_IDS:
        problems.append(
            f"{experiment_id} is a permissive ingress case. It is evaluated from an offline configuration fixture. "
            "This scope has no separately verified isolated AWS test environment, so a live read is refused."
        )
    if experiment.get("observation_status") != "observed":
        problems.append(f"{experiment_id} is planned. It cannot be executed until the operator confirms the new state.")
    if confirmation != CONFIRMATION_PHRASE:
        problems.append("The confirmation phrase does not match.")
    if not expected_account_id or ACCOUNT_ID.fullmatch(expected_account_id) is None:
        problems.append("The expected account id must be a 12-digit value supplied on the command line.")
    if scope.get("operator_approved") is not True:
        problems.append("operator_approved is not true. The checked-in scope does not authorise a live read.")
    return problems


def plan_operations(experiment_id: str) -> list[str]:
    if experiment_id in PERMISSIVE_EXPERIMENT_IDS:
        return [
            f"experiment {experiment_id}",
            "offline configuration fixture only",
            "live execution is refused because this scope has no separately verified isolated AWS test environment",
            f"security group {GROUP_ID} ({GROUP_NAME}) keeps zero inbound rules",
            "evaluate VPC-001, VPC-002 and VPC-003 with the existing rule module on the fixture",
            "score FAIL findings with the multi-service risk proposal",
            "not called: any AWS API, including AuthorizeSecurityGroupIngress or RevokeSecurityGroupIngress",
        ]
    return [
        f"experiment {experiment_id}",
        f"security group {GROUP_ID} ({GROUP_NAME}) in {VPC_ID} only",
        "sts:GetCallerIdentity for dissertation-scanner",
        "ec2:DescribeSecurityGroups filtered to that group id, then ec2:DescribeVpcs for its VPC",
        "ec2:DescribeNetworkInterfaces filtered by group-id; abort unless the result is complete and empty",
        "evaluate VPC-001, VPC-002 and VPC-003 with the existing rule module",
        "score FAIL findings with the multi-service risk proposal",
        "not called: AuthorizeSecurityGroupIngress, RevokeSecurityGroupIngress, CreateSecurityGroup, DeleteSecurityGroup, or any write",
    ]


def output_directory_allowed(path: Path, project_root: Path) -> str | None:
    resolved = path.resolve()
    blocked = (
        project_root / "research_results" / "aws_multiservice" / "archive",
        project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "runs",
        project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "final_evaluation",
        project_root / "tests" / "aws_security" / "fixtures",
        project_root / "supervisor_package",
        project_root / "backups",
    )
    evidence = (project_root / "research_results" / "aws_multiservice" / "live_validation_evidence.json").resolve()
    for parent in blocked:
        parent = parent.resolve()
        if resolved == parent or _is_relative_to(resolved, parent):
            return "Refusing to write into preserved research, S3 evidence, fixtures, or archives."
    if resolved == evidence or _is_relative_to(evidence, resolved):
        return "Refusing to write where the output directory contains the live-validation evidence."
    return None


def classify_inbound(rules: list[Mapping[str, Any]]) -> str:
    """Return the registered inbound state, or ``other`` when the rules do not match one."""
    if not rules:
        return "none"
    if all(_exact_port(rule, 22) for rule in rules):
        return "ssh_world"
    if all(_exact_port(rule, 3389) for rule in rules):
        return "rdp_world"
    if all(_all_traffic(rule) for rule in rules):
        return "all_traffic_world"
    return "other"


def _world_port_rule(protocol: str, port: int | None) -> dict[str, Any]:
    return {
        "ip_protocol": protocol,
        "from_port": port,
        "to_port": port,
        "ipv4_cidrs": ["0.0.0.0/0"],
        "ipv6_cidrs": [],
        "prefix_list_ids": [],
        "source_security_group_ids": [],
        "interpretable": True,
        "unresolved_cidr": False,
    }


def fixture_rules(inbound_state: str) -> list[dict[str, Any]]:
    """Return the in-memory rules for one registered state. This does not call AWS."""
    if inbound_state == "none":
        return []
    if inbound_state == "ssh_world":
        return [_world_port_rule("tcp", 22)]
    if inbound_state == "rdp_world":
        return [_world_port_rule("tcp", 3389)]
    if inbound_state == "all_traffic_world":
        return [_world_port_rule("-1", None)]
    raise ValueError(f"No offline fixture is defined for inbound state {inbound_state}.")


def _fixture_group(rules: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "group_id": GROUP_ID,
        "group_name": GROUP_NAME,
        "region": EXPECTED_REGION,
        "vpc_id": VPC_ID,
        "description": "Offline configuration fixture. These rules were not read from AWS and were not installed.",
        "inbound_rules": rules,
        "outbound_rule_count": 0,
        "identity_error": None,
    }


def evaluate_offline_fixture(experiment_id: str, ground_truth: Mapping[str, Any]) -> dict[str, Any]:
    """Score one registered fixture with the existing detection and risk functions.

    EXP-VPC-A is refused because that result is the preserved live baseline.
    The function does not create a client, does not read credentials, and does
    not write a file.
    """
    if experiment_id == "EXP-VPC-A":
        raise ValueError("EXP-VPC-A is the preserved live baseline and is not an offline fixture.")
    if experiment_id not in OFFLINE_FIXTURE_IDS:
        raise ValueError(f"{experiment_id} is not an offline VPC fixture.")
    experiment = dict(ground_truth["experiments"][experiment_id])
    experiment["experiment_id"] = experiment_id
    inbound_state = str(experiment.get("inbound_state") or "")
    config = EvaluationConfig(evidence_source="offline_vpc_fixture", session_region=EXPECTED_REGION)

    def build() -> tuple[dict[str, Any], dict[str, Any], list[dict[str, Any]]]:
        rules = fixture_rules(inbound_state)
        group = _fixture_group(rules)
        payload = section(
            "named",
            [group],
            scope_description="Offline configuration fixture for one registered VPC state. No AWS call.",
        )
        return payload, group, rules

    warmup_payload, _warmup_group, _warmup_rules = build()
    apply_severity(evaluate_network(warmup_payload, config))
    started = time.perf_counter()
    construction_started = time.perf_counter()
    payload, group, rules = build()
    construction_ms = _elapsed(construction_started)
    evaluation_started = time.perf_counter()
    findings = evaluate_network(payload, config)
    evaluation_ms = _elapsed(evaluation_started)
    scoring_started = time.perf_counter()
    ranked = apply_severity(findings)
    scoring_ms = _elapsed(scoring_started)
    end_to_end_ms = _elapsed(started)
    observed_state = classify_inbound(rules)
    valid = observed_state == inbound_state and int(group["outbound_rule_count"]) == 0
    invalid_reason = "" if valid else "fixture_state_mismatch"
    by_rule = {item.finding.rule_id: item for item in ranked}
    ordered = [by_rule[rule_id] for rule_id in RULE_IDS]
    comparisons = _comparisons(
        experiment,
        ordered,
        valid=valid,
        invalid_reason=invalid_reason,
        observed={"group": group},
    )
    outcomes = [
        {
            "experiment_id": experiment_id,
            "rule_id": item.finding.rule_id,
            "assessment_status": item.finding.assessment_status,
            "finding_class": item.finding.finding_class,
            "resource": item.finding.resource_identifier,
            "exposure": item.finding.exposure_indicator,
            "priority_score": "" if item.score is None else item.score,
            "priority_band": item.band,
            "priority_cap_applied": item.cap_applied or "",
            "components": dict(item.components),
        }
        for item in ordered
    ]
    return {
        "evidence_label": OFFLINE_EVIDENCE_LABEL,
        "experiment_id": experiment_id,
        "evidence_class": "offline_configuration_fixture",
        "live_aws_evidence": False,
        "aws_call_count": 0,
        "installed_on_aws": False,
        "security_group_id": GROUP_ID,
        "security_group_name": GROUP_NAME,
        "vpc_id": VPC_ID,
        "region": EXPECTED_REGION,
        "inbound_state_expected": inbound_state,
        "inbound_state_observed": observed_state,
        "inbound_rules": rules,
        "outbound_rule_count": 0,
        "valid_for_accuracy": valid,
        "invalid_reason": invalid_reason,
        "outcomes": outcomes,
        "comparisons": comparisons,
        "fixture_construction_ms": construction_ms,
        "rule_evaluation_ms": evaluation_ms,
        "risk_scoring_ms": scoring_ms,
        "end_to_end_local_ms": end_to_end_ms,
        "timer_note": (
            "One untimed warm-up call of evaluate_network and apply_severity is excluded. "
            "The recorded interval covers fixture construction, rule evaluation and risk scoring. "
            "File writing and AWS calls are outside this interval. There were no AWS calls."
        ),
    }


def execute_vpc_experiment(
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
    """Run one read-only VPC experiment, or return before any client is used."""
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
        return {"executed": False, "blockers": [f"Refusing to overwrite {destination.name}."]}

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
    experiment = dict(ground_truth["experiments"][experiment_id])
    experiment["experiment_id"] = experiment_id
    collection_ms = 0.0
    isolation_ms = 0.0
    evaluation_ms = 0.0
    scoring_ms = 0.0
    observed: dict[str, Any] = {}
    ranked: list[Any] = []
    isolation = {"verified": False, "interface_count": None, "error": None, "reason": "not_run"}
    invalid_reason = ""
    if not identity.ok:
        invalid_reason = identity.status or "identity_not_authenticated"
    else:
        clients = client_factory()
        ec2 = _RecordingClient(clients["ec2"], calls, "ec2")
        collection_started = time.perf_counter()
        section = collect_network(ec2, [GROUP_ID], region=EXPECTED_REGION)
        collection_ms = _elapsed(collection_started)
        group = _single_group(section)
        observed = {"section": section, "group": group}
        invalid_reason = _group_problem(group, section)
        if not invalid_reason:
            isolation_started = time.perf_counter()
            isolation = collect_interfaces_for_security_group(ec2, GROUP_ID)
            isolation_ms = _elapsed(isolation_started)
            if not isolation.get("verified"):
                invalid_reason = str(isolation.get("reason") or "isolation_unverified")
            else:
                invalid_reason = _state_problem(group, experiment)
                config = EvaluationConfig(evidence_source="controlled_vpc_experiment", session_region=EXPECTED_REGION)
                evaluation_started = time.perf_counter()
                findings = evaluate_network(section, config)
                evaluation_ms = _elapsed(evaluation_started)
                scoring_started = time.perf_counter()
                ranked = apply_severity(findings)
                scoring_ms = _elapsed(scoring_started)
    end_to_end_ms = _elapsed(started)
    valid = invalid_reason == ""
    comparisons = _comparisons(experiment, ranked, valid=valid, invalid_reason=invalid_reason, observed=observed)
    _write_outputs(
        destination,
        experiment_id=experiment_id,
        experiment=experiment,
        identity=identity,
        observed=observed,
        isolation=isolation,
        ranked=ranked,
        comparisons=comparisons,
        calls=calls,
        started_at=started_at,
        finished_at=_utc(),
        authentication_ms=authentication_ms,
        collection_ms=collection_ms,
        isolation_ms=isolation_ms,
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
    counts = Counter(row.get("classification") for row in rows)
    true_positive = counts["TP"]
    true_negative = counts["TN"]
    false_positive = counts["FP"]
    false_negative = counts["FN"]
    used = true_positive + true_negative + false_positive + false_negative
    precision = _ratio(true_positive, true_positive + false_positive)
    recall = _ratio(true_positive, true_positive + false_negative)
    return {
        "positive_class": "FAIL",
        "negative_class": "PASS",
        "true_positives": true_positive,
        "true_negatives": true_negative,
        "false_positives": false_positive,
        "false_negatives": false_negative,
        "assessments_in_metrics": used,
        "accuracy": _ratio(true_positive + true_negative, used),
        "precision": precision,
        "recall": recall,
        "f1_score": _f1(precision, recall),
        "specificity": _ratio(true_negative, true_negative + false_positive),
        "false_positive_rate": _ratio(false_positive, false_positive + true_negative),
        "false_negative_rate": _ratio(false_negative, false_negative + true_positive),
        "repeated_observation_note": REPEATED_OBSERVATION_NOTE,
    }


def aggregate_experiments(runs_dir: Path, ground_truth: Mapping[str, Any]) -> dict[str, Any]:
    """Summarise completed VPC run directories. Invalid rows stay out of the rates."""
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
        "specificity": None,
        "false_positive_rate": None,
        "false_negative_rate": None,
        "repeated_observation_note": REPEATED_OBSERVATION_NOTE,
    }
    return {
        "evidence_label": "VPC EXPERIMENT AGGREGATION. Final accuracy is not calculated until valid runs exist.",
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
    parser = argparse.ArgumentParser(description="Read-only controlled VPC experiment. Does not change the security group.")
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
        ground_path = Path(args.ground_truth) if args.ground_truth else scope_path.with_name("vpc_expected_outcomes.json")
        ground_truth = load_json(ground_path)
    except (OSError, ValueError, json.JSONDecodeError):
        print("The scope or ground-truth file could not be read. No AWS calls were made.")
        return 2
    print("Planned read-only VPC experiment:")
    for item in plan_operations(args.experiment):
        print(f"- {item}")
    problems = validate_scope(scope) + validate_ground_truth(ground_truth)
    if args.experiment not in EXPERIMENT_IDS:
        problems.append("The experiment id is not one of EXP-VPC-A, EXP-VPC-B, EXP-VPC-C, EXP-VPC-D, or EXP-VPC-E.")
    if problems:
        print("Scope or ground truth rejected. No AWS calls were made.")
        for item in problems:
            print(f"- {item}")
        return 2
    if not args.execute:
        state = ground_truth["experiments"][args.experiment]["observation_status"]
        print(f"Observation status: {state}")
        if args.experiment in PERMISSIVE_EXPERIMENT_IDS:
            print("Live execution is refused. The permissive ingress case stays an offline configuration fixture.")
        print("Dry run only. No AWS calls were made.")
        return 0
    project_root = Path(__file__).resolve().parents[2]
    output_dir = Path(args.output_dir) if args.output_dir else scope_path.parent / "vpc_runs"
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
    if args.profile and os.environ.get("AWS_ACCESS_KEY_ID"):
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
        report = execute_vpc_experiment(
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
        print("The VPC experiment stopped. The error text was not printed.")
        return 1
    if not report.get("executed"):
        print("Execution refused. No further AWS calls were made.")
        return 2
    print(f"Valid for accuracy evaluation: {report.get('valid_for_accuracy')}")
    print("Redacted experiment results were written to a new timestamped directory.")
    return 0


def _single_group(section: Mapping[str, Any]) -> dict[str, Any]:
    resources = [item for item in section.get("resources") or [] if isinstance(item, Mapping)]
    if len(resources) != 1:
        return {}
    return dict(resources[0])


def _group_problem(group: Mapping[str, Any], section: Mapping[str, Any]) -> str:
    errors = list(section.get("errors") or [])
    if any(item.get("class") in {"access_denied", "expired_credentials", "rejected_credentials", "throttling", "api_error", "connection_error"} for item in errors if isinstance(item, Mapping)):
        return "group_not_collected"
    if not group or group.get("identity_error"):
        return "group_not_collected"
    if str(group.get("group_name", "")).lower() == "default":
        return "default_security_group_rejected"
    if group.get("group_id") != GROUP_ID:
        return "security_group_mismatch"
    if group.get("group_name") != GROUP_NAME:
        return "security_group_name_mismatch"
    if group.get("vpc_id") != VPC_ID:
        return "vpc_mismatch"
    if group.get("region") != EXPECTED_REGION:
        return "region_mismatch"
    return ""


def _state_problem(group: Mapping[str, Any], experiment: Mapping[str, Any]) -> str:
    if int(group.get("outbound_rule_count") or 0) != 0:
        return "outbound_rules_present"
    observed = classify_inbound(list(group.get("inbound_rules") or []))
    if observed != experiment.get("inbound_state"):
        return "inbound_state_mismatch"
    return ""


def _exact_port(rule: Mapping[str, Any], port: int) -> bool:
    protocol = str(rule.get("ip_protocol", "")).lower()
    if protocol not in {"tcp", "6"}:
        return False
    if not _world_only(rule):
        return False
    return _port_value(rule.get("from_port")) == port and _port_value(rule.get("to_port")) == port


def _all_traffic(rule: Mapping[str, Any]) -> bool:
    protocol = str(rule.get("ip_protocol", "")).lower()
    return protocol in {"-1", "all"} and _world_only(rule)


def _world_only(rule: Mapping[str, Any]) -> bool:
    if rule.get("interpretable") is not True:
        return False
    if rule.get("prefix_list_ids") or rule.get("source_security_group_ids"):
        return False
    cidrs = {str(item).strip() for item in rule.get("ipv4_cidrs") or []}
    cidrs.update(str(item).strip().lower() for item in rule.get("ipv6_cidrs") or [])
    return bool(cidrs) and cidrs <= WORLD_CIDRS


def _port_value(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _comparisons(experiment, ranked, *, valid: bool, invalid_reason: str, observed: Mapping[str, Any]) -> list[dict[str, str]]:
    actual = {item.finding.rule_id: item for item in ranked}
    group = observed.get("group") or {}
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
                "inbound_state_expected": str(experiment.get("inbound_state") or ""),
                "inbound_state_observed": classify_inbound(list(group.get("inbound_rules") or [])) if group else "",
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
    _write_json(destination / "configuration_evidence.json", _configuration_payload(details))
    _write_json(destination / "isolation_verification.json", _isolation_payload(details))
    _write_csv(
        destination / "actual_rule_outcomes.csv",
        ["experiment_id", "rule_id", "assessment_status", "finding_class", "resource"],
        [
            {
                "experiment_id": details["experiment_id"],
                "rule_id": item.finding.rule_id,
                "assessment_status": item.finding.assessment_status,
                "finding_class": item.finding.finding_class,
                "resource": item.finding.resource_identifier,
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
            "inbound_state_expected",
            "inbound_state_observed",
            "match",
            "classification",
            "exclusion_reason",
        ],
        details["comparisons"],
    )
    _write_csv(
        destination / "risk_findings.csv",
        ["experiment_id", "rule_id", "assessment_status", "finding_class", "priority_score", "priority_band", "priority_cap_applied"],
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
        details["calls"],
    )
    _write_json(destination / "execution_summary.json", _summary_payload(details))


def _configuration_payload(details: Mapping[str, Any]) -> dict[str, Any]:
    group = details["observed"].get("group") or {}
    error = group.get("identity_error") if isinstance(group.get("identity_error"), Mapping) else {}
    return {
        "evidence_label": EVIDENCE_LABEL,
        "experiment_id": details["experiment_id"],
        "security_group_id": group.get("group_id") or GROUP_ID,
        "security_group_name": group.get("group_name", ""),
        "vpc_id": group.get("vpc_id", ""),
        "region": group.get("region", ""),
        "description": group.get("description", ""),
        "inbound_state_observed": classify_inbound(list(group.get("inbound_rules") or [])) if group else "",
        "inbound_rule_count": len(group.get("inbound_rules") or []),
        "outbound_rule_count": group.get("outbound_rule_count", ""),
        "collection_error_class": "" if not error else error.get("class", ""),
        "collection_error_code": "" if not error else error.get("code", ""),
        "valid_for_accuracy": details["valid"],
        "invalid_reason": details["invalid_reason"],
    }


def _isolation_payload(details: Mapping[str, Any]) -> dict[str, Any]:
    isolation = details["isolation"]
    error = isolation.get("error") or {}
    return {
        "evidence_label": EVIDENCE_LABEL,
        "security_group_id": GROUP_ID,
        "filter": "group-id",
        "verified": isolation.get("verified"),
        "interface_count": isolation.get("interface_count"),
        "reason": isolation.get("reason", ""),
        "error_class": error.get("class", "") if isinstance(error, Mapping) else "",
        "error_code": error.get("code", "") if isinstance(error, Mapping) else "",
        "error_operation": error.get("operation", "") if isinstance(error, Mapping) else "",
        "console_screenshot_is_not_this_check": True,
        "note": "An attached interface, a permission denial, an API error, or incomplete pagination aborts the run. Console related-resources panels are not a substitute.",
    }


def _summary_payload(details: Mapping[str, Any]) -> dict[str, Any]:
    identity = details["identity"]
    group = details["observed"].get("group") or {}
    return {
        "evidence_label": EVIDENCE_LABEL,
        "experiment_id": details["experiment_id"],
        "security_group_id": GROUP_ID,
        "security_group_name": GROUP_NAME,
        "vpc_id": VPC_ID,
        "region": EXPECTED_REGION,
        "started_at_utc": details["started_at"],
        "finished_at_utc": details["finished_at"],
        "identity": {
            "status": identity.status,
            "user_name": identity.iam_user_name or "",
            "account_matched": identity.ok and identity.status == "authenticated",
        },
        "observation_status_at_run": details["experiment"].get("observation_status"),
        "inbound_state_expected": details["experiment"].get("inbound_state"),
        "inbound_state_observed": classify_inbound(list(group.get("inbound_rules") or [])) if group else "",
        "outbound_rule_count": group.get("outbound_rule_count", ""),
        "valid_for_accuracy": details["valid"],
        "invalid_reason": details["invalid_reason"],
        "isolation_verified": details["isolation"].get("verified"),
        "authentication_ms": details["authentication_ms"],
        "configuration_collection_ms": details["collection_ms"],
        "isolation_verification_ms": details["isolation_ms"],
        "rule_evaluation_ms": details["evaluation_ms"],
        "risk_scoring_ms": details["scoring_ms"],
        "end_to_end_ms": details["end_to_end_ms"],
        "api_duration_sum_ms": round(sum(float(call["elapsed_ms"]) for call in details["calls"]), 3),
        "timer_definitions": {
            "authentication_ms": "STS GetCallerIdentity and the scanner identity checks.",
            "configuration_collection_ms": "DescribeSecurityGroups for the named group and DescribeVpcs for its VPC.",
            "isolation_verification_ms": "Filtered DescribeNetworkInterfaces. Interface bodies are discarded.",
            "rule_evaluation_ms": "evaluate_network only. This step does not call AWS and does not reimplement the rules.",
            "risk_scoring_ms": "apply_severity from aws_security.risk_prioritisation. This is not src.risk_engine.",
            "end_to_end_ms": "The runner interval through scoring. Writing result files is excluded. The API duration sum is a different measurement.",
        },
        "client_source": details["client_source"],
        "live_aws_evidence": details["client_source"] == "boto3_session",
        "metrics_calculated": False,
        "repeated_observation_note": REPEATED_OBSERVATION_NOTE,
    }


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
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: redact_object(row.get(key, "")) for key in fieldnames})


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
    return {"ec2": session.client("ec2", region_name=EXPECTED_REGION)}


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
                        "call_index": len(self._calls) + 1,
                        "service": self._service,
                        "operation": name,
                        "outcome": "error",
                        "error_class": _error_class(error),
                        "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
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
                    "elapsed_ms": round((time.perf_counter() - started) * 1000, 3),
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
        return _RecordingClient(self._inner.client(name, **kwargs), self._calls, "sts")


def _error_class(error: BaseException) -> str:
    from src.aws_security.collector import classify_client_error

    return classify_client_error(error)
