"""Offline EC2 fixtures and a read-only live runner that stays closed by default.

Importing this module does not contact AWS. Expected statuses are read from
the independent ground-truth file. This module calls ``evaluate_ec2`` and
``apply_severity``. It does not reimplement EC2-001, EC2-002 or EC2-003.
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

from src.aws_security.authentication import authenticate_session, default_session_factory
from src.aws_security.collector import collect_ec2, collect_interface_attachments, collect_network
from src.aws_security.ec2_checks import evaluate_ec2
from src.aws_security.live_validation import temporary_status
from src.aws_security.risk_prioritisation import apply_severity
from src.aws_security.schemas import (
    API_FAILURE_CLASSES,
    EXPECTED_REGION,
    EXPECTED_SCANNER_USER,
    EvaluationConfig,
    section,
)

CONFIRMATION_PHRASE = "I APPROVE READ-ONLY EC2 EXPERIMENT FOR THE NAMED INSTANCE"
WARMUP_ITERATIONS = 5
MEASURED_ITERATIONS = 30
OFFLINE_EVIDENCE_LABEL = (
    "OFFLINE EC2 FIXTURE EVIDENCE. Not a live AWS read. Not S3 evidence. Not VPC evidence."
)
LIVE_EVIDENCE_LABEL = "CONTROLLED EC2 EXPERIMENT EVIDENCE. Not an offline fixture. Not S3 evidence. Not VPC evidence."
LIVE_EXPERIMENT_ID = "EXP-EC2-A"
GROUP_ID = "sg-02abcab7b91af7dd5"
GROUP_NAME = "dissertation-vpc-security-lab"
VPC_ID = "vpc-07a1eb52264a86536"
INSTANCE_NAME = "dissertation-ec2-security-lab"
HISTORICAL_VPC_RUN = (
    "research_results/aws_multiservice/controlled_experiments/vpc_runs/EXP-VPC-A/20261207T231209Z"
)
SUBNET_DEVIATION = (
    "The selected subnet has an internet gateway route. "
    "Public IPv4 assignment is disabled at instance launch. "
    "The scanner records that route as an operator-documented condition."
)
ISOLATION_NOTE = (
    "Attaching the instance adds a network interface to sg-02abcab7b91af7dd5. "
    "The historical VPC isolation result remains interface_count 0 and is not rewritten. "
    "This read expects the named instance to be the only attachment while the group rules stay empty."
)
NOT_VERIFIED_BY_SCANNER = (
    "Amazon Linux 2023 image name. ec2:DescribeImages is not called.",
    "CPU credit specification Standard. ec2:DescribeInstanceCreditSpecifications is not called.",
    "Absence of user data. ec2:DescribeInstanceAttribute is not called.",
    "KMS alias aws/ebs. kms:DescribeKey and kms:ListAliases are not called. DescribeVolumes KmsKeyId is recorded when it is present.",
    "The subnet route table. ec2:DescribeRouteTables is not called. The internet-gateway route is operator-documented.",
)
LIVE_EXPECTED = {"EC2-001": "PASS", "EC2-002": "PASS", "EC2-003": "PASS"}
RULE_IDS = ("EC2-001", "EC2-002", "EC2-003")
BINARY_STATUSES = frozenset({"PASS", "FAIL"})
_ACCOUNT = re.compile(r"\b\d{12}\b")
_SECRET = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_INSTANCE_ID = re.compile(r"i-[0-9a-f]{8,17}\Z")


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def redact_text(value: str) -> str:
    value = _SECRET.sub("[access-key]", value)
    return _ACCOUNT.sub("[account]", value)


def build_section(case: Mapping[str, Any]) -> dict[str, Any]:
    """Build the collector-shaped section for one fixture. This does not call AWS."""
    mode = str(case.get("section_mode") or "named")
    errors = list(case.get("section_errors") or [])
    instance = case.get("instance")
    if mode == "none":
        return section("none", scope_description="EC2 collection was not authorised for this fixture.")
    if instance is None:
        return section("named", [], errors=errors, scope_description="EC2 fixture with no instance body.")
    return section("named", [dict(instance)], errors=errors, scope_description="Offline EC2 configuration fixture. No AWS call.")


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
    config = EvaluationConfig(evidence_source="offline_ec2_fixture", session_region=EXPECTED_REGION)
    payload = build_section(case)
    return _rows_from_ranked(str(case["case_id"]), apply_severity(evaluate_ec2(payload, config)))


def measure_case(
    case: Mapping[str, Any],
    *,
    warmup_iterations: int = WARMUP_ITERATIONS,
    measured_iterations: int = MEASURED_ITERATIONS,
) -> dict[str, Any]:
    """Time repeated local evaluations. Warm-up samples are discarded."""
    if warmup_iterations < 1 or measured_iterations < 1:
        raise ValueError("Warm-up and measured iteration counts must be at least 1.")
    config = EvaluationConfig(evidence_source="offline_ec2_fixture", session_region=EXPECTED_REGION)
    for _ in range(warmup_iterations):
        apply_severity(evaluate_ec2(build_section(case), config))
    samples = []
    for _ in range(measured_iterations):
        started = time.perf_counter()
        construction_started = time.perf_counter()
        payload = build_section(case)
        construction_ms = round((time.perf_counter() - construction_started) * 1000, 3)
        evaluation_started = time.perf_counter()
        findings = evaluate_ec2(payload, config)
        evaluation_ms = round((time.perf_counter() - evaluation_started) * 1000, 3)
        scoring_started = time.perf_counter()
        ranked = apply_severity(findings)
        scoring_ms = round((time.perf_counter() - scoring_started) * 1000, 3)
        end_to_end_ms = round((time.perf_counter() - started) * 1000, 3)
        samples.append(
            {
                "fixture_construction_ms": construction_ms,
                "rule_evaluation_ms": evaluation_ms,
                "risk_scoring_ms": scoring_ms,
                "end_to_end_local_ms": end_to_end_ms,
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


_NON_BINARY = ("UNKNOWN", "ERROR", "NOT_APPLICABLE")


def classify_binary_assessment(
    expected_status: str,
    actual_status: str,
    *,
    metrics: str = "binary",
) -> dict[str, str]:
    """Label one assessment. Binary disagreements remain in the confusion matrix.

    Experimental validity is decided by the caller. This function does not
    treat a false positive or a false negative as an invalid experiment.
    """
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
    """Count included binary labels and report every exclusion reason."""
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
        label = classify_binary_assessment(
            expected_status,
            actual_status,
            metrics=str(expected.get("metrics") or ""),
        )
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


def execution_blockers(
    scope: Mapping[str, Any],
    *,
    expected_account_id: str | None,
    confirmation: str | None,
    experiment_id: str | None,
) -> list[str]:
    problems = []
    if scope.get("operator_approved") is not True:
        problems.append("operator_approved is not true. The checked-in scope does not authorise a live read.")
    if scope.get("live_execution_authorised") is not True:
        problems.append("live_execution_authorised is not true. No EC2 instance is approved for a live read.")
    instance_ids = scope.get("instance_ids")
    if not isinstance(instance_ids, list) or len(instance_ids) != 1 or _INSTANCE_ID.fullmatch(str(instance_ids[0])) is None:
        problems.append("Live collection requires exactly one explicit instance id. An empty list is not permission to describe the account.")
    if scope.get("region") != EXPECTED_REGION:
        problems.append("The scope region must be eu-west-2.")
    if scope.get("security_group_id") != GROUP_ID or scope.get("security_group_name") != GROUP_NAME:
        problems.append("The live read is limited to the research security group.")
    if scope.get("vpc_id") != VPC_ID or scope.get("instance_name") != INSTANCE_NAME:
        problems.append("The live read is limited to the research VPC and the named baseline instance.")
    if confirmation != CONFIRMATION_PHRASE:
        problems.append("The confirmation phrase does not match.")
    if not expected_account_id or re.fullmatch(r"\d{12}", expected_account_id) is None:
        problems.append("The expected account id must be a 12-digit value supplied on the command line.")
    if experiment_id != LIVE_EXPERIMENT_ID:
        problems.append("The only live case is EXP-EC2-A.")
    offline_only = set(scope.get("offline_only_cases") or [])
    if experiment_id and experiment_id in offline_only:
        problems.append(f"{experiment_id} is an offline fixture. A live read of that configuration is refused.")
    if experiment_id != scope.get("authorised_live_case"):
        problems.append("The selected case is not the authorised live case.")
    return problems


def live_expected_problems(document: Mapping[str, Any]) -> list[str]:
    problems = []
    if document.get("experiment_id") != LIVE_EXPERIMENT_ID:
        problems.append("The live expected-outcome file is not EXP-EC2-A.")
    if document.get("observation_status") != "planned":
        problems.append("The live baseline remains planned. The expected file is not marked observed.")
    if document.get("instance_id") not in (None, ""):
        problems.append("The expected-outcome file must not contain an instance id.")
    if document.get("expected") != LIVE_EXPECTED:
        problems.append("The live baseline expected outcomes must be EC2-001 PASS, EC2-002 PASS and EC2-003 PASS.")
    return problems


def validate_scope(scope: Mapping[str, Any]) -> list[str]:
    problems = []
    if scope.get("region") != EXPECTED_REGION:
        problems.append("The scope region must be eu-west-2.")
    if scope.get("operator_approved") is not False:
        problems.append("The checked-in scope must keep operator_approved false.")
    if scope.get("live_execution_authorised") is not False:
        problems.append("The checked-in scope must keep live_execution_authorised false.")
    if scope.get("instance_ids") != []:
        problems.append("The preparation scope must not name an instance. No instance has been authorised.")
    if scope.get("authorised_live_case") != LIVE_EXPERIMENT_ID:
        problems.append("The planned live case is EXP-EC2-A. The approval flags stay false.")
    if scope.get("security_group_id") != GROUP_ID or scope.get("security_group_name") != GROUP_NAME:
        problems.append("The scope must name the research security group and no other group.")
    if scope.get("vpc_id") != VPC_ID or scope.get("instance_name") != INSTANCE_NAME:
        problems.append("The scope must name the research VPC and dissertation-ec2-security-lab.")
    return problems


def output_directory_allowed(path: Path, project_root: Path) -> str | None:
    resolved = path.resolve()
    blocked = (
        project_root / "research_results" / "aws_multiservice" / "archive",
        project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "runs",
        project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "final_evaluation",
        project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_runs",
        project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_offline_fixtures",
        project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_final_evaluation",
        project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "ec2_offline_fixtures",
        project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "ec2_preparation",
        project_root / "supervisor_package",
        project_root / "backups",
    )
    for parent in blocked:
        parent = parent.resolve()
        if resolved == parent or _is_relative_to(resolved, parent):
            return "Refusing to write into preserved research, S3 evidence, VPC evidence, or archives."
    return None


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


def _registered_instance_id(scope: Mapping[str, Any]) -> str | None:
    instance_ids = scope.get("instance_ids")
    if not isinstance(instance_ids, list) or len(instance_ids) != 1:
        return None
    instance_id = str(instance_ids[0])
    if _INSTANCE_ID.fullmatch(instance_id) is None:
        return None
    return instance_id


def _positive_cases_stay_offline(scope: Mapping[str, Any]) -> bool:
    """True when a positive case cannot be the authorised live read."""
    authorised = str(scope.get("authorised_live_case") or "")
    offline_only = scope.get("offline_only_cases")
    names = {str(item) for item in offline_only} if isinstance(offline_only, list) else set()
    if not authorised or authorised == LIVE_EXPERIMENT_ID:
        return True
    return authorised in names


def plan_lines(
    scope: Mapping[str, Any],
    *,
    experiment_id: str | None,
    execute: bool,
    confirmation: str | None = None,
    expected_account_id: str | None = None,
) -> list[str]:
    """Describe the loaded scope and this invocation. This does not call AWS or authorise a read."""
    instance_ids = scope.get("instance_ids")
    instance_id = _registered_instance_id(scope)
    if instance_id:
        instance_line = f"registered EC2 instance: {instance_id}"
    elif instance_ids == []:
        instance_line = "no EC2 instance is registered in the loaded scope"
    else:
        instance_line = "the loaded scope does not register exactly one EC2 instance id"
    selected = experiment_id if experiment_id else "not selected"
    calls_permitted = bool(execute) and not execution_blockers(
        scope,
        expected_account_id=expected_account_id,
        confirmation=confirmation,
        experiment_id=experiment_id,
    )
    if calls_permitted and instance_id is None:
        calls_permitted = False
    if calls_permitted:
        read_lines = [
            "sts:GetCallerIdentity for dissertation-scanner is permitted for this live read",
            f"ec2:DescribeInstances filtered to {instance_id} is permitted for this live read",
            "ec2:DescribeVolumes for volumes attached to that instance is permitted for this live read",
            "ec2:DescribeSecurityGroups, ec2:DescribeVpcs and ec2:DescribeNetworkInterfaces for the research security group are permitted for this live read",
        ]
    else:
        read_lines = [
            "sts:GetCallerIdentity for dissertation-scanner is not called in this run",
            "ec2:DescribeInstances is not called in this run",
            "ec2:DescribeVolumes is not called in this run",
            "ec2:DescribeSecurityGroups, ec2:DescribeVpcs and ec2:DescribeNetworkInterfaces are not called in this run",
        ]
    return [
        "offline fixtures use evaluate_ec2 and apply_severity and are outside this AWS read",
        instance_line,
        f"selected experiment: {selected}",
        f"operator approval: {'approved' if scope.get('operator_approved') is True else 'not approved'}",
        f"live execution authorisation: {'authorised' if scope.get('live_execution_authorised') is True else 'not authorised'}",
        f"execution mode: {'live' if execute else 'dry run'}",
        f"AWS API calls: {'permitted' if calls_permitted else 'not permitted'}",
        (
            "positive misconfiguration cases remain restricted to offline fixtures"
            if _positive_cases_stay_offline(scope)
            else "positive misconfiguration cases are not restricted to offline fixtures"
        ),
        *read_lines,
        "not called: RunInstances, TerminateInstances, CreateVolume, AllocateAddress, DescribeImages, DescribeInstanceCreditSpecifications, DescribeInstanceAttribute, DescribeRouteTables, or any KMS call",
    ]


def baseline_problems(
    instance: Mapping[str, Any],
    group_section: Mapping[str, Any],
    attachments: Mapping[str, Any],
    *,
    instance_id: str,
) -> list[str]:
    """Return configuration gaps. An empty list is the secure baseline shape."""
    problems = []
    if str(instance.get("instance_type") or "") != "t3.micro":
        problems.append("The instance type is not t3.micro.")
    if instance.get("name") != INSTANCE_NAME:
        problems.append("The instance Name tag is not dissertation-ec2-security-lab.")
    if instance.get("vpc_id") != VPC_ID:
        problems.append("The instance is not in the research VPC.")
    endpoint = str(instance.get("metadata_http_endpoint") or "").lower()
    tokens = str(instance.get("metadata_http_tokens") or "").lower()
    if instance.get("metadata_collected") is not True:
        problems.append("Metadata options were not collected. Ground truth for EC2-001 cannot be established.")
    elif endpoint != "enabled" or tokens != "required" or instance.get("metadata_hop_limit") != 1:
        problems.append("Metadata options are not endpoint enabled, tokens required, and hop limit 1.")
    if instance.get("public_ipv4"):
        problems.append("A public IPv4 address is present.")
    if list(instance.get("ipv6_addresses") or []):
        problems.append("An IPv6 address is present.")
    volumes = [item for item in instance.get("volumes") or [] if isinstance(item, Mapping)]
    if len(volumes) != 1:
        problems.append("The instance does not have exactly one EBS volume.")
    else:
        volume = volumes[0]
        if volume.get("encryption_collected") is not True:
            problems.append("EBS encryption was not collected. Ground truth for EC2-002 cannot be established.")
        elif volume.get("encrypted") is not True:
            problems.append("The EBS volume is not encrypted in DescribeVolumes.")
        if volume.get("size_gib") != 8 or volume.get("volume_type") != "gp3":
            problems.append("The EBS volume is not an 8 GiB gp3 volume.")
        if volume.get("delete_on_termination") is not True:
            problems.append("Delete on termination is not enabled.")
    if list(instance.get("security_group_ids") or []) != [GROUP_ID]:
        problems.append("The instance is not attached only to the research security group.")
    if instance.get("key_name"):
        problems.append("A key pair is present.")
    if instance.get("iam_instance_profile_present") is not False:
        problems.append("An IAM instance profile is present.")
    if str(instance.get("monitoring_state") or "").lower() != "disabled":
        problems.append("Detailed monitoring is not disabled.")
    problems.extend(_group_problems(group_section))
    problems.extend(_attachment_problems(attachments, instance_id))
    return problems


def _group_problems(group_section: Mapping[str, Any]) -> list[str]:
    errors = [item for item in group_section.get("errors") or [] if isinstance(item, Mapping)]
    if any(item.get("class") in API_FAILURE_CLASSES for item in errors):
        return ["The security group was not collected. The failure is not evidence that the group is closed."]
    resources = [item for item in group_section.get("resources") or [] if isinstance(item, Mapping)]
    if len(resources) != 1:
        return ["The research security group was not the only group returned."]
    group = resources[0]
    if group.get("identity_error"):
        return ["The security group identity was not collected."]
    problems = []
    if group.get("group_id") != GROUP_ID or group.get("group_name") != GROUP_NAME:
        problems.append("The security group id or name does not match the research group.")
    if group.get("vpc_id") != VPC_ID:
        problems.append("The security group is not in the research VPC.")
    if list(group.get("inbound_rules") or []) or int(group.get("outbound_rule_count") or 0) != 0:
        problems.append("The security group does not have zero inbound and zero outbound rules.")
    return problems


def _attachment_problems(attachments: Mapping[str, Any], instance_id: str) -> list[str]:
    if not attachments.get("collected"):
        return ["Network interface collection failed. The failure is not evidence that the group has no interfaces."]
    instance_ids = list(attachments.get("instance_ids") or [])
    if attachments.get("interface_count") != len(instance_ids) or not instance_ids:
        return ["The research security group did not have a network interface for the named instance."]
    if any(item != instance_id for item in instance_ids):
        return ["A network interface on the research security group is attached to a different instance."]
    return []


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
        return _RecordingClient(self._inner.client(name, **kwargs), self._calls, "sts")


def execute_ec2_read(
    scope: Mapping[str, Any],
    *,
    experiment_id: str | None,
    expected_account_id: str | None,
    confirmation: str | None,
    session: Any = None,
    credentials: Any = None,
    client_factory: Callable[[], Mapping[str, Any]] | None = None,
    output_dir: Path | None = None,
    run_stamp: str | None = None,
) -> dict[str, Any]:
    """Read one explicitly named instance, or return before any client is used."""
    blockers = execution_blockers(
        scope,
        expected_account_id=expected_account_id,
        confirmation=confirmation,
        experiment_id=experiment_id,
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
        destination = output_dir / (experiment_id or LIVE_EXPERIMENT_ID) / stamp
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
    instance_id = str(scope["instance_ids"][0])
    collected: dict[str, Any] = {"errors": [], "resources": []}
    group_section: dict[str, Any] = {"errors": [], "resources": []}
    attachments: dict[str, Any] = {"collected": False, "interface_count": None, "instance_ids": [], "reason": "not_run"}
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
        ec2 = _RecordingClient(clients["ec2"], calls, "ec2")
        collection_started = time.perf_counter()
        collected = collect_ec2(ec2, [instance_id], region=EXPECTED_REGION)
        collection_ms = _elapsed(collection_started)
        resources = [item for item in collected.get("resources") or [] if isinstance(item, Mapping)]
        fatal = [item for item in collected.get("errors") or [] if isinstance(item, Mapping)]
        wrong_identity = any(
            item.get("instance_id") not in (None, instance_id) and not item.get("identity_error") for item in resources
        )
        collected_id_matches = (
            len(resources) == 1 and not resources[0].get("identity_error") and resources[0].get("instance_id") == instance_id
        )
        if fatal or not collected_id_matches:
            if wrong_identity:
                problems.append("The collected instance id does not match the authorised instance.")
            else:
                problems.append("Instance collection failed. The failure is not a compliant result.")
        else:
            verification_started = time.perf_counter()
            group_section = collect_network(ec2, [GROUP_ID], region=EXPECTED_REGION)
            attachments = collect_interface_attachments(ec2, GROUP_ID)
            verification_ms = _elapsed(verification_started)
            problems.extend(
                baseline_problems(resources[0], group_section, attachments, instance_id=instance_id)
            )
        config = EvaluationConfig(evidence_source="controlled_ec2_experiment", session_region=EXPECTED_REGION)
        evaluation_started = time.perf_counter()
        findings = evaluate_ec2(collected, config)
        evaluation_ms = _elapsed(evaluation_started)
        scoring_started = time.perf_counter()
        ranked = apply_severity(findings)
        scoring_ms = _elapsed(scoring_started)
        outcomes = _rows_from_ranked(experiment_id or LIVE_EXPERIMENT_ID, ranked)
        if any(row["assessment_status"] == "PASS" and collected.get("errors") for row in outcomes):
            problems.append("A collection error was returned with a PASS row.")
    end_to_end_ms = _elapsed(started)
    valid = not problems
    comparisons = _live_comparisons(
        outcomes,
        accepted=valid,
        reason="" if valid else "; ".join(problems),
    )
    report = {
        "executed": True,
        "evidence_label": LIVE_EVIDENCE_LABEL,
        "experiment_id": experiment_id,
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
        "end_to_end_ms": end_to_end_ms,
        "protocol_deviation": SUBNET_DEVIATION,
        "historical_vpc_run": HISTORICAL_VPC_RUN,
        "historical_evidence_modified": False,
        "offline_fixtures_combined": False,
        "not_verified_by_scanner": list(NOT_VERIFIED_BY_SCANNER),
        "comparisons": comparisons,
        "assessment_coverage": assessment_coverage(comparisons),
    }
    if destination is not None:
        _write_live_evidence(
            destination,
            report=report,
            calls=calls,
            collected=collected,
            group_section=group_section,
            attachments=attachments,
            problems=problems,
        )
        report["output_dir"] = str(destination)
    return report


def _write_live_evidence(
    destination: Path,
    *,
    report: Mapping[str, Any],
    calls: list[Mapping[str, Any]],
    collected: Mapping[str, Any],
    group_section: Mapping[str, Any],
    attachments: Mapping[str, Any],
    problems: list[str],
) -> None:
    resources = [item for item in collected.get("resources") or [] if isinstance(item, Mapping)]
    instance = dict(resources[0]) if len(resources) == 1 else {}
    instance.pop("kms_key_id", None)
    groups = [item for item in group_section.get("resources") or [] if isinstance(item, Mapping)]
    group = dict(groups[0]) if len(groups) == 1 else {}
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
    comparisons = list(report.get("comparisons") or [])
    if not comparisons:
        comparisons = _live_comparisons(
            list(report.get("outcomes") or []),
            accepted=not problems,
            reason=str(report.get("invalid_reason") or ""),
        )
    _write_csv(
        destination / "expected_vs_actual.csv",
        ["case_id", "rule_id", "resource_id", "expected_status", "actual_status", "classification", "metrics_inclusion", "exclusion_reason"],
        comparisons,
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
    _write_json(
        destination / "configuration_evidence.json",
        {
            "evidence_label": LIVE_EVIDENCE_LABEL,
            "protocol_deviation": SUBNET_DEVIATION,
            "not_verified_by_scanner": list(NOT_VERIFIED_BY_SCANNER),
            "problems": problems,
            "instance": {
                "instance_id": instance.get("instance_id"),
                "name": instance.get("name"),
                "instance_type": instance.get("instance_type"),
                "image_id": instance.get("image_id"),
                "subnet_id": instance.get("subnet_id"),
                "vpc_id": instance.get("vpc_id"),
                "metadata_http_endpoint": instance.get("metadata_http_endpoint"),
                "metadata_http_tokens": instance.get("metadata_http_tokens"),
                "metadata_hop_limit": instance.get("metadata_hop_limit"),
                "public_ipv4": instance.get("public_ipv4"),
                "ipv6_addresses": instance.get("ipv6_addresses"),
                "security_group_ids": instance.get("security_group_ids"),
                "key_name": instance.get("key_name"),
                "iam_instance_profile_present": instance.get("iam_instance_profile_present"),
                "monitoring_state": instance.get("monitoring_state"),
                "volumes": instance.get("volumes"),
            },
            "security_group": {
                "group_id": group.get("group_id"),
                "group_name": group.get("group_name"),
                "vpc_id": group.get("vpc_id"),
                "inbound_rule_count": len(group.get("inbound_rules") or []),
                "outbound_rule_count": group.get("outbound_rule_count"),
            },
        },
    )
    _write_json(
        destination / "isolation_verification.json",
        {
            "historical_vpc_run": HISTORICAL_VPC_RUN,
            "historical_interface_count": 0,
            "historical_evidence_modified": False,
            "this_read_interface_count": attachments.get("interface_count"),
            "attached_instance_ids": attachments.get("instance_ids"),
            "interface_collection_reason": attachments.get("reason"),
            "interpretation": ISOLATION_NOTE,
            "rules_closed": "The security group does not have zero inbound and zero outbound rules." not in problems
            and "The security group was not collected. The failure is not evidence that the group is closed." not in problems,
        },
    )


def _live_comparisons(outcomes: list[Mapping[str, Any]], *, accepted: bool, reason: str) -> list[dict[str, str]]:
    rows = []
    for rule_id in RULE_IDS:
        matches = [item for item in outcomes if item.get("rule_id") == rule_id]
        actual = "" if len(matches) != 1 else str(matches[0].get("assessment_status") or "")
        resource_id = "" if len(matches) != 1 else str(matches[0].get("resource_id") or "")
        expected = LIVE_EXPECTED[rule_id]
        if accepted:
            label = classify_binary_assessment(expected, actual)
        else:
            label = _excluded(reason or actual or "experiment_not_valid")
        rows.append(
            {
                "case_id": LIVE_EXPERIMENT_ID,
                "rule_id": rule_id,
                "resource_id": resource_id,
                "expected_status": expected,
                "actual_status": actual,
                "classification": label["classification"],
                "metrics_inclusion": label["metrics_inclusion"],
                "exclusion_reason": label["exclusion_reason"],
            }
        )
    return rows


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    path.write_text(redact_text(json.dumps(payload, indent=2, default=str)) + "\n", encoding="utf-8")


def _write_csv(path: Path, fieldnames: list[str], rows: list[Mapping[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction="ignore", lineterminator="\n")
        writer.writeheader()
        for row in rows:
            writer.writerow({key: redact_text(str(row.get(key, "") if row.get(key) is not None else "")) for key in fieldnames})


def _session_for_read(*, profile_name: str | None, region_name: str):
    if region_name != EXPECTED_REGION:
        raise RuntimeError("Refusing to create a session outside eu-west-2.")
    return default_session_factory(profile_name=profile_name, region_name=region_name)


def main(argv: list[str] | None = None, *, session_factory: Callable[..., Any] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only EC2 experiment. Does not launch an instance.")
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
    expected_path = Path(args.ground_truth) if args.ground_truth else scope_path.parent / "ec2_preparation" / "ec2_live_baseline_expected.json"
    try:
        scope = load_json(scope_path)
        expected = load_json(expected_path)
    except (OSError, json.JSONDecodeError):
        print("The scope or expected-outcome file could not be read. No AWS calls were made.")
        return 2
    print("EC2 experiment plan:")
    for line in plan_lines(
        scope,
        experiment_id=args.experiment or None,
        execute=bool(args.execute),
        confirmation=args.confirm or None,
        expected_account_id=args.expected_account_id or None,
    ):
        print(f"- {line}")
    expected_problems = live_expected_problems(expected)
    if expected_problems:
        print("Expected outcomes rejected. No AWS calls were made.")
        for item in expected_problems:
            print(f"- {item}")
        return 2
    if not args.execute:
        print("Dry run only. No AWS calls were made.")
        return 0
    blockers = execution_blockers(
        scope,
        expected_account_id=args.expected_account_id,
        confirmation=args.confirm,
        experiment_id=args.experiment or None,
    )
    if blockers:
        print("Execution refused. No AWS calls were made.")
        for item in blockers:
            print(f"- {item}")
        return 2
    project_root = Path(__file__).resolve().parents[2]
    output_dir = Path(args.output_dir) if args.output_dir else scope_path.parent / "ec2_runs"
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
        report = execute_ec2_read(
            scope,
            experiment_id=args.experiment or None,
            expected_account_id=args.expected_account_id,
            confirmation=args.confirm,
            session=session,
            credentials=frozen,
            client_factory=lambda: {"ec2": session.client("ec2", region_name=EXPECTED_REGION)},
            output_dir=output_dir,
        )
    except Exception:
        print("The EC2 experiment stopped. The error text was not printed.")
        return 1
    if not report.get("executed"):
        print("Execution refused. No further AWS calls were made.")
        for item in report.get("blockers") or []:
            print(f"- {item}")
        return 2
    print(f"Valid for accuracy evaluation: {report.get('valid_for_accuracy')}")
    print("Redacted experiment results were written to a new timestamped directory.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
