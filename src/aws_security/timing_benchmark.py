"""Repeatable read-only timing benchmark.

Importing this module does not contact AWS and does not read credentials.
A live run requires ``operator_approved: true``, the benchmark confirmation
phrase, a caller-supplied 12-digit account id, temporary credentials, and
``--execute``. The checked-in scope file does not grant that approval.

Phase timers are separate from the sum of AWS API durations. The benchmark
does not call ``src.risk_engine`` and it does not write
``live_validation_evidence.json``.
"""

from __future__ import annotations

import argparse
import json
import re
import time
from collections.abc import Callable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from src.aws_security.authentication import authenticate_session
from src.aws_security.collector import (
    classify_client_error,
    collect_cloudtrail,
    collect_ec2,
    collect_iam,
    collect_network,
    collect_s3,
)
from src.aws_security.live_validation import redact_object, temporary_status
from src.aws_security.risk_prioritisation import prioritise
from src.aws_security.rule_engine import evaluate
from src.aws_security.schemas import (
    EXPECTED_REGION,
    EXPECTED_SCANNER_USER,
    EvaluationConfig,
)

CONFIRMATION_PHRASE = "I APPROVE REPEATED READ-ONLY TIMING FOR THE NAMED SCOPE"
ACCOUNT_ID = re.compile(r"^\d{12}$")
SECURITY_GROUP_ID = re.compile(r"^sg-[0-9a-f]{8,17}$")
INSTANCE_ID = re.compile(r"^i-[0-9a-f]{8,17}$")
BUCKET_NAME = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
MAX_REPETITIONS = 20
MAX_NAMED_RESOURCES = 5
MAX_INTERVAL_SECONDS = 60.0
SCOPE_KEYS = frozenset(
    {
        "label",
        "operator_approved",
        "region",
        "iam_user_names",
        "s3_bucket_names",
        "ec2_instance_ids",
        "security_group_ids",
        "cloudtrail",
        "notes",
    }
)
CLOUDTRAIL_KEYS = frozenset({"approved", "scope_mode"})
TIMER_DEFINITIONS = {
    "authentication_ms": (
        "Time for this run's STS GetCallerIdentity call and the scanner identity checks. "
        "It is not included in configuration_collection_ms."
    ),
    "configuration_collection_ms": (
        "Time spent in the read-only collectors for the named scope. "
        "An empty S3, EC2, or security-group list does not call AWS. "
        "CloudTrail is called only when cloudtrail.approved is true."
    ),
    "rule_evaluation_ms": "Time spent in evaluate(). This step does not call AWS.",
    "risk_scoring_ms": (
        "Time spent in aws_security.risk_prioritisation.prioritise(). "
        "This is not the IAM notebook risk engine in src.risk_engine."
    ),
    "end_to_end_ms": (
        "authentication_ms + configuration_collection_ms + rule_evaluation_ms + risk_scoring_ms, "
        "including only the small amount of Python between those steps. "
        "Writing the result file and any wait between repetitions are excluded. "
        "The sum of individual API durations is a different measurement."
    ),
    "api_elapsed_ms": (
        "perf_counter around one allowlisted client method. "
        "Summing these values does not produce end_to_end_ms."
    ),
}


def load_scope(path: Path) -> dict[str, Any]:
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("The scope file must be a JSON object.")
    return payload


def validate_scope(scope: Mapping[str, Any]) -> list[str]:
    """Return structural problems. Approval is checked separately."""
    problems: list[str] = []
    unknown = set(scope) - SCOPE_KEYS
    if unknown:
        problems.append("The scope contains fields this benchmark does not run: " + ", ".join(sorted(unknown)))
    if scope.get("region") != EXPECTED_REGION:
        problems.append("Regional operations are restricted to eu-west-2.")
    if not isinstance(scope.get("operator_approved"), bool):
        problems.append("operator_approved must be a boolean.")
    names = scope.get("iam_user_names")
    if isinstance(names, list) and any(isinstance(item, str) and "bedrock" in item.casefold() for item in names):
        problems.append("The scope names a Bedrock identity. Bedrock users are not inspected.")
    if names != [EXPECTED_SCANNER_USER]:
        problems.append("The only authorised IAM user is dissertation-scanner.")
    problems.extend(_name_list("s3_bucket_names", scope.get("s3_bucket_names"), _bucket_name))
    problems.extend(_name_list("ec2_instance_ids", scope.get("ec2_instance_ids"), INSTANCE_ID.fullmatch))
    problems.extend(_name_list("security_group_ids", scope.get("security_group_ids"), SECURITY_GROUP_ID.fullmatch))
    trails = scope.get("cloudtrail")
    if not isinstance(trails, Mapping) or set(trails) - CLOUDTRAIL_KEYS:
        problems.append("The CloudTrail block has an unsupported shape.")
    else:
        if not isinstance(trails.get("approved"), bool):
            problems.append("cloudtrail.approved must be a boolean.")
        if trails.get("scope_mode") != "account":
            problems.append("CloudTrail timing uses an account-level DescribeTrails read.")
    notes = scope.get("notes", [])
    if not isinstance(notes, list) or any(not isinstance(item, str) for item in notes):
        problems.append("notes must be a list of strings.")
    return problems


def execution_blockers(
    scope: Mapping[str, Any],
    *,
    expected_account_id: str | None,
    confirmation: str | None,
    repetitions: int | None,
    interval_seconds: float,
) -> list[str]:
    problems = validate_scope(scope)
    if confirmation != CONFIRMATION_PHRASE:
        problems.append("The confirmation phrase was not accepted.")
    if not isinstance(expected_account_id, str) or ACCOUNT_ID.fullmatch(expected_account_id) is None:
        problems.append("An expected 12-digit account id must be supplied by the operator.")
    if scope.get("operator_approved") is not True:
        problems.append("operator_approved is not true.")
    if not isinstance(repetitions, int) or isinstance(repetitions, bool) or not 1 <= repetitions <= MAX_REPETITIONS:
        problems.append(f"repetitions must be an integer from 1 to {MAX_REPETITIONS}.")
    if not isinstance(interval_seconds, (int, float)) or isinstance(interval_seconds, bool):
        problems.append("interval_seconds must be a number.")
    elif not 0 <= float(interval_seconds) <= MAX_INTERVAL_SECONDS:
        problems.append(f"interval_seconds must be from 0 to {MAX_INTERVAL_SECONDS:g}.")
    return problems


def plan_operations(scope: Mapping[str, Any]) -> list[str]:
    planned = [
        "sts:GetCallerIdentity on every repetition",
        "IAM reads for dissertation-scanner only (no iam:ListUsers)",
    ]
    buckets = scope.get("s3_bucket_names") if isinstance(scope.get("s3_bucket_names"), list) else []
    instances = scope.get("ec2_instance_ids") if isinstance(scope.get("ec2_instance_ids"), list) else []
    groups = scope.get("security_group_ids") if isinstance(scope.get("security_group_ids"), list) else []
    trails = scope.get("cloudtrail") if isinstance(scope.get("cloudtrail"), Mapping) else {}
    if buckets:
        planned.append(f"S3 configuration reads for {len(buckets)} named bucket(s); object bodies are not read")
    else:
        planned.append("S3: no bucket names, so no S3 call and no ListBuckets")
    if instances:
        planned.append(f"ec2:DescribeInstances and volume reads for {len(instances)} named instance id(s)")
    else:
        planned.append("EC2 instances: no instance ids, so no instance describe call")
    if groups:
        planned.append(f"ec2:DescribeSecurityGroups for {len(groups)} named group id(s), then their VPCs")
    else:
        planned.append("security groups: no group ids, so the default group is not described")
    if trails.get("approved") is True:
        planned.append("cloudtrail:ListTrails with pagination in eu-west-2, then DescribeTrails; GetTrailStatus only for a trail homed in eu-west-2")
    else:
        planned.append("CloudTrail: not approved, so no describe call")
    planned.append("not called: writes, object reads, ListUsers, RunInstances, and the IAM notebook risk engine")
    return planned


def output_directory_allowed(path: Path, project_root: Path) -> str | None:
    """Return a refusal reason when the directory could overwrite preserved evidence."""
    resolved = path.resolve()
    evidence = (project_root / "research_results" / "aws_multiservice" / "live_validation_evidence.json").resolve()
    archive = (project_root / "research_results" / "aws_multiservice" / "archive").resolve()
    if resolved == evidence or resolved == archive:
        return "The benchmark output directory must not be the live evidence file or the archive directory."
    if _is_relative_to(evidence, resolved) or _is_relative_to(resolved, archive) or resolved == archive:
        return "The benchmark must not write into the preserved evidence archive."
    if resolved.name == "live_validation_evidence.json":
        return "The benchmark must not overwrite live_validation_evidence.json."
    return None


def execute_benchmark(
    scope: Mapping[str, Any],
    *,
    expected_account_id: str | None,
    confirmation: str | None,
    repetitions: int,
    interval_seconds: float = 0,
    session: Any = None,
    credentials: Any = None,
    client_factory: Callable[[], Mapping[str, Any]] | None = None,
    output_dir: Path | None = None,
    client_source: str = "injected_session",
    sleep: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Run repeated read-only timings, or return before any client is used."""
    blockers = execution_blockers(
        scope,
        expected_account_id=expected_account_id,
        confirmation=confirmation,
        repetitions=repetitions,
        interval_seconds=interval_seconds,
    )
    if blockers:
        return {"executed": False, "blockers": blockers, "runs": []}
    refusal = temporary_status(credentials)
    if refusal:
        return {"executed": False, "identity": {"status": refusal}, "runs": []}
    if session is None or client_factory is None or output_dir is None:
        return {"executed": False, "identity": {"status": "session_not_supplied"}, "runs": []}
    if client_source not in {"injected_session", "boto3_session"}:
        return {"executed": False, "blockers": ["Unsupported client source."], "runs": []}

    destination = output_dir / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    destination.mkdir(parents=True, exist_ok=False)
    runs: list[dict[str, Any]] = []
    for index in range(1, repetitions + 1):
        if index > 1 and interval_seconds:
            sleep(float(interval_seconds))
        runs.append(
            _one_run(
                scope,
                index=index,
                expected_account_id=expected_account_id,
                session=session,
                client_factory=client_factory,
                destination=destination,
                client_source=client_source,
            )
        )
        if not runs[-1]["identity"]["account_matched"]:
            break
    manifest = {
        "evidence_label": "READ-ONLY TIMING BENCHMARK. Account identifiers are redacted.",
        "live_aws_evidence": client_source == "boto3_session",
        "client_source": client_source,
        "repetitions_requested": repetitions,
        "repetitions_completed": len(runs),
        "interval_seconds": float(interval_seconds),
        "timer_definitions": TIMER_DEFINITIONS,
        "runs": [item["file_name"] for item in runs],
    }
    _write_json(destination / "manifest.json", manifest)
    return {
        "executed": True,
        "output_dir": str(destination),
        "live_aws_evidence": client_source == "boto3_session",
        "runs": [{"file_name": item["file_name"], "identity_status": item["identity"]["status"]} for item in runs],
    }


def main(argv: list[str] | None = None, *, session_factory: Callable[..., Any] | None = None) -> int:
    """Operator entry point. Returns a process status and does not print secrets."""
    parser = argparse.ArgumentParser(description="Repeated read-only AWS timing. Does not change resources.")
    parser.add_argument("--scope", required=True)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--confirm", default="")
    parser.add_argument("--expected-account-id", default="")
    parser.add_argument("--profile", default="")
    parser.add_argument("--repetitions", type=int, default=0)
    parser.add_argument("--interval-seconds", type=float, default=0.0)
    parser.add_argument("--output-dir", default="")
    args = parser.parse_args(argv)
    scope_path = Path(args.scope)
    try:
        scope = load_scope(scope_path)
    except (OSError, ValueError, json.JSONDecodeError):
        print("The scope file could not be read. No AWS calls were made.")
        return 2

    problems = validate_scope(scope)
    print("Planned read-only timing operations:")
    for item in plan_operations(scope):
        print(f"- {item}")
    print(f"Requested repetitions: {args.repetitions}")
    if problems:
        print("Scope rejected. No AWS calls were made.")
        for item in problems:
            print(f"- {item}")
        return 2
    if not args.execute:
        print("Dry run only. No AWS calls were made.")
        return 0

    project_root = Path(__file__).resolve().parents[2]
    output_dir = Path(args.output_dir) if args.output_dir else None
    if output_dir is None:
        print("An output directory is required. No AWS calls were made.")
        return 2
    unsafe = output_directory_allowed(output_dir, project_root)
    if unsafe:
        print(unsafe + " No AWS calls were made.")
        return 2
    blockers = execution_blockers(
        scope,
        expected_account_id=args.expected_account_id,
        confirmation=args.confirm,
        repetitions=args.repetitions,
        interval_seconds=args.interval_seconds,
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
        report = execute_benchmark(
            scope,
            expected_account_id=args.expected_account_id,
            confirmation=args.confirm,
            repetitions=args.repetitions,
            interval_seconds=args.interval_seconds,
            session=session,
            credentials=frozen,
            client_factory=lambda: _clients_for(session, scope),
            output_dir=output_dir,
            client_source=client_source,
        )
    except Exception:
        print("The timing benchmark stopped. The error text was not printed.")
        return 1
    if not report.get("executed"):
        print("Execution refused. No further AWS calls were made.")
        return 2
    print(f"Repetitions completed: {len(report.get('runs') or [])}")
    print("Redacted timing results were written under the requested output directory.")
    return 0


def _one_run(
    scope: Mapping[str, Any],
    *,
    index: int,
    expected_account_id: str | None,
    session: Any,
    client_factory: Callable[[], Mapping[str, Any]],
    destination: Path,
    client_source: str,
) -> dict[str, Any]:
    calls: list[dict[str, Any]] = []
    started = time.perf_counter()
    identity_started = time.perf_counter()
    identity = authenticate_session(
        _RecordingSession(session, calls),
        expected_account_id=expected_account_id,
        expected_region=EXPECTED_REGION,
        expected_iam_user_name=EXPECTED_SCANNER_USER,
    )
    authentication_ms = _elapsed(identity_started)
    collection_ms = None
    evaluation_ms = None
    scoring_ms = None
    summaries: list[dict[str, Any]] = []
    if identity.ok:
        clients = client_factory()
        collection_started = time.perf_counter()
        account = _collect(scope, clients, calls)
        collection_ms = _elapsed(collection_started)
        config = EvaluationConfig(evidence_source="live_readonly_timing", session_region=EXPECTED_REGION)
        evaluation_started = time.perf_counter()
        findings = evaluate(account, config)
        evaluation_ms = _elapsed(evaluation_started)
        scoring_started = time.perf_counter()
        ranked = prioritise(findings)
        scoring_ms = _elapsed(scoring_started)
        summaries = [_summary(item, scope) for item in ranked]
    end_to_end_ms = _elapsed(started)
    payload = {
        "evidence_label": "READ-ONLY TIMING BENCHMARK. Account identifiers are redacted.",
        "live_aws_evidence": client_source == "boto3_session",
        "client_source": client_source,
        "run_index": index,
        "started_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "region": EXPECTED_REGION,
        "identity": {
            "status": identity.status,
            "user_name": identity.iam_user_name if identity.ok else None,
            "account_matched": bool(identity.ok),
        },
        "timer_definitions": TIMER_DEFINITIONS,
        "authentication_ms": authentication_ms,
        "configuration_collection_ms": collection_ms,
        "rule_evaluation_ms": evaluation_ms,
        "risk_scoring_ms": scoring_ms,
        "end_to_end_ms": end_to_end_ms,
        "api_duration_sum_ms": round(sum(item["elapsed_ms"] for item in calls), 3),
        "api_calls": calls,
        "finding_summaries": summaries,
    }
    file_name = f"run_{index:03d}.json"
    _write_json(destination / file_name, payload)
    payload["file_name"] = file_name
    return payload


def _collect(scope: Mapping[str, Any], clients: Mapping[str, Any], calls: list[dict[str, Any]]) -> dict[str, Any]:
    account: dict[str, Any] = {
        "iam": collect_iam(_client(clients, "iam", calls), list(scope["iam_user_names"])),
    }
    buckets = list(scope["s3_bucket_names"])
    instances = list(scope["ec2_instance_ids"])
    groups = list(scope["security_group_ids"])
    account["s3"] = collect_s3(_client(clients, "s3", calls), buckets) if buckets else collect_s3(None, None)
    account["ec2"] = (
        collect_ec2(_client(clients, "ec2", calls), instances, region=EXPECTED_REGION)
        if instances
        else collect_ec2(None, None, region=EXPECTED_REGION)
    )
    account["network"] = (
        collect_network(_client(clients, "ec2", calls), groups, region=EXPECTED_REGION)
        if groups
        else collect_network(None, None, region=EXPECTED_REGION)
    )
    if scope["cloudtrail"]["approved"] is True:
        account["cloudtrail"] = collect_cloudtrail(
            _client(clients, "cloudtrail", calls),
            scope_mode="account",
            authorised_home_regions=frozenset({EXPECTED_REGION}),
        )
    else:
        account["cloudtrail"] = collect_cloudtrail(None, scope_mode="none")
    return account


def _summary(item: Any, scope: Mapping[str, Any]) -> dict[str, Any]:
    finding = item.finding
    return {
        "rule_id": finding.rule_id,
        "service": finding.service,
        "assessment_status": finding.assessment_status,
        "finding_class": finding.finding_class,
        "resource": _shown_resource(str(finding.resource_identifier), scope),
        "priority_score": item.score,
        "priority_band": item.band,
    }


def _shown_resource(identifier: str, scope: Mapping[str, Any]) -> str:
    if identifier in {EXPECTED_SCANNER_USER, "account", "authorised-scope"}:
        return identifier
    if identifier in set(scope.get("s3_bucket_names") or []):
        return identifier
    if "/" in identifier:
        return "access-key"
    if identifier.startswith("sg-"):
        return "security-group"
    if identifier.startswith("i-"):
        return "instance"
    return "redacted"


def _client(clients: Mapping[str, Any], name: str, calls: list[dict[str, Any]]) -> Any:
    if name not in clients:
        raise KeyError(name)
    return _RecordingClient(clients[name], calls)


def _name_list(label: str, value: Any, accepted: Callable[[str], Any]) -> list[str]:
    if not isinstance(value, list):
        return [f"{label} must be a list."]
    if len(value) > MAX_NAMED_RESOURCES:
        return [f"{label} is limited to {MAX_NAMED_RESOURCES} names for this benchmark."]
    if any(not isinstance(item, str) or accepted(item) is None for item in value):
        return [f"{label} contains a name this benchmark will not read."]
    if len(set(value)) != len(value):
        return [f"{label} contains a duplicate name."]
    return []


def _bucket_name(value: str) -> str | None:
    if ".." in value or BUCKET_NAME.fullmatch(value) is None:
        return None
    return value


def _elapsed(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 3)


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


def _clients_for(session: Any, scope: Mapping[str, Any]) -> dict[str, Any]:
    if getattr(session, "region_name", None) != EXPECTED_REGION:
        raise RuntimeError("Refusing to create a client outside eu-west-2.")
    clients = {"iam": session.client("iam", region_name=EXPECTED_REGION)}
    if scope.get("s3_bucket_names"):
        clients["s3"] = session.client("s3", region_name=EXPECTED_REGION)
    if scope.get("ec2_instance_ids") or scope.get("security_group_ids"):
        clients["ec2"] = session.client("ec2", region_name=EXPECTED_REGION)
    if scope.get("cloudtrail", {}).get("approved") is True:
        clients["cloudtrail"] = session.client("cloudtrail", region_name=EXPECTED_REGION)
    return clients


def _write_json(path: Path, payload: Mapping[str, Any]) -> None:
    redacted = redact_object(payload)
    path.write_text(json.dumps(redacted, indent=2) + "\n", encoding="utf-8")


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
    except ValueError:
        return False
    return True


class _RecordingClient:
    def __init__(self, inner: Any, calls: list[dict[str, Any]]):
        self._inner = inner
        self._calls = calls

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
                        "operation": name,
                        "outcome": "error",
                        "error_class": classify_client_error(error),
                        "elapsed_ms": _elapsed(started),
                    }
                )
                raise
            self._calls.append(
                {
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
            raise RuntimeError("The benchmark session may open only an STS client.")
        region = kwargs.get("region_name", self.region_name)
        if region != EXPECTED_REGION:
            raise RuntimeError("Refusing to create a client outside eu-west-2.")
        if kwargs:
            inner = self._inner.client(name, **kwargs)
        else:
            inner = self._inner.client(name)
        return _RecordingClient(inner, self._calls)
