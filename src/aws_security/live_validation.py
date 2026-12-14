"""Gated read-only live validation.

Importing this module does not contact AWS. A session is created only after
the confirmation phrase, a caller-supplied account id, and
``operator_approved: true`` have all been accepted. Tests inject clients.
"""

from __future__ import annotations

import argparse
import json
import re
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from src.aws_security.authentication import authenticate_session
from src.aws_security.cloudtrail_checks import evaluate_cloudtrail
from src.aws_security.collector import (
    classify_client_error,
    collect_cloudtrail,
    collect_iam,
    collect_network,
)
from src.aws_security.iam_checks import evaluate_iam
from src.aws_security.network_checks import evaluate_network
from src.aws_security.schemas import (
    EXPECTED_REGION,
    EXPECTED_SCANNER_USER,
    EvaluationConfig,
)

CONFIRMATION_PHRASE = "I APPROVE READ-ONLY VALIDATION FOR THE NAMED SCOPE"
ACCOUNT_ID = re.compile(r"^\d{12}$")
_ARN = re.compile(r"arn:aws[a-zA-Z0-9-]*:[^\s\"']+")
_ACCESS_KEY = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
_ACCOUNT = re.compile(r"\b\d{12}\b")
_RESOURCE_ID = re.compile(r"\b(?:sg|vol|vpc|subnet|eni|i)-[0-9a-fA-F]{8,17}\b")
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
    }
)

INITIAL_RUN_ACTIONS = (
    "sts:GetCallerIdentity",
    "iam:GetUser",
    "iam:GetLoginProfile",
    "iam:ListMFADevices",
    "iam:ListAccessKeys",
    "iam:ListAttachedUserPolicies",
    "iam:ListUserPolicies",
    "iam:GetUserPolicy",
    "iam:ListGroupsForUser",
    "iam:ListAttachedGroupPolicies",
    "iam:ListGroupPolicies",
    "iam:GetGroupPolicy",
    "iam:GetPolicy",
    "iam:GetPolicyVersion",
    "s3:ListAllMyBuckets",
    "ec2:DescribeInstances",
)
SECURITY_GROUP_ACTIONS = ("ec2:DescribeSecurityGroups", "ec2:DescribeVpcs")
CLOUDTRAIL_ACTIONS = ("cloudtrail:ListTrails", "cloudtrail:DescribeTrails", "cloudtrail:GetTrail", "cloudtrail:GetTrailStatus")
NOT_IN_INITIAL_SCOPE = (
    "s3:GetAccountPublicAccessBlock",
    "s3:GetBucketLocation",
    "s3:GetBucketPublicAccessBlock",
    "s3:GetBucketPolicyStatus",
    "s3:GetBucketAcl",
    "s3:GetBucketPolicy",
    "s3:GetEncryptionConfiguration",
    "s3:GetBucketVersioning",
    "ec2:DescribeVolumes",
)
PROBE_OPERATIONS = frozenset({"list_buckets", "describe_instances", "describe_security_groups"})
SCOPE_KEYS = frozenset(
    {
        "label",
        "operator_approved",
        "expected_account_id",
        "region",
        "iam_user_names",
        "s3_bucket_names",
        "s3_empty_inventory_check",
        "ec2_instance_ids",
        "ec2_empty_inventory_check",
        "default_security_group",
        "cloudtrail",
        "notes",
    }
)
SECURITY_GROUP_KEYS = frozenset({"approved", "region", "group_name", "security_group_ids"})
CLOUDTRAIL_KEYS = frozenset({"approved", "scope_mode"})


class ReadOnlyViolation(RuntimeError):
    """Raised before a probe call that is outside the inventory allowlist."""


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
        problems.append("The scope contains fields this validation does not run: " + ", ".join(sorted(unknown)))
    names = scope.get("iam_user_names")
    if isinstance(names, list) and any(isinstance(item, str) and "bedrock" in item.casefold() for item in names):
        problems.append("The scope names a Bedrock identity. Bedrock users are not inspected.")
    if scope.get("region") != EXPECTED_REGION:
        problems.append("Regional operations are restricted to eu-west-2.")
    if scope.get("iam_user_names") != [EXPECTED_SCANNER_USER]:
        problems.append("The only authorised IAM user is dissertation-scanner.")
    if scope.get("s3_bucket_names") != []:
        problems.append("S3 bucket configuration is outside this validation. The bucket list must be empty.")
    if scope.get("s3_empty_inventory_check") is not True:
        problems.append("S3 empty-inventory verification must be enabled.")
    if scope.get("ec2_instance_ids") != []:
        problems.append("EC2 instance inspection is outside this validation. The instance list must be empty.")
    if scope.get("ec2_empty_inventory_check") is not True:
        problems.append("EC2 empty-inventory verification in eu-west-2 must be enabled.")
    groups = scope.get("default_security_group")
    if not isinstance(groups, Mapping) or set(groups) - SECURITY_GROUP_KEYS:
        problems.append("The default security group block has an unsupported shape.")
    else:
        if not isinstance(groups.get("approved"), bool):
            problems.append("default_security_group.approved must be a boolean.")
        if groups.get("region") != EXPECTED_REGION or groups.get("group_name") != "default":
            problems.append("Only the default security group in eu-west-2 can be approved.")
        identifiers = groups.get("security_group_ids")
        if not isinstance(identifiers, list) or any(not isinstance(item, str) for item in identifiers):
            problems.append("security_group_ids must be a list of strings.")
    trails = scope.get("cloudtrail")
    if not isinstance(trails, Mapping) or set(trails) - CLOUDTRAIL_KEYS:
        problems.append("The CloudTrail block has an unsupported shape.")
    else:
        if not isinstance(trails.get("approved"), bool):
            problems.append("cloudtrail.approved must be a boolean.")
        if trails.get("scope_mode") != "account":
            problems.append("CloudTrail validation is account-level configuration only.")
    return problems


def execution_blockers(scope: Mapping[str, Any], *, expected_account_id: str | None, confirmation: str | None) -> list[str]:
    problems: list[str] = []
    if confirmation != CONFIRMATION_PHRASE:
        problems.append("The confirmation phrase was not accepted.")
    if not isinstance(expected_account_id, str) or ACCOUNT_ID.fullmatch(expected_account_id) is None:
        problems.append("An expected 12-digit account id must be supplied by the operator.")
    else:
        file_account = str(scope.get("expected_account_id") or "")
        if file_account and file_account != expected_account_id:
            problems.append("The scope file account id does not match the supplied account id.")
    if scope.get("operator_approved") is not True:
        problems.append("operator_approved is not true.")
    problems.extend(validate_scope(scope))
    return problems


def plan_operations(scope: Mapping[str, Any]) -> list[str]:
    planned = [
        "sts:GetCallerIdentity",
        "iam reads for dissertation-scanner only (no iam:ListUsers)",
        "s3:ListAllMyBuckets, count only; bucket names are discarded",
        "ec2:DescribeInstances in eu-west-2, count only; instance identifiers are discarded",
    ]
    groups = scope.get("default_security_group") if isinstance(scope.get("default_security_group"), Mapping) else {}
    trails = scope.get("cloudtrail") if isinstance(scope.get("cloudtrail"), Mapping) else {}
    if groups.get("approved") is True:
        planned.append("ec2:DescribeSecurityGroups for the default group in eu-west-2, then ec2:DescribeVpcs for those groups")
    else:
        planned.append("security groups: not approved, so no describe call")
    if trails.get("approved") is True:
        planned.append("cloudtrail:ListTrails with pagination in eu-west-2, then DescribeTrails; GetTrailStatus only when HomeRegion is eu-west-2")
    else:
        planned.append("CloudTrail: not approved, so no describe call")
    planned.append("not called: object reads, bucket configuration, account Block Public Access, RunInstances, ListUsers")
    return planned


def temporary_status(credentials: Any) -> str | None:
    """Return a refusal status, or None when the credentials are temporary.

    The access key and session token are not copied into the result.
    """
    access = str(getattr(credentials, "access_key", "") or "")
    token = str(getattr(credentials, "token", "") or "")
    if not access or not token or access.startswith("AKIA"):
        return "temporary_credentials_required"
    return None


def redact_text(value: str) -> str:
    value = _ARN.sub("[arn]", value)
    value = _ACCESS_KEY.sub("[access-key]", value)
    value = _RESOURCE_ID.sub("[resource]", value)
    value = _ACCOUNT.sub("[account]", value)
    return value


def redact_object(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {
            str(key): redact_object(item)
            for key, item in value.items()
            if str(key) not in DROP_KEYS
        }
    if isinstance(value, list):
        return [redact_object(item) for item in value]
    return value


def missing_actions(policy_document: Mapping[str, Any], required: tuple[str, ...] | list[str]) -> list[str]:
    """Actions in ``required`` that the supplied Allow statements do not cover.

    This does not read IAM. ``NotAction`` is not treated as a grant.
    """
    granted = _granted_patterns(policy_document)
    return sorted(action for action in required if not _action_covered(granted, action))


def execute_validation(
    scope: Mapping[str, Any],
    *,
    expected_account_id: str | None,
    confirmation: str | None,
    session: Any = None,
    credentials: Any = None,
    client_factory: Callable[[], Mapping[str, Any]] | None = None,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Run the approved read-only checks, or return before any client is used."""
    blockers = execution_blockers(scope, expected_account_id=expected_account_id, confirmation=confirmation)
    if blockers:
        return {"executed": False, "blockers": blockers, "api_calls": []}
    refusal = temporary_status(credentials)
    if refusal:
        return {"executed": False, "identity": {"status": refusal}, "api_calls": []}
    if session is None or client_factory is None:
        return {"executed": False, "identity": {"status": "session_not_supplied"}, "api_calls": []}

    calls: list[dict[str, Any]] = []
    identity = authenticate_session(
        _RecordingSession(session, calls),
        expected_account_id=expected_account_id,
        expected_region=EXPECTED_REGION,
        expected_iam_user_name=EXPECTED_SCANNER_USER,
    )
    report: dict[str, Any] = {
        "evidence_label": "LIVE READ-ONLY VALIDATION. Account identifiers are redacted.",
        "executed": True,
        "region": EXPECTED_REGION,
        "identity": {
            "status": identity.status,
            "user_name": identity.iam_user_name if identity.ok else None,
            "account_matched": bool(identity.ok),
        },
        "api_calls": calls,
        "scope": _scope_summary(scope),
    }
    if not identity.ok:
        report["s3_inventory"] = {"inventory": "not_run"}
        report["ec2_inventory"] = {"inventory": "not_run"}
        return _finish(report, output_path)

    clients = {name: _RecordingClient(client, calls) for name, client in client_factory().items()}
    config = EvaluationConfig(evidence_source="live_readonly_validation", session_region=EXPECTED_REGION)
    report["iam_findings"] = _finding_rows(evaluate_iam(collect_iam(clients["iam"], [EXPECTED_SCANNER_USER]), config))
    report["s3_inventory"] = _s3_inventory(clients["s3"])
    report["ec2_inventory"] = _ec2_inventory(clients["ec2"])
    report["security_groups"] = _security_groups(scope, clients["ec2"], config)
    if scope["cloudtrail"]["approved"] is True:
        cloudtrail = clients.get("cloudtrail")
        report["cloudtrail"] = _cloudtrail(cloudtrail, config) if cloudtrail is not None else {
            "inspected": False,
            "error_class": "client_not_supplied",
        }
    else:
        report["cloudtrail"] = {"inspected": False}
    return _finish(report, output_path)


def main(argv: list[str] | None = None, *, session_factory: Callable[..., Any] | None = None) -> int:
    """Operator entry point. Returns a process status and does not print secrets."""
    parser = argparse.ArgumentParser(description="Read-only AWS validation. Does not change resources.")
    parser.add_argument("--scope", required=True)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--confirm", default="")
    parser.add_argument("--expected-account-id", default="")
    parser.add_argument("--profile", default="")
    parser.add_argument("--compare-policy", default="")
    parser.add_argument("--output", default="")
    args = parser.parse_args(argv)
    scope_path = Path(args.scope)
    try:
        scope = load_scope(scope_path)
    except (OSError, ValueError, json.JSONDecodeError):
        print("The scope file could not be read. No AWS calls were made.")
        return 2

    if args.compare_policy:
        return _compare_policy(Path(args.compare_policy))

    problems = validate_scope(scope)
    print("Planned read-only operations:")
    for item in plan_operations(scope):
        print(f"- {item}")
    supplied = "yes" if ACCOUNT_ID.fullmatch(args.expected_account_id or "") else "no"
    print(f"Expected account id supplied: {supplied}")
    if problems:
        print("Scope rejected. No AWS calls were made.")
        for item in problems:
            print(f"- {item}")
        return 2
    if not args.execute:
        if scope.get("operator_approved") is not True:
            print("operator_approved is not true. No AWS calls were made.")
            return 2
        print("Dry run only. No AWS calls were made.")
        return 0

    blockers = execution_blockers(scope, expected_account_id=args.expected_account_id, confirmation=args.confirm)
    if blockers:
        print("Execution refused. No AWS calls were made.")
        for item in blockers:
            print(f"- {item}")
        return 2
    if args.profile and _environment_has_access_key():
        print("Both a profile and AWS_ACCESS_KEY_ID are set. Refusing to choose. No AWS calls were made.")
        return 2

    factory = session_factory or _boto3_session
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

    output = Path(args.output) if args.output else scope_path.with_name("live_validation_evidence.json")
    try:
        report = execute_validation(
            scope,
            expected_account_id=args.expected_account_id,
            confirmation=args.confirm,
            session=session,
            credentials=frozen,
            client_factory=lambda: _clients_for(session, scope),
            output_path=output,
        )
    except Exception:
        print("Live validation stopped. The error text was not printed.")
        return 1
    status = (report.get("identity") or {}).get("status", "not_executed")
    print(f"Identity status: {status}")
    print(f"Executed: {report.get('executed')}")
    _print_inventory("S3 inventory", report.get("s3_inventory"))
    _print_inventory("EC2 inventory", report.get("ec2_inventory"))
    if report.get("executed"):
        print(f"Redacted evidence written to {output.name}")
    return 0 if report.get("executed") and status == "authenticated" else 2


def _compare_policy(path: Path) -> int:
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        print("The policy file could not be read. IAM was not called.")
        return 2
    if not isinstance(document, dict):
        print("The policy file was not a JSON object. IAM was not called.")
        return 2
    print("This comparison used only the supplied file. IAM was not read and no policy was changed.")
    missing = missing_actions(document, INITIAL_RUN_ACTIONS)
    if not missing:
        print("The supplied file covers every action in the initial run list.")
        return 0
    print("Actions in the initial run list that the supplied file does not grant:")
    for action in missing:
        print(f"- {action}")
    return 2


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
    clients = {
        "iam": session.client("iam", region_name=EXPECTED_REGION),
        "s3": session.client("s3", region_name=EXPECTED_REGION),
        "ec2": session.client("ec2", region_name=EXPECTED_REGION),
    }
    if scope.get("cloudtrail", {}).get("approved") is True:
        clients["cloudtrail"] = session.client("cloudtrail", region_name=EXPECTED_REGION)
    return clients


def _scope_summary(scope: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "region": EXPECTED_REGION,
        "iam_user": EXPECTED_SCANNER_USER,
        "s3_empty_inventory_check": True,
        "ec2_empty_inventory_check": True,
        "default_security_group_approved": scope["default_security_group"]["approved"] is True,
        "cloudtrail_approved": scope["cloudtrail"]["approved"] is True,
    }


def _finish(report: dict[str, Any], output_path: Path | None) -> dict[str, Any]:
    redacted = redact_object(report)
    if output_path is not None and report.get("executed"):
        output_path.write_text(json.dumps(redacted, indent=2), encoding="utf-8")
    return redacted


def _finding_rows(findings) -> list[dict[str, str]]:
    rows = []
    for finding in findings:
        resource = str(finding.resource_identifier)
        if resource == EXPECTED_SCANNER_USER or resource in {"account", "authorised-scope"}:
            shown = resource
        elif "/" in resource:
            shown = "access-key"
        elif resource.startswith("sg-"):
            shown = "default-security-group"
        else:
            shown = "redacted"
        rows.append(
            {
                "rule_id": finding.rule_id,
                "assessment_status": finding.assessment_status,
                "finding_class": finding.finding_class,
                "resource": shown,
            }
        )
    return rows


def _security_groups(scope: Mapping[str, Any], client: Any, config: EvaluationConfig) -> dict[str, Any]:
    if scope["default_security_group"]["approved"] is not True:
        return {"inspected": False}
    try:
        identifiers = _default_group_ids(client, scope["default_security_group"].get("security_group_ids") or [])
        if not identifiers:
            return {"inspected": True, "default_group_count": 0, "error_class": None, "findings": []}
        collected = collect_network(client, identifiers, region=EXPECTED_REGION)
    except Exception as error:
        return {
            "inspected": True,
            "default_group_count": None,
            "error_class": classify_client_error(error),
            "findings": [],
        }
    return {
        "inspected": True,
        "default_group_count": len(identifiers),
        "error_class": None,
        "findings": _finding_rows(evaluate_network(collected, config)),
    }


def _default_group_ids(client: Any, requested: list[str]) -> list[str]:
    kwargs: dict[str, Any] = {}
    if requested:
        kwargs["GroupIds"] = list(requested)
    else:
        kwargs["Filters"] = [{"Name": "group-name", "Values": ["default"]}]
    kept: list[str] = []
    token = None
    seen: set[str] = set()
    for _page in range(100):
        page = dict(kwargs)
        if token:
            page["NextToken"] = token
        response = probe_invoke(client, "describe_security_groups", **page)
        for group in response.get("SecurityGroups") or []:
            if group.get("GroupName") == "default" and isinstance(group.get("GroupId"), str):
                kept.append(group["GroupId"])
        token = response.get("NextToken")
        if not token:
            break
        if token in seen:
            break
        seen.add(token)
    return kept


def _cloudtrail(client: Any, config: EvaluationConfig) -> dict[str, Any]:
    collected = collect_cloudtrail(
        client,
        scope_mode="account",
        authorised_home_regions=frozenset({EXPECTED_REGION}),
    )
    resources = collected.get("resources") or []
    error_class = None
    if collected.get("errors"):
        error_class = collected["errors"][0].get("class")
    return {
        "inspected": True,
        "trail_count": len(resources),
        "status_skipped_count": sum(1 for item in resources if item.get("status_skipped")),
        "error_class": error_class,
        "findings": _finding_rows(evaluate_cloudtrail(collected, config)),
    }


def _s3_inventory(client: Any) -> dict[str, Any]:
    return _inventory(lambda: _count_pages(client, "list_buckets", "Buckets", "ContinuationToken"))


def _ec2_inventory(client: Any) -> dict[str, Any]:
    def count() -> int:
        total = 0
        token = None
        seen: set[str] = set()
        for _page in range(100):
            kwargs = {}
            if token:
                kwargs["NextToken"] = token
            response = probe_invoke(client, "describe_instances", **kwargs)
            for reservation in response.get("Reservations") or []:
                total += len(reservation.get("Instances") or [])
            truncated = response.get("IsTruncated")
            token = response.get("NextToken")
            if truncated is True and not token:
                raise RuntimeError("truncated-without-token")
            if not token:
                return total
            if token in seen:
                raise RuntimeError("repeated-token")
            seen.add(token)
        raise RuntimeError("page-limit")

    return _inventory(count)


def _count_pages(client: Any, operation: str, result_key: str, token_key: str) -> int:
    total = 0
    token = None
    seen: set[str] = set()
    for _page in range(100):
        kwargs = {}
        if token:
            kwargs[token_key] = token
        response = probe_invoke(client, operation, **kwargs)
        total += len(response.get(result_key) or [])
        truncated = response.get("IsTruncated")
        token = response.get("ContinuationToken") or response.get("NextToken")
        if truncated is True and not token:
            raise RuntimeError("truncated-without-token")
        if not token:
            return total
        if token in seen:
            raise RuntimeError("repeated-token")
        seen.add(token)
    raise RuntimeError("page-limit")


def _inventory(count: Callable[[], int]) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        value = count()
    except Exception as error:
        error_class = "api_error" if isinstance(error, RuntimeError) else classify_client_error(error)
        return {
            "inventory": "error",
            "count": None,
            "error_class": error_class,
            "elapsed_ms": _elapsed(started),
        }
    return {
        "inventory": "empty" if value == 0 else "non_empty",
        "count": value,
        "error_class": None,
        "elapsed_ms": _elapsed(started),
    }


def probe_invoke(client: Any, operation: str, **kwargs: Any) -> dict[str, Any]:
    if operation not in PROBE_OPERATIONS:
        raise ReadOnlyViolation(f"Blocked probe operation {operation}.")
    if "InstanceIds" in kwargs or "Bucket" in kwargs:
        raise ReadOnlyViolation("The inventory probe does not accept resource identifiers.")
    return getattr(client, operation)(**kwargs)


def _elapsed(started: float) -> float:
    return round((time.perf_counter() - started) * 1000, 3)


def _statements(document: Mapping[str, Any]) -> list[Any]:
    body = document
    if "Statement" not in body and isinstance(document.get("PolicyDocument"), Mapping):
        body = document["PolicyDocument"]
    statements = body.get("Statement") or []
    if isinstance(statements, Mapping):
        return [statements]
    if not isinstance(statements, list):
        raise ValueError("Policy Statement was not a list.")
    return statements


def _granted_patterns(document: Mapping[str, Any]) -> list[str]:
    patterns: list[str] = []
    for statement in _statements(document):
        if not isinstance(statement, Mapping):
            continue
        if str(statement.get("Effect", "")).lower() != "allow":
            continue
        if "NotAction" in statement:
            continue
        action = statement.get("Action")
        if isinstance(action, str):
            patterns.append(action)
        elif isinstance(action, list):
            patterns.extend(str(item) for item in action)
    return patterns


def _action_covered(patterns: list[str], action: str) -> bool:
    service = action.split(":", 1)[0]
    for pattern in patterns:
        if pattern in {"*", action, f"{service}:*"}:
            return True
        if pattern.endswith("*") and action.startswith(pattern[:-1]):
            return True
    return False


def _print_inventory(label: str, payload: Any) -> None:
    if not isinstance(payload, Mapping) or "inventory" not in payload:
        return
    count = payload.get("count")
    error_class = payload.get("error_class")
    print(f"{label}: {payload.get('inventory')} count={count} error_class={error_class}")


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
        region = kwargs.get("region_name", self.region_name)
        if region != EXPECTED_REGION:
            raise RuntimeError("Refusing to create a client outside eu-west-2.")
        if kwargs:
            inner = self._inner.client(name, **kwargs)
        else:
            inner = self._inner.client(name)
        return _RecordingClient(inner, self._calls)
