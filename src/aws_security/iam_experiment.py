"""Read-only IAM controlled experiment for the existing dissertation-scanner user.

A dry run loads the scope and the registered ground truth and stops. It does
not construct an AWS client. Live execution requires both approval flags, the
confirmation phrase, MFA temporary credentials, and the expected account id.
IAM-002 stays unregistered while the policy inventory is incomplete, and that
gap blocks execution on its own.
"""

from __future__ import annotations

import argparse
import json
import re
import time
from pathlib import Path
from typing import Any, Mapping

from src.aws_security.authentication import EXPECTED_REGION, EXPECTED_SCANNER_USER, authenticate_session
from src.aws_security.collector import collect_iam
from src.aws_security.iam_checks import evaluate_iam
from src.aws_security.risk_prioritisation import apply_severity
from src.aws_security.schemas import EvaluationConfig

CONFIRMATION_PHRASE = "I APPROVE READ-ONLY IAM EXPERIMENT FOR dissertation-scanner ONLY"
LIVE_EXPERIMENT_ID = "EXP-IAM-LIVE"
AUTHORISED_USER = "dissertation-scanner"
SECRET_TEXT = re.compile(r"\b\d{12}\b|(?:AKIA|ASIA)[A-Z0-9]{16}")
EXCLUDED_REASONS = {
    "NOT_APPLICABLE": "The rule does not apply to this resource, so it is excluded from the binary confusion matrix.",
    "UNKNOWN": "The collected evidence could not be interpreted, so the row is excluded from binary metrics.",
    "ERROR": "The collection or API call failed, so the row is excluded from binary metrics.",
}


def redact_text(value: str) -> str:
    """Remove account identifiers and access-key identifiers from public text."""
    return SECRET_TEXT.sub("[redacted]", value)


def load_json(path: Path) -> dict[str, Any]:
    document = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise ValueError(f"{path.name} must be a JSON object")
    return document


def validate_scope(scope: Mapping[str, Any]) -> list[str]:
    """The checked-in scope is closed after the live read. This check does not call AWS."""
    problems = []
    if scope.get("region") != EXPECTED_REGION:
        problems.append("The scope region must be eu-west-2.")
    if scope.get("scanner_user") != EXPECTED_SCANNER_USER:
        problems.append("The scope must name the dissertation-scanner identity.")
    if scope.get("operator_approved") is not False:
        problems.append("The checked-in scope must keep operator_approved false after the live read.")
    if scope.get("live_execution_authorised") is not False:
        problems.append("The checked-in scope must keep live_execution_authorised false after the live read.")
    if scope.get("authorised_live_case") != LIVE_EXPERIMENT_ID:
        problems.append("The only planned live case is EXP-IAM-LIVE.")
    if scope.get("authorised_user_names") != [AUTHORISED_USER]:
        problems.append("The live read is limited to the existing dissertation-scanner user.")
    if scope.get("list_users_permitted") is not False:
        problems.append("iam:ListUsers is not permitted. Unrelated IAM users are not enumerated.")
    return problems


def validate_registered_ground_truth(document: Mapping[str, Any]) -> list[str]:
    """Confirm the hand registration. A matching detector prediction is not required."""
    problems = []
    if document.get("experiment_id") != LIVE_EXPERIMENT_ID:
        problems.append("The live ground-truth file is not EXP-IAM-LIVE.")
    if document.get("derived_from_detector") is not False or document.get("detector_executed") is not False:
        problems.append("Expected outcomes must be registered before the detector runs.")
    if document.get("ready_for_execution") is not True:
        problems.append("The completed registration must record ready_for_execution true.")
    if document.get("readiness_is_not_authorisation") is not True:
        problems.append("Readiness must stay distinct from operator authorisation.")
    if document.get("operator_approved") is not False or document.get("live_execution_authorised") is not False:
        problems.append("Readiness does not authorise execution. Both approval flags must remain false.")
    key = document.get("access_key") if isinstance(document.get("access_key"), Mapping) else {}
    if key.get("fully_independent_validation") is not False:
        problems.append("The CLI key metadata is not fully independent validation.")
    if key.get("same_identity_as_detector") is not True or key.get("same_api_as_detector") is not True:
        problems.append("The key record must state that it used the scanner identity and ListAccessKeys.")
    if key.get("status") != "Active" or key.get("create_date") != "2026-12-05T00:16:27+00:00":
        problems.append("The registered key status or creation timestamp does not match the saved metadata.")
    if key.get("elapsed_seconds") != 454926 or key.get("age_greater_than_threshold") is not False:
        problems.append("The registered key age does not match the exact elapsed-seconds calculation.")
    version = document.get("default_policy_version") if isinstance(document.get("default_policy_version"), Mapping) else {}
    if (
        version.get("default_version_id") != "v2"
        or version.get("version_id") != "v2"
        or version.get("is_default_version") is not True
        or version.get("semantic_match_with_saved_document") is not True
        or version.get("action_star") is not False
        or version.get("iam_star") is not False
    ):
        problems.append("The default policy version is not the verified v2 document.")
    assessments = {item.get("rule_id"): item for item in document.get("expected_assessments") or []}
    if assessments.get("IAM-001", {}).get("status") != "NOT_APPLICABLE":
        problems.append("IAM-001 must stay NOT_APPLICABLE while console access is disabled.")
    if assessments.get("IAM-002", {}).get("status") != "PASS" or assessments.get("IAM-002", {}).get("registration") != "registered":
        problems.append("IAM-002 must be the registered PASS outcome for the verified default policy document.")
    if assessments.get("IAM-003", {}).get("status") != "PASS":
        problems.append("IAM-003 is PASS because the active key is not older than 90 days.")
    if document.get("mfa_device_count") != 1 or document.get("console_access") != "disabled":
        problems.append("The registration must record disabled console access and one MFA device.")
    if SECRET_TEXT.search(json.dumps(document)):
        problems.append("The ground-truth file must not contain an account id or an access-key id.")
    return problems


def missing_policy_evidence(document: Mapping[str, Any]) -> list[str]:
    coverage = document.get("policy_coverage") if isinstance(document.get("policy_coverage"), Mapping) else {}
    missing = []
    if coverage.get("user_attached_policy_inventory") != "complete":
        missing.append("The user-level attached-policy inventory is not complete.")
    if coverage.get("inline_user_policies") not in {"complete", "complete_none"}:
        missing.append("The user's inline policy list is not complete.")
    if coverage.get("group_policies") not in {"complete", "complete_none"}:
        missing.append("The user's group policy coverage is not complete.")
    if coverage.get("default_policy_version") != "verified":
        missing.append("The current default policy version has not been verified.")
    return missing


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
        problems.append("live_execution_authorised is not true. No IAM read is approved.")
    if confirmation != CONFIRMATION_PHRASE:
        problems.append("The confirmation phrase does not match.")
    if not expected_account_id or re.fullmatch(r"\d{12}", expected_account_id) is None:
        problems.append("The expected account id must be a 12-digit value supplied on the command line.")
    if experiment_id != LIVE_EXPERIMENT_ID or experiment_id != scope.get("authorised_live_case"):
        problems.append("The only live case is EXP-IAM-LIVE.")
    if scope.get("authorised_user_names") != [AUTHORISED_USER] or scope.get("list_users_permitted") is not False:
        problems.append("The live read must name dissertation-scanner and must not call iam:ListUsers.")
    if scope.get("region") != EXPECTED_REGION or scope.get("scanner_user") != EXPECTED_SCANNER_USER:
        problems.append("The live read is limited to dissertation-scanner in eu-west-2.")
    if ground_truth.get("ready_for_execution") is not True:
        problems.append("Ground truth is not marked ready for execution. Readiness is separate from operator authorisation.")
    problems.extend(missing_policy_evidence(ground_truth))
    if ground_truth.get("derived_from_detector") is not False:
        problems.append("Expected outcomes must be registered before the detector runs.")
    return problems


def plan_lines(scope: Mapping[str, Any], ground_truth: Mapping[str, Any], *, execute: bool) -> list[str]:
    missing = missing_policy_evidence(ground_truth)
    approved = scope.get("operator_approved") is True and scope.get("live_execution_authorised") is True
    return [
        f"scanner identity: {scope.get('scanner_user')}",
        f"region: {scope.get('region')}",
        "named user only: dissertation-scanner",
        "iam:ListUsers: not called",
        f"operator approval: {'approved' if scope.get('operator_approved') is True else 'not approved'}",
        f"live execution authorisation: {'authorised' if scope.get('live_execution_authorised') is True else 'not authorised'}",
        "IAM-001 expected: NOT_APPLICABLE",
        "IAM-002 expected: PASS" if any(
            item.get("rule_id") == "IAM-002" and item.get("status") == "PASS"
            for item in ground_truth.get("expected_assessments") or []
        ) else "IAM-002 expected: not registered",
        "IAM-003 expected: PASS",
        "ground truth ready for execution" if ground_truth.get("ready_for_execution") is True else "ground truth not ready for execution",
        "operator authorisation: not granted" if not approved else "operator authorisation: granted",
        *([f"missing evidence: {item}" for item in missing] or ["policy inventory: complete"]),
        f"execution mode: {'live' if execute else 'dry run'}",
        "AWS API calls: gated by the remaining approval checks" if execute and approved else "AWS API calls: not permitted",
        "sts:GetCallerIdentity is called only after every approval gate passes" if execute else "sts:GetCallerIdentity is not called in a dry run",
        "IAM read operations are called only after every approval gate passes" if execute else "IAM read operations are not called in a dry run",
    ]


def public_resource(resource_id: str) -> str:
    return SECRET_TEXT.sub("active-key", resource_id)


def classify_pair(expected: str, actual: str) -> tuple[str, str]:
    """Return the metric class and, for a binary pair, the confusion cell."""
    if expected not in {"PASS", "FAIL"} or actual not in {"PASS", "FAIL"}:
        reason = EXCLUDED_REASONS.get(actual) or EXCLUDED_REASONS.get(expected) or (
            "The expected label was not registered, so this row is excluded from binary metrics."
        )
        return "excluded", reason
    if expected == "FAIL" and actual == "FAIL":
        return "binary", "true_positive"
    if expected == "PASS" and actual == "PASS":
        return "binary", "true_negative"
    if expected == "PASS" and actual == "FAIL":
        return "binary", "false_positive"
    return "binary", "false_negative"


def binary_metrics(cells: list[str]) -> dict[str, Any]:
    """Rates are undefined when their denominator is zero. They are not stored as zero or 100 percent."""
    counts = {name: cells.count(name) for name in ("true_positive", "true_negative", "false_positive", "false_negative")}
    tp, tn, fp, fn = (counts[name] for name in ("true_positive", "true_negative", "false_positive", "false_negative"))

    def rate(numerator: int, denominator: int) -> float | str:
        if denominator == 0:
            return "undefined"
        return round(numerator / denominator, 6)

    precision = rate(tp, tp + fp)
    recall = rate(tp, tp + fn)
    if precision == "undefined" or recall == "undefined" or precision + recall == 0:
        f1: float | str = "undefined"
    else:
        f1 = round(2 * precision * recall / (precision + recall), 6)
    return {
        "true_positive": tp,
        "true_negative": tn,
        "false_positive": fp,
        "false_negative": fn,
        "accuracy": rate(tp + tn, tp + tn + fp + fn),
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "positive_class": "FAIL",
        "negative_class": "PASS",
    }


def compare_outcomes(expected_rows: list[Mapping[str, Any]], actual_rows: list[Mapping[str, Any]]) -> dict[str, Any]:
    """Agreement does not decide whether the run is valid. Disagreements stay false positives or false negatives."""
    actual_by_key = {(row["rule_id"], public_resource(str(row["resource_id"]))): row for row in actual_rows}
    compared = []
    for expected in expected_rows:
        key = (expected.get("rule_id"), public_resource(str(expected.get("resource_id", ""))))
        actual = actual_by_key.get(key, {})
        actual_status = str(actual.get("status") or "UNKNOWN")
        expected_status = str(expected.get("status") or "")
        if expected.get("registration") != "registered":
            metric_class, cell = "excluded", "The expected label was not registered because the evidence is incomplete."
        else:
            metric_class, cell = classify_pair(expected_status, actual_status)
        compared.append(
            {
                "rule_id": expected.get("rule_id"),
                "resource_id": public_resource(str(expected.get("resource_id", ""))),
                "expected_status": expected_status,
                "actual_status": actual_status,
                "metric_class": metric_class,
                "cell_or_reason": cell,
            }
        )
    cells = [row["cell_or_reason"] for row in compared if row["metric_class"] == "binary"]
    return {
        "rows": compared,
        "confusion_matrix": binary_metrics(cells),
        "assessment_coverage": {
            "assessments": len(compared),
            "binary": len(cells),
            "excluded": len(compared) - len(cells),
        },
        "validity_note": "A false positive or false negative does not make the run invalid. Validity is decided from the protocol.",
    }


def protocol_validity(*, authenticated: bool, named_user_only: bool, api_failures: list[str]) -> dict[str, Any]:
    reasons = []
    if not authenticated:
        reasons.append("The MFA temporary session did not match dissertation-scanner and the expected account.")
    if not named_user_only:
        reasons.append("Collection was not limited to dissertation-scanner.")
    reasons.extend(api_failures)
    return {
        "valid_for_accuracy": not reasons,
        "reasons": reasons,
        "prediction_agreement_is_not_a_validity_condition": True,
    }


class TimingClient:
    """Record operation names and durations. Arguments are not stored."""

    def __init__(self, client: Any) -> None:
        self._client = client
        self.calls: list[dict[str, Any]] = []

    def __getattr__(self, name: str) -> Any:
        attribute = getattr(self._client, name)
        if not callable(attribute):
            return attribute

        def wrapped(*args: Any, **kwargs: Any) -> Any:
            if name == "list_users":
                raise RuntimeError("iam:ListUsers is not permitted in this experiment.")
            started = time.perf_counter()
            try:
                return attribute(*args, **kwargs)
            finally:
                self.calls.append({"operation": name, "duration_ms": round((time.perf_counter() - started) * 1000, 3)})

        return wrapped


def _temporary_credentials(credentials: Any) -> bool:
    token = getattr(credentials, "token", None)
    return bool(token)


def execute_iam_read(
    scope: Mapping[str, Any],
    *,
    expected_account_id: str,
    confirmation: str,
    ground_truth: Mapping[str, Any],
    session: Any,
    credentials: Any,
    output_dir: Path,
) -> dict[str, Any]:
    """Collect, evaluate and score one named user. Callers must pass the approval gates first."""
    blockers = execution_blockers(
        scope,
        expected_account_id=expected_account_id,
        confirmation=confirmation,
        experiment_id=LIVE_EXPERIMENT_ID,
        ground_truth=ground_truth,
    )
    if blockers:
        return {"executed": False, "blockers": blockers}
    started = time.perf_counter()
    auth_started = time.perf_counter()
    authentication = authenticate_session(
        session,
        expected_iam_user_name=AUTHORISED_USER,
        expected_region=EXPECTED_REGION,
        expected_account_id=expected_account_id,
        credential_source="mfa_temporary_credentials",
    )
    authentication_ms = round((time.perf_counter() - auth_started) * 1000, 3)
    if not authentication.ok or not _temporary_credentials(credentials):
        return {
            "executed": False,
            "blockers": ["MFA-authenticated temporary credentials for dissertation-scanner were not verified."],
            "timings_ms": {"authentication": authentication_ms},
        }
    iam = TimingClient(session.client("iam"))
    collection_started = time.perf_counter()
    section = collect_iam(iam, [AUTHORISED_USER])
    collection_ms = round((time.perf_counter() - collection_started) * 1000, 3)
    verification_started = time.perf_counter()
    users = [item for item in section.get("resources") or [] if item.get("user_name") == AUTHORISED_USER]
    named_only = section.get("scope_mode") == "named" and len(users) == 1
    verification_ms = round((time.perf_counter() - verification_started) * 1000, 3)
    evaluation_started = time.perf_counter()
    findings = evaluate_iam(section, EvaluationConfig(evidence_source="live_controlled_experiment"))
    evaluation_ms = round((time.perf_counter() - evaluation_started) * 1000, 3)
    scoring_started = time.perf_counter()
    scored = apply_severity(findings)
    scoring_ms = round((time.perf_counter() - scoring_started) * 1000, 3)
    actual = [
        {
            "rule_id": item.finding.rule_id,
                "resource_id": public_resource(item.finding.resource_identifier),
            "status": item.finding.assessment_status,
            "finding_class": item.finding.finding_class,
            "priority_score": item.score,
            "priority_band": item.band,
        }
        for item in scored
    ]
    comparison = compare_outcomes(list(ground_truth.get("expected_assessments") or []), actual)
    failures = [redact_text(str(item.get("class"))) for item in section.get("errors") or []]
    validity = protocol_validity(authenticated=True, named_user_only=named_only, api_failures=failures)
    report = {
        "executed": True,
        "experiment_id": LIVE_EXPERIMENT_ID,
        "valid_for_accuracy": validity["valid_for_accuracy"],
        "validity": validity,
        "comparison": comparison,
        "timings_ms": {
            "authentication": authentication_ms,
            "collection": collection_ms,
            "configuration_verification": verification_ms,
            "rule_evaluation": evaluation_ms,
            "risk_scoring": scoring_ms,
            "end_to_end": round((time.perf_counter() - started) * 1000, 3),
        },
        "api_durations_ms": iam.calls,
        "evidence_provenance": ground_truth.get("evidence_provenance"),
        "account_identifier_recorded": False,
        "access_key_identifier_recorded": False,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    (output_dir / "iam_live_result.json").write_text(
        json.dumps(report, indent=2) + "\n",
        encoding="utf-8",
    )
    return report


def output_directory_allowed(path: Path, project_root: Path) -> str | None:
    resolved = path.resolve()
    allowed = project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "iam_runs"
    try:
        resolved.relative_to(allowed.resolve())
    except ValueError:
        if resolved != allowed.resolve():
            return "Refusing to write outside the IAM run directory."
    return None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Read-only IAM experiment. Does not change IAM resources.")
    parser.add_argument("--scope", required=True)
    parser.add_argument("--ground-truth", required=True)
    parser.add_argument("--experiment", default="")
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--confirm", default="")
    parser.add_argument("--expected-account-id", default="")
    parser.add_argument("--profile", default="")
    parser.add_argument("--output-dir", default="")
    args = parser.parse_args(argv)
    try:
        scope = load_json(Path(args.scope))
        ground_truth = load_json(Path(args.ground_truth))
    except (OSError, json.JSONDecodeError, ValueError):
        print("The scope or ground-truth file could not be read. No AWS calls were made.")
        return 2
    print("IAM experiment plan:")
    for line in plan_lines(scope, ground_truth, execute=bool(args.execute)):
        print(f"- {redact_text(line)}")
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
            print(f"- {redact_text(item)}")
        return 2
    project_root = Path(__file__).resolve().parents[2]
    output_dir = (
        Path(args.output_dir)
        if args.output_dir
        else project_root / "research_results" / "aws_multiservice" / "controlled_experiments" / "iam_runs"
    )
    unsafe = output_directory_allowed(output_dir, project_root)
    if unsafe:
        print(unsafe + " No AWS calls were made.")
        return 2
    from src.aws_security.authentication import default_session_factory

    try:
        session = default_session_factory(profile_name=args.profile or None, region_name=EXPECTED_REGION)
        resolved = session.get_credentials()
        frozen = None if resolved is None else resolved.get_frozen_credentials()
    except Exception:
        print("The AWS session could not be prepared. The error text was not printed. No service calls were made.")
        return 2
    if frozen is None or not _temporary_credentials(frozen):
        print("MFA temporary credentials were not available. No service calls were made.")
        return 2
    try:
        report = execute_iam_read(
            scope,
            expected_account_id=args.expected_account_id,
            confirmation=args.confirm,
            ground_truth=ground_truth,
            session=session,
            credentials=frozen,
            output_dir=output_dir,
        )
    except Exception:
        print("The IAM experiment stopped. The error text was not printed.")
        return 1
    if not report.get("executed"):
        print("Execution refused. No further AWS calls were made.")
        for item in report.get("blockers") or []:
            print(f"- {redact_text(str(item))}")
        return 2
    print(f"Valid for accuracy evaluation: {report.get('valid_for_accuracy')}")
    print("Redacted experiment results were written under the IAM run directory.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
