"""Offline IAM-001, IAM-002 and IAM-003 fixture evaluation.

This file does not call AWS. It does not create a user, a login profile, an MFA
device, an access key, or a policy. Expected statuses and scores are written
from the rule specifications and the published multi-service weight table.
They are not copied from the IAM machine-learning study.
"""

from __future__ import annotations

import csv
import hashlib
import json
import statistics
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[4]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))
OUT = Path(__file__).resolve().parent
PRE_EXPERIMENT = ROOT / "backups" / "iam_rule_preparation_20261210T054301Z" / "pre_experiment_sha256.csv"
APPROVED = ROOT / "research_results" / "dashboard_integration" / "approved_post_integration_interface_manifest.csv"
COMBINED = ROOT / "research_results" / "combined_evaluation" / "combined_evaluation_sha256.csv"
SCOPE_PATH = OUT / "iam_experiment_scope.json"
SPEC_PATH = OUT / "iam_fixture_specifications.json"
EXPECTED_PATH = OUT / "iam_expected_outcomes.json"
FIXTURES = OUT / "offline_fixtures"

AS_OF = "2026-06-01T00:00:00+00:00"
EVIDENCE_LABEL = (
    "OFFLINE IAM RULE FIXTURE EVIDENCE. Not a live AWS read. "
    "Not the synthetic IAM machine-learning dataset. Not S3, VPC, EC2 or CloudTrail evidence."
)
WARMUP_ITERATIONS = 5
MEASURED_ITERATIONS = 30
CONFIRMATION_PHRASE = "I APPROVE READ-ONLY IAM EXPERIMENT FOR dissertation-scanner ONLY"

SCORE = {
    "IAM-001": (53, "High", "misconfiguration"),
    "IAM-002": (63, "High", "permission_indicator"),
    "IAM-003": (33, "Medium", "misconfiguration"),
}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_manifest(path: Path, expected_count: int | None = None) -> tuple[int, int]:
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    if expected_count is not None and len(rows) != expected_count:
        raise RuntimeError(f"{path.name} has {len(rows)} rows, expected {expected_count}.")
    matched = 0
    for row in rows:
        file_path = ROOT / row["relative_path"]
        data = file_path.read_bytes()
        if digest(file_path) != row["sha256"] or len(data) != int(row["bytes"]):
            raise RuntimeError(f"Integrity mismatch: {row['relative_path']}")
        matched += 1
    return matched, len(rows)


def denied(operation: str) -> dict[str, str]:
    return {
        "code": "AccessDenied",
        "class": "access_denied",
        "operation": operation,
        "message": "synthetic access denied",
        "resource": "synthetic",
    }


def allow(action: str | list[str], resource: str | list[str]) -> dict[str, Any]:
    return {"Effect": "Allow", "Action": action, "Resource": resource}


def policy_doc(name: str, statements: list[dict[str, Any]], source: str = "user_inline", arn: str | None = None, group: str | None = None) -> dict[str, Any]:
    return {
        "policy_name": name,
        "policy_arn": arn,
        "source": source,
        "group_name": group,
        "document": {"Version": "2012-10-17", "Statement": statements},
        "document_error": None,
    }


RESTRICTED = policy_doc("read-one-object", [allow("s3:GetObject", "arn:aws:s3:::synthetic-bucket/object")])
MFA = [{"serial_number": "synthetic-mfa-device"}]


def key(key_id: str, status: str, created: str | None) -> dict[str, Any]:
    return {"access_key_id": key_id, "status": status, "create_date": created, "last_used": None}


def user(name: str, **overrides: Any) -> dict[str, Any]:
    record: dict[str, Any] = {
        "user_name": name,
        "console_access": True,
        "console_error": None,
        "mfa_devices": list(MFA),
        "mfa_error": None,
        "access_keys": [],
        "access_keys_error": None,
        "policies": [RESTRICTED],
        "policies_error": None,
        "identity_error": None,
    }
    record.update(overrides)
    return record


def named(resource: dict[str, Any] | None, errors: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "scope_mode": "named",
        "account_level_complete": False,
        "resources": [] if resource is None else [resource],
        "errors": list(errors or []),
        "scope_description": "Synthetic named IAM scope. Not a live account.",
    }


def case(case_id: str, title: str, section: dict[str, Any], expected: list[dict[str, Any]], threshold: float = 90.0) -> dict[str, Any]:
    return {
        "case_id": case_id,
        "title": title,
        "config": {"as_of": AS_OF, "access_key_max_age_days": threshold, "evidence_source": "offline_iam_fixture"},
        "section": section,
        "expected": expected,
    }


def row(rule_id: str, resource_id: str, status: str, metrics: str, rationale: str) -> dict[str, Any]:
    if status == "FAIL":
        score, band, finding_class = SCORE[rule_id]
    else:
        score, band, finding_class = None, "not_scored", "none"
    return {
        "rule_id": rule_id,
        "resource_id": resource_id,
        "status": status,
        "finding_class": finding_class,
        "priority_score": score,
        "priority_band": band,
        "metrics": metrics,
        "rationale": rationale,
    }


def binary(rule_id: str, resource_id: str, status: str, rationale: str) -> dict[str, Any]:
    return row(rule_id, resource_id, status, "binary", rationale)


def excluded(rule_id: str, resource_id: str, status: str, rationale: str) -> dict[str, Any]:
    return row(rule_id, resource_id, status, "excluded", rationale)


def build_cases() -> list[dict[str, Any]]:
    recent = "2026-05-02T00:00:00+00:00"
    exact_90 = "2026-03-03T00:00:00+00:00"
    just_over_90 = "2026-03-02T23:59:59+00:00"
    old = "2025-12-01T00:00:00+00:00"
    exact_30 = "2026-05-02T00:00:00+00:00"
    just_over_30 = "2026-05-01T23:59:59+00:00"
    return [
        case(
            "EXP-IAM-A",
            "Console with MFA, one restricted inline allow, and a 30-day active key",
            named(user("fixture-console-mfa", access_keys=[key("synthetic-key-recent", "Active", recent)])),
            [
                binary("IAM-001", "fixture-console-mfa", "PASS", "Console access is present and one MFA device is listed."),
                binary("IAM-002", "fixture-console-mfa", "PASS", "The only allow is s3:GetObject on one object. It is not an explicit broad-admin indicator."),
                binary("IAM-003", "fixture-console-mfa/synthetic-key-recent", "PASS", "The active key is 30 days old at the 90-day threshold."),
            ],
        ),
        case(
            "EXP-IAM-B",
            "Console without MFA, an AdministratorAccess policy name, and an old active key",
            named(
                user(
                    "fixture-no-mfa",
                    mfa_devices=[],
                    policies=[
                        {
                            "policy_name": "AdministratorAccess",
                            "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                            "source": "user_managed",
                            "group_name": None,
                            "document": None,
                            "document_error": None,
                        }
                    ],
                    access_keys=[key("synthetic-key-old", "Active", old)],
                )
            ),
            [
                binary("IAM-001", "fixture-no-mfa", "FAIL", "Console access is present and the MFA device list is empty."),
                binary("IAM-002", "fixture-no-mfa", "FAIL", "The attached policy name is AdministratorAccess. The document is not required for that indicator."),
                binary("IAM-003", "fixture-no-mfa/synthetic-key-old", "FAIL", "The active key was created on 2025-12-01, which is older than 90 days on the experiment clock."),
            ],
        ),
        case(
            "EXP-IAM-C",
            "No console login profile, an attached restricted policy, and an inactive old key",
            named(
                user(
                    "fixture-no-console",
                    console_access=False,
                    mfa_devices=[],
                    policies=[
                        policy_doc(
                            "read-one-object",
                            [allow("s3:GetObject", "arn:aws:s3:::synthetic-bucket/object")],
                            source="user_managed",
                            arn="arn:aws:iam::aws:policy/synthetic-read-one-object",
                        )
                    ],
                    access_keys=[key("synthetic-key-inactive", "Inactive", old)],
                )
            ),
            [
                excluded("IAM-001", "fixture-no-console", "NOT_APPLICABLE", "No login profile means the console MFA rule does not apply."),
                binary("IAM-002", "fixture-no-console", "PASS", "The attached document allows one S3 action on one object."),
                excluded("IAM-003", "fixture-no-console/synthetic-key-inactive", "NOT_APPLICABLE", "An inactive key is outside IAM-003, including when it is old."),
            ],
        ),
        case(
            "EXP-IAM-D",
            "Inline Allow on action star and resource star, with no access keys",
            named(
                user(
                    "fixture-inline-star",
                    policies=[policy_doc("inline-star", [allow("*", "*")])],
                )
            ),
            [
                binary("IAM-001", "fixture-inline-star", "PASS", "Console access and one MFA device are present."),
                binary("IAM-002", "fixture-inline-star", "FAIL", "An inline Allow sets Action * and Resource *."),
                excluded("IAM-003", "fixture-inline-star", "NOT_APPLICABLE", "A user with no access keys is outside IAM-003."),
            ],
        ),
        case(
            "EXP-IAM-E",
            "Group inline iam star, and an active key exactly 90 days old",
            named(
                user(
                    "fixture-group-iam",
                    policies=[
                        policy_doc(
                            "group-inline-admin",
                            [allow("iam:*", "*")],
                            source="group_inline",
                            group="synthetic-admins",
                        )
                    ],
                    access_keys=[key("synthetic-key-exact-90", "Active", exact_90)],
                )
            ),
            [
                binary("IAM-001", "fixture-group-iam", "PASS", "Console access and one MFA device are present."),
                binary("IAM-002", "fixture-group-iam", "FAIL", "A group inline Allow sets iam:* and Resource *."),
                binary("IAM-003", "fixture-group-iam/synthetic-key-exact-90", "PASS", "Age equal to 90 days is not greater than the threshold, so the key passes."),
            ],
        ),
        case(
            "EXP-IAM-F",
            "A Deny star does not create an indicator, and an active key is one second over 90 days",
            named(
                user(
                    "fixture-deny-star",
                    policies=[
                        policy_doc(
                            "deny-and-read",
                            [
                                {"Effect": "Deny", "Action": "*", "Resource": "*"},
                                allow("s3:GetObject", "arn:aws:s3:::synthetic-bucket/object"),
                            ],
                        )
                    ],
                    access_keys=[key("synthetic-key-over-90", "Active", just_over_90)],
                )
            ),
            [
                binary("IAM-001", "fixture-deny-star", "PASS", "Console access and one MFA device are present."),
                binary("IAM-002", "fixture-deny-star", "PASS", "Deny statements are ignored, and the remaining allow is restricted."),
                binary("IAM-003", "fixture-deny-star/synthetic-key-over-90", "FAIL", "The active key is 90 days plus one second, which is greater than the threshold."),
            ],
        ),
        case(
            "EXP-IAM-G",
            "An attached document contains iam star among other actions, with one recent and one old active key",
            named(
                user(
                    "fixture-attached-star",
                    policies=[
                        policy_doc(
                            "synthetic-broad",
                            [allow(["iam:*", "s3:GetObject"], "*")],
                            source="user_managed",
                            arn="arn:aws:iam::aws:policy/synthetic-broad",
                        )
                    ],
                    access_keys=[
                        key("synthetic-key-recent", "Active", recent),
                        key("synthetic-key-old", "Active", old),
                    ],
                )
            ),
            [
                binary("IAM-001", "fixture-attached-star", "PASS", "Console access and one MFA device are present."),
                binary("IAM-002", "fixture-attached-star", "FAIL", "The attached document allows iam:* on Resource *."),
                binary("IAM-003", "fixture-attached-star/synthetic-key-recent", "PASS", "This active key is 30 days old."),
                binary("IAM-003", "fixture-attached-star/synthetic-key-old", "FAIL", "This active key is older than 90 days. The recent key does not clear it."),
            ],
        ),
        case(
            "EXP-IAM-H",
            "Console, policy and access-key fields were not collected",
            named(user("fixture-missing", console_access=None, mfa_devices=None, access_keys=None, policies=None)),
            [
                excluded("IAM-001", "fixture-missing", "UNKNOWN", "Console access was not collected."),
                excluded("IAM-002", "fixture-missing", "UNKNOWN", "Policy configuration was not collected."),
                excluded("IAM-003", "fixture-missing", "UNKNOWN", "Access-key metadata was not collected."),
            ],
        ),
        case(
            "EXP-IAM-I",
            "GetLoginProfile, policy collection and ListAccessKeys each return AccessDenied",
            named(
                user(
                    "fixture-field-denied",
                    console_access=None,
                    console_error=denied("GetLoginProfile"),
                    mfa_devices=None,
                    policies=[],
                    policies_error=denied("ListAttachedUserPolicies"),
                    access_keys=None,
                    access_keys_error=denied("ListAccessKeys"),
                )
            ),
            [
                excluded("IAM-001", "fixture-field-denied", "ERROR", "AccessDenied on GetLoginProfile is an error, not absence of a login profile."),
                excluded("IAM-002", "fixture-field-denied", "ERROR", "A failed policy read with no confirmed indicator is an error, not a pass."),
                excluded("IAM-003", "fixture-field-denied", "ERROR", "A failed key list is an error, not a user with no keys."),
            ],
        ),
        case(
            "EXP-IAM-J",
            "GetUser returns AccessDenied for the named user",
            named(user("fixture-identity-denied", identity_error=denied("GetUser"), policies=None)),
            [
                excluded("IAM-001", "fixture-identity-denied", "ERROR", "An identity read failure blocks the user assessment."),
                excluded("IAM-002", "fixture-identity-denied", "ERROR", "An identity read failure blocks the user assessment."),
                excluded("IAM-003", "fixture-identity-denied", "ERROR", "An identity read failure blocks the user assessment."),
            ],
        ),
        case(
            "EXP-IAM-K",
            "The IAM section collection fails with AccessDenied before any user is returned",
            named(None, errors=[denied("GetUser")]),
            [
                excluded("IAM-001", "authorised-scope", "ERROR", "A section API failure is not a compliant account."),
                excluded("IAM-002", "authorised-scope", "ERROR", "A section API failure is not a compliant account."),
                excluded("IAM-003", "authorised-scope", "ERROR", "A section API failure is not a compliant account."),
            ],
        ),
        case(
            "EXP-IAM-L",
            "An uninterpretable inline document, with an active key exactly at a 30-day configured threshold",
            named(
                user(
                    "fixture-unreadable",
                    policies=[
                        {
                            "policy_name": "broken",
                            "policy_arn": None,
                            "source": "user_inline",
                            "group_name": None,
                            "document": "not-a-document",
                            "document_error": None,
                        }
                    ],
                    access_keys=[key("synthetic-key-exact-30", "Active", exact_30)],
                )
            ),
            [
                binary("IAM-001", "fixture-unreadable", "PASS", "Console access and one MFA device are present."),
                excluded("IAM-002", "fixture-unreadable", "UNKNOWN", "A document that is not a policy object cannot be interpreted, and no admin indicator was confirmed."),
                binary("IAM-003", "fixture-unreadable/synthetic-key-exact-30", "PASS", "At a configured 30-day threshold, an age of exactly 30 days passes."),
            ],
            threshold=30.0,
        ),
        case(
            "EXP-IAM-M",
            "s3 star on resource star is outside IAM-002, with no console profile and no keys",
            named(
                user(
                    "fixture-s3-star",
                    console_access=False,
                    mfa_devices=[],
                    policies=[policy_doc("s3-admin", [allow("s3:*", "*")])],
                )
            ),
            [
                excluded("IAM-001", "fixture-s3-star", "NOT_APPLICABLE", "No login profile."),
                binary("IAM-002", "fixture-s3-star", "PASS", "s3:* is outside this rule. Only Action *, iam:* and AdministratorAccess are indicators."),
                excluded("IAM-003", "fixture-s3-star", "NOT_APPLICABLE", "The user has no access keys."),
            ],
        ),
        case(
            "EXP-IAM-N",
            "NotAction is ignored, console access has no MFA, and the only key is inactive",
            named(
                user(
                    "fixture-notaction",
                    mfa_devices=[],
                    policies=[
                        policy_doc(
                            "not-action",
                            [{"Effect": "Allow", "NotAction": "iam:CreateUser", "Resource": "*"}],
                        )
                    ],
                    access_keys=[key("synthetic-key-inactive", "Inactive", old)],
                )
            ),
            [
                binary("IAM-001", "fixture-notaction", "FAIL", "Console access is present and no MFA device is listed."),
                binary("IAM-002", "fixture-notaction", "PASS", "NotAction is outside IAM-002, so this allow is not an indicator."),
                excluded("IAM-003", "fixture-notaction/synthetic-key-inactive", "NOT_APPLICABLE", "The only key is inactive."),
            ],
        ),
        case(
            "EXP-IAM-O",
            "IAM collection was not authorised",
            {
                "scope_mode": "none",
                "account_level_complete": False,
                "resources": [],
                "errors": [],
                "scope_description": "IAM collection was not authorised.",
            },
            [
                excluded("IAM-001", "authorised-scope", "UNKNOWN", "An unauthorised service is not a compliant result."),
                excluded("IAM-002", "authorised-scope", "UNKNOWN", "An unauthorised service is not a compliant result."),
                excluded("IAM-003", "authorised-scope", "UNKNOWN", "An unauthorised service is not a compliant result."),
            ],
        ),
        case(
            "EXP-IAM-P",
            "The named scope contains no user",
            named(None),
            [
                excluded("IAM-001", "authorised-scope", "NOT_APPLICABLE", "An empty named scope is not an assessed user and is not a pass."),
                excluded("IAM-002", "authorised-scope", "NOT_APPLICABLE", "An empty named scope is not an assessed user and is not a pass."),
                excluded("IAM-003", "authorised-scope", "NOT_APPLICABLE", "An empty named scope is not an assessed user and is not a pass."),
            ],
        ),
        case(
            "EXP-IAM-Q",
            "Configured threshold of 30 days, with an active key one second older than 30 days",
            named(
                user(
                    "fixture-threshold-30",
                    access_keys=[key("synthetic-key-over-30", "Active", just_over_30)],
                )
            ),
            [
                binary("IAM-001", "fixture-threshold-30", "PASS", "Console access and one MFA device are present."),
                binary("IAM-002", "fixture-threshold-30", "PASS", "The only allow is restricted."),
                binary("IAM-003", "fixture-threshold-30/synthetic-key-over-30", "FAIL", "The configured threshold is 30 days and the key is 30 days plus one second."),
            ],
            threshold=30.0,
        ),
        case(
            "EXP-IAM-R",
            "MFA configuration was not collected for a console user, and an active key has no create date",
            named(
                user(
                    "fixture-partial",
                    mfa_devices=None,
                    access_keys=[key("synthetic-key-undated", "Active", None)],
                )
            ),
            [
                excluded("IAM-001", "fixture-partial", "UNKNOWN", "Console access is present, but the MFA list was not collected."),
                binary("IAM-002", "fixture-partial", "PASS", "The only allow is restricted."),
                excluded("IAM-003", "fixture-partial/synthetic-key-undated", "UNKNOWN", "An active key without CreateDate cannot be aged."),
            ],
        ),
        case(
            "EXP-IAM-S",
            "ListMFADevices returns AccessDenied after a login profile was confirmed",
            named(user("fixture-mfa-denied", mfa_devices=None, mfa_error=denied("ListMFADevices"), access_keys=[key("synthetic-key-recent", "Active", recent)])),
            [
                excluded("IAM-001", "fixture-mfa-denied", "ERROR", "An MFA read failure is not a pass and is not treated as no MFA device."),
                binary("IAM-002", "fixture-mfa-denied", "PASS", "The only allow is restricted."),
                binary("IAM-003", "fixture-mfa-denied/synthetic-key-recent", "PASS", "The active key is 30 days old."),
            ],
        ),
    ]


def write_json(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def write_csv(path: Path, fieldnames: list[str], rows: list[dict[str, Any]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def publish_case_documents(cases: list[dict[str, Any]]) -> None:
    write_json(
        SPEC_PATH,
        {
            "label": "OFFLINE IAM FIXTURE SPECIFICATIONS. Synthetic configuration. Not live AWS evidence and not the machine-learning dataset.",
            "as_of": AS_OF,
            "default_access_key_max_age_days": 90,
            "cases": [
                {
                    "case_id": item["case_id"],
                    "title": item["title"],
                    "config": item["config"],
                    "section": item["section"],
                }
                for item in cases
            ],
        },
    )
    write_json(
        EXPECTED_PATH,
        {
            "label": "INDEPENDENT IAM GROUND TRUTH. Assigned from the written rule specifications and the published weight table. Not scanner output and not the IAM machine-learning labels.",
            "positive_class": "FAIL",
            "negative_class": "PASS",
            "score_basis": (
                "FAIL rows use the unchanged multi-service weights. "
                "IAM-001 adds permission 15, impact 30 and identity 8, total 53, High, misconfiguration cap 100. "
                "IAM-002 adds permission 30, impact 25 and identity 8, total 63, High, permission-indicator cap 74. "
                "IAM-003 adds permission 10, impact 15 and identity 8, total 33, Medium, misconfiguration cap 100. "
                "No fixture sets a production environment. PASS, UNKNOWN, ERROR and NOT_APPLICABLE are not scored."
            ),
            "separation_note": "These rows are not added to the 1,000-profile synthetic IAM machine-learning evaluation.",
            "cases": [{"case_id": item["case_id"], "title": item["title"], "expected": item["expected"]} for item in cases],
        },
    )


def evaluate_case(item: dict[str, Any]) -> list[dict[str, Any]]:
    from datetime import datetime

    from src.aws_security.iam_checks import evaluate_iam
    from src.aws_security.risk_prioritisation import apply_severity
    from src.aws_security.schemas import EvaluationConfig

    raw = dict(item["config"])
    raw["as_of"] = datetime.fromisoformat(raw["as_of"])
    config = EvaluationConfig(**raw)
    ranked = apply_severity(evaluate_iam(item["section"], config))
    rows = []
    for scored in ranked:
        finding = scored.finding
        rows.append(
            {
                "case_id": item["case_id"],
                "rule_id": finding.rule_id,
                "resource_id": finding.resource_identifier,
                "assessment_status": finding.assessment_status,
                "finding_class": finding.finding_class,
                "exposure": finding.exposure_indicator,
                "priority_score": scored.score,
                "priority_band": scored.band,
                "priority_cap_applied": scored.cap_applied or "",
                "components": dict(scored.components),
            }
        )
    return rows


def measure_case(item: dict[str, Any]) -> dict[str, Any]:
    from datetime import datetime

    from src.aws_security.iam_checks import evaluate_iam
    from src.aws_security.risk_prioritisation import apply_severity
    from src.aws_security.schemas import EvaluationConfig

    raw = dict(item["config"])
    raw["as_of"] = datetime.fromisoformat(raw["as_of"])
    config = EvaluationConfig(**raw)
    for _ in range(WARMUP_ITERATIONS):
        apply_severity(evaluate_iam(item["section"], config))
    samples = []
    for _ in range(MEASURED_ITERATIONS):
        started = time.perf_counter()
        findings = evaluate_iam(item["section"], config)
        evaluation_done = time.perf_counter()
        apply_severity(findings)
        finished = time.perf_counter()
        samples.append(
            {
                "rule_evaluation_ms": round((evaluation_done - started) * 1000, 3),
                "risk_scoring_ms": round((finished - evaluation_done) * 1000, 3),
                "end_to_end_local_ms": round((finished - started) * 1000, 3),
            }
        )
    values = [sample["end_to_end_local_ms"] for sample in samples]
    return {
        "case_id": item["case_id"],
        "warmup_iterations": WARMUP_ITERATIONS,
        "measured_iterations": MEASURED_ITERATIONS,
        "samples": samples,
        "mean_ms": statistics.fmean(values),
        "median_ms": statistics.median(values),
        "minimum_ms": min(values),
        "maximum_ms": max(values),
        "range_ms": max(values) - min(values),
        "sample_sd_ms": statistics.stdev(values),
        "timer_note": (
            f"{WARMUP_ITERATIONS} untimed warm-up iterations are excluded. "
            f"{MEASURED_ITERATIONS} measured iterations follow. "
            "File writing and AWS calls are outside the samples. There were no AWS calls."
        ),
    }


def classify(expected_status: str, actual_status: str, metrics: str) -> dict[str, str]:
    non_binary = {"UNKNOWN", "ERROR", "NOT_APPLICABLE"}
    if expected_status in non_binary or actual_status in non_binary or metrics != "binary":
        status = actual_status if actual_status in non_binary else expected_status
        reason = f"{status or 'missing'} is excluded from the binary confusion matrix"
        return {"classification": "", "metrics_inclusion": "excluded", "exclusion_reason": reason}
    if expected_status == "FAIL" and actual_status == "FAIL":
        label = "TP"
    elif expected_status == "PASS" and actual_status == "PASS":
        label = "TN"
    elif expected_status == "PASS" and actual_status == "FAIL":
        label = "FP"
    elif expected_status == "FAIL" and actual_status == "PASS":
        label = "FN"
    else:
        return {"classification": "", "metrics_inclusion": "excluded", "exclusion_reason": f"{actual_status or 'missing'} is excluded from the binary confusion matrix"}
    return {"classification": label, "metrics_inclusion": "binary", "exclusion_reason": ""}


def ratio(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return numerator / denominator


def binary_metrics(rows: list[dict[str, str]]) -> dict[str, Any]:
    counts = {label: sum(row["classification"] == label for row in rows) for label in ("TP", "TN", "FP", "FN")}
    used = sum(counts.values())
    precision = ratio(counts["TP"], counts["TP"] + counts["FP"])
    recall = ratio(counts["TP"], counts["TP"] + counts["FN"])
    f1 = None if precision is None or recall is None or precision + recall == 0 else (2 * precision * recall / (precision + recall))
    return {
        "positive_class": "FAIL",
        "negative_class": "PASS",
        "true_positives": counts["TP"],
        "true_negatives": counts["TN"],
        "false_positives": counts["FP"],
        "false_negatives": counts["FN"],
        "assessments_in_metrics": used,
        "accuracy": ratio(counts["TP"] + counts["TN"], used),
        "precision": precision,
        "recall": recall,
        "f1_score": f1,
        "specificity": ratio(counts["TN"], counts["TN"] + counts["FP"]),
        "false_positive_rate": ratio(counts["FP"], counts["FP"] + counts["TN"]),
        "false_negative_rate": ratio(counts["FN"], counts["FN"] + counts["TP"]),
    }


def rate_text(value: float | None, numerator: int, denominator: int) -> str:
    if value is None or denominator == 0:
        return "undefined"
    return f"{value:.3f} ({numerator}/{denominator})"


def refuse_live_execution() -> None:
    """Stop before any AWS client is constructed.

    This preparation does not contain a live client path. A later operator
    approval would still have to add that path. Editing the scope flags does
    not create a client.
    """
    scope = json.loads(SCOPE_PATH.read_text(encoding="utf-8"))
    if scope.get("operator_approved") is not False or scope.get("live_execution_authorised") is not False:
        raise RuntimeError("IAM live approval flags must stay false.")
    raise RuntimeError("Live IAM execution is not authorised. No AWS client was constructed.")


def main() -> None:
    scope = {
        "region": "eu-west-2",
        "scanner_user": "dissertation-scanner",
        "operator_approved": False,
        "live_execution_authorised": False,
        "authorised_live_identity": "dissertation-scanner",
        "offline_only_rules_for_cells_that_require_new_resources": ["IAM-001", "IAM-002", "IAM-003"],
        "notes": (
            "This file does not authorise a live IAM read. Approval flags stay false. "
            "The only identity that may be read later is the existing dissertation-scanner user. "
            "No login profile, MFA device, access key, or policy may be created or changed for the experiment. "
            "FAIL and boundary cells that are not already present on that user stay offline. "
            "The machine-learning dataset is not an input."
        ),
    }
    write_json(SCOPE_PATH, scope)
    if scope["operator_approved"] is not False or scope["live_execution_authorised"] is not False:
        raise RuntimeError("The IAM scope is not closed.")
    pre_matched, pre_rows = check_manifest(PRE_EXPERIMENT, 18)
    approved_matched, approved_rows = check_manifest(APPROVED, 5)
    combined_matched, combined_rows = check_manifest(COMBINED, 43)
    cases = build_cases()
    publish_case_documents(cases)
    comparisons = []
    actual_rows = []
    timing_rows = []
    for item in cases:
        actual = evaluate_case(item)
        actual_index = {(row["rule_id"], row["resource_id"]): row for row in actual}
        expected_index = {(row["rule_id"], row["resource_id"]): row for row in item["expected"]}
        if set(actual_index) != set(expected_index):
            raise RuntimeError(f"{item['case_id']} resource set mismatch: {sorted(actual_index)} vs {sorted(expected_index)}")
        for expected in item["expected"]:
            found = actual_index[(expected["rule_id"], expected["resource_id"])]
            if found["assessment_status"] != expected["status"]:
                raise RuntimeError(
                    f"{item['case_id']} {expected['rule_id']} {expected['resource_id']} "
                    f"expected {expected['status']} and the detector returned {found['assessment_status']}"
                )
            if expected["priority_score"] is not None and (
                found["priority_score"] != expected["priority_score"] or found["priority_band"] != expected["priority_band"]
            ):
                raise RuntimeError(f"{item['case_id']} {expected['rule_id']} score mismatch: {found['priority_score']} {found['priority_band']}")
            label = classify(expected["status"], found["assessment_status"], expected["metrics"])
            comparisons.append(
                {
                    "case_id": item["case_id"],
                    "rule_id": expected["rule_id"],
                    "resource_id": expected["resource_id"],
                    "expected_status": expected["status"],
                    "actual_status": found["assessment_status"],
                    "classification": label["classification"],
                    "metrics_inclusion": label["metrics_inclusion"],
                    "exclusion_reason": label["exclusion_reason"],
                }
            )
        destination = FIXTURES / item["case_id"]
        destination.mkdir(parents=True, exist_ok=True)
        measured = measure_case(item)
        write_json(destination / "actual_outcomes.json", {"evidence_label": EVIDENCE_LABEL, "outcomes": actual})
        write_json(
            destination / "timing_samples.json",
            {
                "warmup_iterations": measured["warmup_iterations"],
                "measured_iterations": measured["measured_iterations"],
                "samples": measured["samples"],
                "timer_note": measured["timer_note"],
            },
        )
        timing_rows.append(
            {
                "case_id": item["case_id"],
                "warmup_iterations": WARMUP_ITERATIONS,
                "measured_iterations": MEASURED_ITERATIONS,
                "mean_ms": f"{measured['mean_ms']:.3f}",
                "median_ms": f"{measured['median_ms']:.3f}",
                "minimum_ms": f"{measured['minimum_ms']:.3f}",
                "maximum_ms": f"{measured['maximum_ms']:.3f}",
                "range_ms": f"{measured['range_ms']:.3f}",
                "sample_sd_ms": f"{measured['sample_sd_ms']:.3f}",
            }
        )
        actual_rows.extend(actual)
    included = [row for row in comparisons if row["metrics_inclusion"] == "binary"]
    metrics = binary_metrics(included)
    by_rule = []
    for rule_id in ("IAM-001", "IAM-002", "IAM-003"):
        subset = [row for row in included if row["rule_id"] == rule_id]
        rule_metrics = binary_metrics(subset)
        by_rule.append(
            {
                "rule_id": rule_id,
                "true_positives": rule_metrics["true_positives"],
                "true_negatives": rule_metrics["true_negatives"],
                "false_positives": rule_metrics["false_positives"],
                "false_negatives": rule_metrics["false_negatives"],
                "precision": rate_text(rule_metrics["precision"], rule_metrics["true_positives"], rule_metrics["true_positives"] + rule_metrics["false_positives"]),
                "recall": rate_text(rule_metrics["recall"], rule_metrics["true_positives"], rule_metrics["true_positives"] + rule_metrics["false_negatives"]),
                "specificity": rate_text(rule_metrics["specificity"], rule_metrics["true_negatives"], rule_metrics["true_negatives"] + rule_metrics["false_positives"]),
                "false_positive_rate": rate_text(rule_metrics["false_positive_rate"], rule_metrics["false_positives"], rule_metrics["false_positives"] + rule_metrics["true_negatives"]),
                "false_negative_rate": rate_text(rule_metrics["false_negative_rate"], rule_metrics["false_negatives"], rule_metrics["false_negatives"] + rule_metrics["true_positives"]),
                "f1_score": "undefined" if rule_metrics["f1_score"] is None else f"{rule_metrics['f1_score']:.3f}",
            }
        )
    write_csv(
        OUT / "iam_expected_vs_actual.csv",
        ["case_id", "rule_id", "resource_id", "expected_status", "actual_status", "classification", "metrics_inclusion", "exclusion_reason"],
        comparisons,
    )
    metric_rows = []
    for key in (
        "true_positives",
        "true_negatives",
        "false_positives",
        "false_negatives",
        "accuracy",
        "precision",
        "recall",
        "f1_score",
        "specificity",
        "false_positive_rate",
        "false_negative_rate",
    ):
        value = metrics[key]
        if key in {"true_positives", "true_negatives", "false_positives", "false_negatives"}:
            shown = str(value)
            status = "count"
        elif key == "f1_score":
            shown = "undefined" if value is None else f"{value:.3f}"
            status = "undefined" if value is None else "defined"
        else:
            numerator = {
                "accuracy": metrics["true_positives"] + metrics["true_negatives"],
                "precision": metrics["true_positives"],
                "recall": metrics["true_positives"],
                "specificity": metrics["true_negatives"],
                "false_positive_rate": metrics["false_positives"],
                "false_negative_rate": metrics["false_negatives"],
            }[key]
            denominator = {
                "accuracy": len(included),
                "precision": metrics["true_positives"] + metrics["false_positives"],
                "recall": metrics["true_positives"] + metrics["false_negatives"],
                "specificity": metrics["true_negatives"] + metrics["false_positives"],
                "false_positive_rate": metrics["false_positives"] + metrics["true_negatives"],
                "false_negative_rate": metrics["false_negatives"] + metrics["true_positives"],
            }[key]
            shown = rate_text(value, numerator, denominator)
            status = "undefined" if shown == "undefined" else "defined"
        metric_rows.append({"metric": key, "value": shown, "status": status})
    write_csv(OUT / "iam_classification_metrics.csv", ["metric", "value", "status"], metric_rows)
    write_csv(OUT / "iam_per_rule_metrics.csv", list(by_rule[0].keys()), by_rule)
    write_csv(OUT / "iam_local_processing_times.csv", list(timing_rows[0].keys()), timing_rows)
    excluded_rows = [row for row in comparisons if row["metrics_inclusion"] != "binary"]
    reasons: dict[str, int] = {}
    for row in excluded_rows:
        reasons[row["exclusion_reason"]] = reasons.get(row["exclusion_reason"], 0) + 1
    write_csv(
        OUT / "iam_assessment_coverage.csv",
        ["assessments", "binary_included", "excluded", "true_positives", "true_negatives", "false_positives", "false_negatives"],
        [
            {
                "assessments": len(comparisons),
                "binary_included": len(included),
                "excluded": len(excluded_rows),
                "true_positives": metrics["true_positives"],
                "true_negatives": metrics["true_negatives"],
                "false_positives": metrics["false_positives"],
                "false_negatives": metrics["false_negatives"],
            }
        ],
    )
    write_csv(OUT / "iam_exclusion_reasons.csv", ["exclusion_reason", "count"], [{"exclusion_reason": key, "count": value} for key, value in sorted(reasons.items())])
    risk_rows = []
    for row in actual_rows:
        if row["priority_score"] is None:
            continue
        risk_rows.append(
            {
                "case_id": row["case_id"],
                "rule_id": row["rule_id"],
                "resource_id": row["resource_id"],
                "finding_class": row["finding_class"],
                "priority_score": row["priority_score"],
                "priority_band": row["priority_band"],
                "exposure": row["exposure"],
            }
        )
    write_csv(
        OUT / "iam_risk_findings.csv",
        ["case_id", "rule_id", "resource_id", "finding_class", "priority_score", "priority_band", "exposure"],
        risk_rows,
    )
    means = [float(row["mean_ms"]) for row in timing_rows]
    f1_text = "undefined" if metrics["f1_score"] is None else f"{metrics['f1_score']:.3f}"
    report = f"""# Offline IAM rule fixture evaluation

This report describes offline fixtures for IAM-001, IAM-002 and IAM-003. It is not a live AWS accuracy figure. No AWS call was made. `operator_approved` and `live_execution_authorised` remain false.

These rows are not added to the 1,000-profile IAM machine-learning evaluation, and they are not added to the S3, VPC, EC2 or CloudTrail results. The positive class is FAIL. The negative class is PASS. UNKNOWN, ERROR and NOT_APPLICABLE stay out of the rates. An error is not counted as a pass.

The saved fixtures agree with the specifications written from the rule text and the published weight table. That agreement is specification agreement on this fixture cohort. It is not a claim about the live account and it is not a general AWS detection rate.

## Coverage

Fixtures: {len(cases)}. Assessments: {len(comparisons)}. Binary assessments: {len(included)}. Excluded assessments: {len(excluded_rows)}.

| | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| Ground truth FAIL | {metrics['true_positives']} | {metrics['false_negatives']} |
| Ground truth PASS | {metrics['false_positives']} | {metrics['true_negatives']} |

Accuracy {rate_text(metrics['accuracy'], metrics['true_positives'] + metrics['true_negatives'], len(included))}. Precision {rate_text(metrics['precision'], metrics['true_positives'], metrics['true_positives'] + metrics['false_positives'])}. Recall {rate_text(metrics['recall'], metrics['true_positives'], metrics['true_positives'] + metrics['false_negatives'])}. F1 {f1_text}. Specificity {rate_text(metrics['specificity'], metrics['true_negatives'], metrics['true_negatives'] + metrics['false_positives'])}. False-positive rate {rate_text(metrics['false_positive_rate'], metrics['false_positives'], metrics['false_positives'] + metrics['true_negatives'])}. False-negative rate {rate_text(metrics['false_negative_rate'], metrics['false_negatives'], metrics['false_negatives'] + metrics['true_positives'])}.

A denominator of zero is reported as undefined. On this cohort every overall rate has a non-zero denominator.

## Per-rule metrics

| Rule | TP | TN | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| IAM-001 | {by_rule[0]['true_positives']} | {by_rule[0]['true_negatives']} | {by_rule[0]['false_positives']} | {by_rule[0]['false_negatives']} | {by_rule[0]['precision']} | {by_rule[0]['recall']} | {by_rule[0]['f1_score']} |
| IAM-002 | {by_rule[1]['true_positives']} | {by_rule[1]['true_negatives']} | {by_rule[1]['false_positives']} | {by_rule[1]['false_negatives']} | {by_rule[1]['precision']} | {by_rule[1]['recall']} | {by_rule[1]['f1_score']} |
| IAM-003 | {by_rule[2]['true_positives']} | {by_rule[2]['true_negatives']} | {by_rule[2]['false_positives']} | {by_rule[2]['false_negatives']} | {by_rule[2]['precision']} | {by_rule[2]['recall']} | {by_rule[2]['f1_score']} |

## Risk prioritisation

Scored rows are FAIL findings only. IAM-001 scores 53 High from permission 15, impact 30 and identity 8. IAM-002 scores 63 High from permission 30, impact 25 and identity 8. The permission-indicator cap of 74 does not bind. IAM-003 scores 33 Medium from permission 10, impact 15 and identity 8. No fixture sets a production environment, so the production component of 5 is absent. PASS, UNKNOWN, ERROR and NOT_APPLICABLE rows are not scored. These scores use the multi-service heuristic. They are not the notebook IAM risk engine and they are not an externally validated severity scale.

## Local processing time

Each case discarded {WARMUP_ITERATIONS} warm-up iterations and then recorded {MEASURED_ITERATIONS} iterations. The sample standard deviation uses the n−1 divisor. It describes local Python time. It is not AWS API latency. Recorded case-mean local times range from {min(means):.3f} ms to {max(means):.3f} ms.

## Integrity checked before generation

Pre-experiment manifest {pre_matched} of {pre_rows}. Approved interface manifest {approved_matched} of {approved_rows}. Combined evaluation manifest {combined_matched} of {combined_rows}.
"""
    (OUT / "IAM_OFFLINE_EVALUATION.md").write_text(report, encoding="utf-8")
    manifest_rows = []
    for path in sorted(OUT.rglob("*")):
        if not path.is_file() or path.name == "iam_research_integrity_manifest.csv":
            continue
        data = path.read_bytes()
        manifest_rows.append(
            {
                "relative_path": path.relative_to(ROOT).as_posix(),
                "sha256": hashlib.sha256(data).hexdigest(),
                "bytes": str(len(data)),
            }
        )
    write_csv(OUT / "iam_research_integrity_manifest.csv", ["relative_path", "sha256", "bytes"], manifest_rows)
    print(
        json.dumps(
            {
                "fixtures": len(cases),
                "assessments": len(comparisons),
                "binary": len(included),
                "excluded": len(excluded_rows),
                "tp": metrics["true_positives"],
                "tn": metrics["true_negatives"],
                "fp": metrics["false_positives"],
                "fn": metrics["false_negatives"],
                "pre_experiment": [pre_matched, pre_rows],
                "approved": [approved_matched, approved_rows],
                "combined": [combined_matched, combined_rows],
            }
        )
    )


if __name__ == "__main__":
    main()
