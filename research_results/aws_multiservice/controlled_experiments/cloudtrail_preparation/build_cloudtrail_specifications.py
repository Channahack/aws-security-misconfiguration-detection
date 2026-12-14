"""Write the independent CloudTrail fixture specification and expected outcomes.

Expected statuses in this file were assigned from the written CT-001, CT-002
and CT-003 detection logic. This script does not call the detector.
"""

from __future__ import annotations

import json
from pathlib import Path

OUT = Path(__file__).resolve().parent

FAIL = "FAIL"
PASS = "PASS"
UNKNOWN = "UNKNOWN"
ERROR = "ERROR"
NA = "NOT_APPLICABLE"


def trail(
    name: str,
    *,
    home: str = "eu-west-2",
    multi: bool | None = True,
    validation: bool | None = True,
    logging: bool | None = True,
    status_error: dict | None = None,
    identity_error: dict | None = None,
    status_skipped: str | None = None,
) -> dict:
    return {
        "name": name,
        "home_region": home,
        "is_multi_region": multi,
        "log_file_validation_enabled": validation,
        "is_logging": logging,
        "status_error": status_error,
        "identity_error": identity_error,
        "status_skipped": status_skipped,
    }


def case(case_id: str, title: str, mode: str, complete: bool, trails: list[dict], errors: list[dict] | None = None, description: str = "") -> dict:
    return {
        "case_id": case_id,
        "title": title,
        "section_mode": mode,
        "account_level_complete": complete,
        "section_errors": errors or [],
        "trails": trails,
        "scope_description": description,
    }


def row(rule_id: str, resource_id: str, status: str, finding_class: str, score: int | None, band: str, metrics: str, rationale: str) -> dict:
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


def binary_fail(rule_id: str, resource_id: str, score: int, band: str, rationale: str) -> dict:
    return row(rule_id, resource_id, FAIL, "control_gap", score, band, "binary", rationale)


def binary_pass(rule_id: str, resource_id: str, rationale: str) -> dict:
    return row(rule_id, resource_id, PASS, "none", None, "not_scored", "binary", rationale)


def excluded(rule_id: str, resource_id: str, status: str, rationale: str) -> dict:
    return row(rule_id, resource_id, status, "none", None, "not_scored", "excluded", rationale)


ACCESS_DENIED = {"code": "AccessDeniedException", "class": "access_denied", "operation": "describe_trails", "message": "Access denied.", "resource": None}
STATUS_DENIED = {"code": "AccessDeniedException", "class": "access_denied", "operation": "get_trail_status", "message": "Access denied.", "resource": "status-denied"}
API_ERROR = {"code": "InternalError", "class": "api_error", "operation": "get_trail_status", "message": "Service error.", "resource": "status-failed"}
ODD_ERROR = {"code": "MalformedResponse", "class": "unclassified", "operation": "get_trail_status", "message": "The status class is not an API failure class.", "resource": "odd-status"}
IDENTITY_DENIED = {"code": "AccessDeniedException", "class": "access_denied", "operation": "get_trail", "message": "Access denied.", "resource": "denied-trail"}

CASES = [
    case("EXP-CT-A", "No configured trails and a complete account list", "account", True, [], description="Account list completed and returned no trails."),
    case("EXP-CT-B", "No trails returned and the account list is incomplete", "account", False, [], description="An empty incomplete list is not evidence of absence."),
    case("EXP-CT-C", "Single-region trail with logging and validation enabled", "account", True, [trail("london-single", multi=False)]),
    case("EXP-CT-D", "Multi-region trail with logging and validation enabled", "account", True, [trail("london-multi")]),
    case("EXP-CT-E", "Multi-region trail with logging disabled and validation enabled", "account", True, [trail("london-stopped", logging=False)]),
    case("EXP-CT-F", "Multi-region logging trail with validation disabled", "account", True, [trail("london-unvalidated", validation=False)]),
    case("EXP-CT-G", "Multi-region logging trail with validation not returned", "account", True, [trail("london-unknown-validation", validation=None)]),
    case(
        "EXP-CT-H",
        "Multiple trails with mixed logging states",
        "account",
        True,
        [trail("alpha"), trail("beta", multi=False, logging=False)],
    ),
    case(
        "EXP-CT-I",
        "Multiple trails with mixed validation states",
        "account",
        True,
        [trail("alpha"), trail("beta", validation=False)],
    ),
    case(
        "EXP-CT-J",
        "Cross-region trail whose logging status is not read",
        "account",
        True,
        [trail("foreign-multi", home="us-east-1", logging=None, status_skipped="home_region_outside_authorised_regions")],
    ),
    case(
        "EXP-CT-J2",
        "Unread cross-region trail beside a local single-region logging trail",
        "account",
        True,
        [
            trail("foreign-multi", home="us-east-1", logging=None, status_skipped="home_region_outside_authorised_regions"),
            trail("london-single", multi=False),
        ],
    ),
    case("EXP-CT-K", "DescribeTrails returns AccessDenied", "account", False, [], errors=[ACCESS_DENIED], description="The account list failed."),
    case("EXP-CT-L", "GetTrailStatus returns AccessDenied", "account", True, [trail("status-denied", logging=None, validation=False, status_error=STATUS_DENIED)]),
    case("EXP-CT-M", "GetTrailStatus returns an API error", "account", True, [trail("status-failed", logging=None, status_error=API_ERROR)]),
    case("EXP-CT-N", "Trail configuration fields were not returned", "account", True, [trail("incomplete-fields", multi=None, validation=None, logging=None)]),
    case("EXP-CT-O", "Combined logging, region and validation gaps", "account", True, [trail("combined", multi=False, validation=False, logging=False)]),
    case("EXP-CT-P", "Named scope with no trails", "named", False, [], description="A named subset cannot prove account absence."),
    case("EXP-CT-Q", "Named trail identity call returns AccessDenied", "account", True, [trail("denied-trail", logging=None, validation=None, multi=None, identity_error=IDENTITY_DENIED)]),
    case("EXP-CT-R", "CloudTrail collection was not authorised", "none", False, []),
    case("EXP-CT-S", "Named subset that contains one logging multi-region trail", "named", False, [trail("partial-multi")]),
    case("EXP-CT-T", "Status error whose class is not an API failure", "account", True, [trail("odd-status", logging=None, status_error=ODD_ERROR)]),
]

EXPECTED = {
    "EXP-CT-A": [
        binary_fail("CT-001", "account", 31, "Medium", "A complete empty account list is absence of a configured trail, not absence of event history."),
        binary_fail("CT-002", "account", 21, "Low", "A complete list with no logging multi-region trail fails coverage when every status was readable."),
        excluded("CT-003", "account", NA, "Validation does not apply when a complete list contains no trail."),
    ],
    "EXP-CT-B": [
        excluded("CT-001", "authorised-scope", UNKNOWN, "An incomplete empty list is not a confirmed absence and is not a pass."),
        excluded("CT-002", "authorised-scope", UNKNOWN, "A partial list cannot prove that multi-region coverage is absent."),
        excluded("CT-003", "authorised-scope", UNKNOWN, "Validation is not assessed as passing or failing when the trail list is incomplete and empty."),
    ],
    "EXP-CT-C": [
        binary_pass("CT-001", "london-single", "IsLogging true is a pass for the logging rule."),
        binary_fail("CT-002", "account", 21, "Low", "A single-region logging trail does not satisfy multi-region coverage."),
        binary_pass("CT-003", "london-single", "LogFileValidationEnabled true is a pass for the validation rule."),
    ],
    "EXP-CT-D": [
        binary_pass("CT-001", "london-multi", "IsLogging true is a pass for the logging rule."),
        binary_pass("CT-002", "account", "One collected trail is multi-region and logging."),
        binary_pass("CT-003", "london-multi", "LogFileValidationEnabled true is a pass for the validation rule."),
    ],
    "EXP-CT-E": [
        binary_fail("CT-001", "london-stopped", 31, "Medium", "IsLogging false fails the logging rule for that trail."),
        binary_fail("CT-002", "account", 21, "Low", "A multi-region trail that is not logging does not supply coverage."),
        binary_pass("CT-003", "london-stopped", "Validation can pass while logging is off. Logging remains CT-001."),
    ],
    "EXP-CT-F": [
        binary_pass("CT-001", "london-unvalidated", "IsLogging true is a pass for the logging rule."),
        binary_pass("CT-002", "account", "The trail is multi-region and logging."),
        binary_fail("CT-003", "london-unvalidated", 18, "Low", "LogFileValidationEnabled false fails the validation rule."),
    ],
    "EXP-CT-G": [
        binary_pass("CT-001", "london-unknown-validation", "IsLogging true is a pass for the logging rule."),
        binary_pass("CT-002", "account", "The trail is multi-region and logging."),
        excluded("CT-003", "london-unknown-validation", UNKNOWN, "A missing validation field is unknown, not a pass and not a fail."),
    ],
    "EXP-CT-H": [
        binary_pass("CT-001", "alpha", "The first trail is logging."),
        binary_pass("CT-003", "alpha", "The first trail has validation enabled."),
        binary_fail("CT-001", "beta", 31, "Medium", "The second trail reports IsLogging false."),
        binary_pass("CT-003", "beta", "The second trail has validation enabled."),
        binary_pass("CT-002", "account", "Coverage passes when any collected trail is multi-region and logging."),
    ],
    "EXP-CT-I": [
        binary_pass("CT-001", "alpha", "The first trail is logging."),
        binary_pass("CT-003", "alpha", "The first trail has validation enabled."),
        binary_pass("CT-001", "beta", "The second trail is logging."),
        binary_fail("CT-003", "beta", 18, "Low", "The second trail has validation disabled."),
        binary_pass("CT-002", "account", "Both trails are multi-region and logging."),
    ],
    "EXP-CT-J": [
        excluded("CT-001", "foreign-multi", UNKNOWN, "Logging status was not read because the home region is outside eu-west-2. That is not a pass."),
        binary_pass("CT-003", "foreign-multi", "Validation was present on the DescribeTrails record and does not require GetTrailStatus."),
        excluded("CT-002", "account", UNKNOWN, "An unread logging status leaves coverage unresolved. The gap is not confirmed and not passed."),
    ],
    "EXP-CT-J2": [
        excluded("CT-001", "foreign-multi", UNKNOWN, "The foreign trail status was not read."),
        binary_pass("CT-003", "foreign-multi", "Validation was present on the foreign trail record."),
        binary_pass("CT-001", "london-single", "The local trail is logging."),
        binary_pass("CT-003", "london-single", "The local trail has validation enabled."),
        excluded("CT-002", "account", UNKNOWN, "The local trail is single-region. The foreign status is unread, so absence of coverage is not confirmed."),
    ],
    "EXP-CT-K": [
        excluded("CT-001", "authorised-scope", ERROR, "AccessDenied on the account list is an error, not a pass and not evidence of absence."),
        excluded("CT-002", "authorised-scope", ERROR, "Coverage is not assessed after the account list fails."),
        excluded("CT-003", "authorised-scope", ERROR, "Validation is not assessed after the account list fails."),
    ],
    "EXP-CT-L": [
        excluded("CT-001", "status-denied", ERROR, "AccessDenied on GetTrailStatus is an error for the logging rule."),
        binary_fail("CT-003", "status-denied", 18, "Low", "Validation was collected as false and does not depend on the status call."),
        excluded("CT-002", "account", UNKNOWN, "A failed status leaves coverage unresolved."),
    ],
    "EXP-CT-M": [
        excluded("CT-001", "status-failed", ERROR, "An API error on GetTrailStatus is an error for the logging rule."),
        binary_pass("CT-003", "status-failed", "Validation was collected as true."),
        excluded("CT-002", "account", UNKNOWN, "A failed status leaves coverage unresolved."),
    ],
    "EXP-CT-N": [
        excluded("CT-001", "incomplete-fields", UNKNOWN, "A missing IsLogging value is unknown, not a pass."),
        excluded("CT-003", "incomplete-fields", UNKNOWN, "A missing validation value is unknown, not a pass."),
        excluded("CT-002", "account", UNKNOWN, "Missing multi-region and logging fields leave coverage unresolved."),
    ],
    "EXP-CT-O": [
        binary_fail("CT-001", "combined", 31, "Medium", "Logging is disabled."),
        binary_fail("CT-002", "account", 21, "Low", "The only trail is single-region and not logging."),
        binary_fail("CT-003", "combined", 18, "Low", "Validation is disabled."),
    ],
    "EXP-CT-P": [
        excluded("CT-001", "authorised-scope", UNKNOWN, "A named empty scope is not account absence."),
        excluded("CT-002", "authorised-scope", UNKNOWN, "A named empty scope cannot prove missing coverage."),
        excluded("CT-003", "authorised-scope", UNKNOWN, "A named empty scope is not a complete absence, so validation is not marked inapplicable."),
    ],
    "EXP-CT-Q": [
        excluded("CT-001", "denied-trail", ERROR, "An identity error on the trail is an error for the logging rule."),
        excluded("CT-003", "denied-trail", ERROR, "An identity error on the trail is an error for the validation rule."),
        excluded("CT-002", "account", UNKNOWN, "An identity error leaves coverage unresolved."),
    ],
    "EXP-CT-R": [
        excluded("CT-001", "authorised-scope", UNKNOWN, "An unauthorised service is not treated as compliant."),
        excluded("CT-002", "authorised-scope", UNKNOWN, "Coverage is not assessed when collection was not authorised."),
        excluded("CT-003", "authorised-scope", UNKNOWN, "Validation is not assessed when collection was not authorised."),
    ],
    "EXP-CT-S": [
        binary_pass("CT-001", "partial-multi", "The collected trail is logging. The partial list does not turn that fact into a pass for uncollected trails."),
        binary_pass("CT-002", "account", "Seeing one logging multi-region trail is enough for a coverage pass. The partial list does not create an absence finding."),
        binary_pass("CT-003", "partial-multi", "Validation is enabled on the collected trail."),
    ],
    "EXP-CT-T": [
        excluded("CT-001", "odd-status", UNKNOWN, "A status error outside the API failure classes is unknown, not a pass."),
        binary_pass("CT-003", "odd-status", "Validation was collected as true."),
        excluded("CT-002", "account", UNKNOWN, "The unresolved status blocks a coverage fail and a coverage pass."),
    ],
}


def main() -> None:
    specifications = {
        "label": "CLOUDTRAIL FIXTURE SPECIFICATIONS. Constructed sections. Not a live AWS read.",
        "cases": CASES,
    }
    expected = {
        "label": "INDEPENDENT CLOUDTRAIL GROUND TRUTH. Assigned from the written rule specifications and the published weight table. Not scanner output.",
        "positive_class": "FAIL",
        "negative_class": "PASS",
        "repeated_observation_note": "These rows are separate offline fixtures. They are not independent AWS accounts and they are not a live CloudTrail sample.",
        "score_basis": "FAIL rows use the unchanged weights. CT-001 adds 25 and 6. CT-002 adds 15 and 6. CT-003 adds 12 and 6. The control-gap cap is 49. PASS, UNKNOWN, ERROR and NOT_APPLICABLE are not scored.",
        "cases": [{"case_id": item["case_id"], "title": item["title"], "expected": EXPECTED[item["case_id"]]} for item in CASES],
    }
    (OUT / "cloudtrail_fixture_specifications.json").write_text(json.dumps(specifications, indent=2) + "\n", encoding="utf-8")
    (OUT / "cloudtrail_expected_outcomes.json").write_text(json.dumps(expected, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"cases": len(CASES), "expected_cases": len(EXPECTED)}))


if __name__ == "__main__":
    main()
