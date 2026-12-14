"""Account-inventory collection tests. No test calls AWS."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from botocore.exceptions import ClientError

from src.aws_security.cloudtrail_checks import evaluate_cloudtrail
from src.aws_security.cloudtrail_experiment import (
    compare_case,
    execution_blockers,
    load_json,
    main,
    manual_cli_registration_problems,
    partition_case_review,
    review_blocks_generation,
    validate_registered_ground_truth,
)
from src.aws_security.collector import collect_cloudtrail
from src.aws_security.schemas import EvaluationConfig

ROOT = Path(__file__).resolve().parents[2]
CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
GROUND = CONTROLLED / "cloudtrail_preparation" / "cloudtrail_live_ground_truth.json"
SCOPE = CONTROLLED / "cloudtrail_experiment_scope.json"
ORIGINAL = ROOT / "evidence" / "CloudTrailCloudTrail" / "EXP_CT_LIVE_01_Trail_Inventory.png"
COPY = ROOT / "evidence" / "CloudTrail" / "EXP_CT_LIVE_01_Trail_Inventory.png"
LONDON = "arn:aws:cloudtrail:eu-west-2:123456789012:trail/london"
FOREIGN = "arn:aws:cloudtrail:us-east-1:123456789012:trail/foreign"
AUTHORISED = frozenset({"eu-west-2"})


def _denied(operation: str) -> ClientError:
    return ClientError({"Error": {"Code": "AccessDeniedException", "Message": "denied"}}, operation)


def _statuses(section: dict) -> dict[tuple[str, str], str]:
    findings = evaluate_cloudtrail(section, EvaluationConfig(session_region="eu-west-2"))
    return {(item.rule_id, item.resource_identifier): item.assessment_status for item in findings}


class _Pages:
    def __init__(self, pages: list[dict], *, describe=None, status=None, describe_error=None):
        self.pages = pages
        self.describe = {"trailList": []} if describe is None else describe
        self.describe_error = describe_error
        self.status = {"IsLogging": True} if status is None else status
        self.tokens: list = []
        self.status_names: list[str] = []
        self.describe_called = False

    def list_trails(self, **kwargs):
        token = kwargs.get("NextToken")
        self.tokens.append(token)
        index = 0 if token is None else int(token)
        return self.pages[index]

    def describe_trails(self, **_kwargs):
        self.describe_called = True
        if self.describe_error:
            raise self.describe_error
        return self.describe

    def get_trail_status(self, Name):
        self.status_names.append(Name)
        if isinstance(self.status, Exception):
            raise self.status
        return self.status


def test_complete_empty_account_inventory_supports_absence_and_not_event_history():
    client = _Pages([{"Trails": []}])
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    assert collected["account_level_complete"] is True
    assert collected["resources"] == []
    assert client.describe_called is True
    statuses = _statuses(collected)
    assert statuses[("CT-001", "account")] == "FAIL"
    assert statuses[("CT-002", "account")] == "FAIL"
    assert statuses[("CT-003", "account")] == "NOT_APPLICABLE"
    assert "PASS" not in statuses.values()


def test_multiple_pages_are_concatenated_and_only_then_marked_complete():
    client = _Pages(
        [
            {
                "Trails": [{"Name": "one", "TrailARN": LONDON, "HomeRegion": "eu-west-2"}],
                "NextToken": "1",
            },
            {"Trails": [{"Name": "two", "TrailARN": FOREIGN, "HomeRegion": "us-east-1"}]},
        ],
        describe={
            "trailList": [
                {
                    "Name": "one",
                    "TrailARN": LONDON,
                    "HomeRegion": "eu-west-2",
                    "IsMultiRegionTrail": False,
                    "LogFileValidationEnabled": True,
                }
            ]
        },
        status={"IsLogging": False},
    )
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    assert collected["account_level_complete"] is True
    assert collected["inventory_page_count"] == 2
    assert [item["name"] for item in collected["resources"]] == ["one", "two"]
    assert client.tokens == [None, "1"]
    assert client.status_names == ["one"]


def test_duplicate_trail_identifiers_keep_one_record():
    client = _Pages(
        [
            {"Trails": [{"Name": "one", "TrailARN": LONDON, "HomeRegion": "eu-west-2"}], "NextToken": "1"},
            {"Trails": [{"Name": "one", "TrailARN": LONDON, "HomeRegion": "eu-west-2"}]},
        ],
        describe={
            "trailList": [
                {
                    "Name": "one",
                    "TrailARN": LONDON,
                    "HomeRegion": "eu-west-2",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                }
            ]
        },
    )
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    assert collected["account_level_complete"] is True
    assert len(collected["resources"]) == 1
    assert collected["resources"][0]["trail_arn"] == LONDON


def test_pagination_failure_after_the_first_page_is_not_complete():
    class Client(_Pages):
        def list_trails(self, **kwargs):
            self.tokens.append(kwargs.get("NextToken"))
            if kwargs.get("NextToken") == "1":
                raise _denied("ListTrails")
            return {"Trails": [{"Name": "one", "TrailARN": LONDON, "HomeRegion": "eu-west-2"}], "NextToken": "1"}

    client = Client([])
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    assert collected["account_level_complete"] is False
    assert collected["resources"][0]["name"] == "one"
    assert collected["errors"][0]["class"] == "access_denied"
    assert client.describe_called is False
    assert set(_statuses(collected).values()) == {"ERROR"}


def test_repeated_pagination_token_is_not_complete():
    class Client:
        def list_trails(self, **kwargs):
            if kwargs.get("NextToken") is None:
                return {
                    "Trails": [{"Name": "one", "TrailARN": LONDON, "HomeRegion": "eu-west-2"}],
                    "NextToken": "again",
                }
            return {
                "Trails": [{"Name": "two", "TrailARN": FOREIGN, "HomeRegion": "us-east-1"}],
                "NextToken": "again",
            }

        def describe_trails(self, **_kwargs):
            raise AssertionError("DescribeTrails was called after a repeated pagination token")

    client = Client()
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    assert collected["account_level_complete"] is False
    assert collected["errors"][0]["code"] == "IncompletePagination"
    assert len(collected["resources"]) == 2
    assert "PASS" not in _statuses(collected).values()


def test_access_denied_does_not_become_an_empty_account():
    class Client:
        def list_trails(self, **_kwargs):
            raise _denied("ListTrails")

        def describe_trails(self, **_kwargs):
            raise AssertionError("DescribeTrails was used after ListTrails was denied")

    collected = collect_cloudtrail(Client(), scope_mode="account", authorised_home_regions=AUTHORISED)
    assert collected["account_level_complete"] is False
    assert collected["resources"] == []
    statuses = _statuses(collected)
    assert statuses[("CT-001", "authorised-scope")] == "ERROR"
    assert "FAIL" not in statuses.values()
    assert "PASS" not in statuses.values()


def test_malformed_list_response_is_not_complete():
    client = _Pages([{"Trails": {"Name": "not-a-list"}}])
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    assert collected["account_level_complete"] is False
    assert collected["errors"][0]["code"] == "IncompletePagination"
    assert "PASS" not in _statuses(collected).values()


def test_single_region_trail_outside_london_is_kept_with_unknown_logging():
    client = _Pages(
        [{"Trails": [{"Name": "local-only", "TrailARN": FOREIGN, "HomeRegion": "us-east-1"}]}],
        describe={"trailList": []},
    )
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    trail = collected["resources"][0]
    assert collected["account_level_complete"] is True
    assert trail["home_region"] == "us-east-1"
    assert trail["is_logging"] is None
    assert trail["is_logging"] is not False
    assert trail["status_skipped"] == "home_region_outside_authorised_regions"
    assert trail["configuration_unavailable"] is True
    assert client.status_names == []
    statuses = _statuses(collected)
    assert statuses[("CT-001", "local-only")] == "UNKNOWN"
    assert statuses[("CT-003", "local-only")] == "UNKNOWN"
    assert statuses[("CT-002", "account")] == "UNKNOWN"
    assert "FAIL" not in statuses.values()


def test_unavailable_cross_region_logging_is_not_disabled_logging():
    client = _Pages(
        [{"Trails": [{"Name": "shadowed", "TrailARN": FOREIGN, "HomeRegion": "us-east-1"}]}],
        describe={
            "trailList": [
                {
                    "Name": "shadowed",
                    "TrailARN": FOREIGN,
                    "HomeRegion": "us-east-1",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": False,
                }
            ]
        },
    )
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    trail = collected["resources"][0]
    assert trail["is_multi_region"] is True
    assert trail["log_file_validation_enabled"] is False
    assert trail["is_logging"] is None
    assert trail["status_skipped"] == "home_region_outside_authorised_regions"
    statuses = _statuses(collected)
    assert statuses[("CT-001", "shadowed")] == "UNKNOWN"
    assert statuses[("CT-003", "shadowed")] == "FAIL"
    assert statuses[("CT-002", "account")] == "UNKNOWN"


def test_multi_region_shadow_reconciliation_preserves_home_region():
    client = _Pages(
        [{"Trails": [{"Name": "covered", "TrailARN": FOREIGN, "HomeRegion": "us-east-1"}]}],
        describe={
            "trailList": [
                {
                    "Name": "covered",
                    "TrailARN": FOREIGN,
                    "HomeRegion": "us-east-1",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                }
            ]
        },
    )
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    assert collected["account_level_complete"] is True
    assert len(collected["resources"]) == 1
    trail = collected["resources"][0]
    assert trail["home_region"] == "us-east-1"
    assert trail["configuration_read"] is True
    assert trail["is_multi_region"] is True
    assert client.status_names == []


def test_empty_regional_inventory_does_not_support_account_absence_when_the_account_has_a_trail():
    client = _Pages(
        [{"Trails": [{"Name": "elsewhere", "TrailARN": FOREIGN, "HomeRegion": "eu-west-1"}]}],
        describe={"trailList": []},
    )
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    assert collected["account_level_complete"] is True
    assert len(collected["resources"]) == 1
    statuses = _statuses(collected)
    assert ("CT-001", "account") not in statuses
    assert statuses[("CT-001", "elsewhere")] == "UNKNOWN"
    assert "FAIL" not in statuses.values()


def test_verified_logging_multi_region_trail_passes_coverage_while_another_trail_is_unreadable():
    client = _Pages(
        [
            {
                "Trails": [
                    {"Name": "london", "TrailARN": LONDON, "HomeRegion": "eu-west-2"},
                    {"Name": "foreign", "TrailARN": FOREIGN, "HomeRegion": "us-east-1"},
                ]
            }
        ],
        describe={
            "trailList": [
                {
                    "Name": "london",
                    "TrailARN": LONDON,
                    "HomeRegion": "eu-west-2",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                }
            ]
        },
    )
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    statuses = _statuses(collected)
    assert statuses[("CT-002", "account")] == "PASS"
    assert statuses[("CT-001", "london")] == "PASS"
    assert statuses[("CT-001", "foreign")] == "UNKNOWN"
    assert statuses[("CT-003", "foreign")] == "UNKNOWN"


def test_missing_validation_configuration_stays_unknown():
    client = _Pages(
        [{"Trails": [{"Name": "london", "TrailARN": LONDON, "HomeRegion": "eu-west-2"}]}],
        describe={"trailList": [{"Name": "london", "TrailARN": LONDON, "HomeRegion": "eu-west-2", "IsMultiRegionTrail": False}]},
        status={"IsLogging": True},
    )
    collected = collect_cloudtrail(client, scope_mode="account", authorised_home_regions=AUTHORISED)
    assert collected["resources"][0]["log_file_validation_enabled"] is None
    assert _statuses(collected)[("CT-003", "london")] == "UNKNOWN"


def test_binary_disagreements_remain_false_positive_and_false_negative():
    actual = [
        {"rule_id": "CT-001", "resource_id": "trail", "assessment_status": "FAIL"},
        {"rule_id": "CT-003", "resource_id": "trail", "assessment_status": "PASS"},
    ]
    expected = [
        {"rule_id": "CT-001", "resource_id": "trail", "status": "PASS", "metrics": "binary"},
        {"rule_id": "CT-003", "resource_id": "trail", "status": "FAIL", "metrics": "binary"},
    ]
    compared = compare_case(actual, expected)
    assert [(row["classification"], row["metrics_inclusion"]) for row in compared] == [("FP", "binary"), ("FN", "binary")]
    review = partition_case_review("SYNTHETIC", actual, expected)
    assert review["prediction_disagreements"]
    assert review["schema_errors"] == []
    assert review_blocks_generation([review]) is False


def test_dry_run_makes_no_aws_call():
    class Factory:
        def __call__(self, **_kwargs):
            raise AssertionError("dry run created a session")

    code = main(
        ["--scope", str(SCOPE), "--experiment", "EXP-CT-LIVE"],
        session_factory=Factory(),
    )
    assert code == 0
    assert load_json(SCOPE)["operator_approved"] is False
    assert load_json(SCOPE)["live_execution_authorised"] is False


def test_checked_in_ground_truth_is_not_detector_output_and_blocks_execution():
    document = load_json(GROUND)
    assert validate_registered_ground_truth(document) == []
    assert document["operator_inventory_supplied"] is True
    assert document["derived_from_detector"] is False
    assert document["cli_expected_outcomes_registered_manually"] is True
    assert document["ground_truth_ready"] is True
    assert document["ready_for_execution"] is False
    assert document["account_list_complete"] is True
    assert document["cli_inventory"]["status"] == "complete"
    assert document["cli_inventory"]["pagination"] == "complete"
    assert document["cli_inventory"]["configured_trail_count"] == 0
    assert document["cli_inventory"]["identity"] == "dissertation-scanner"
    assert document["cli_inventory"]["fully_independent_validation"] is False
    assert document["cli_inventory"]["same_identity_as_detector"] is True
    assert document["cli_inventory"]["same_api_as_detector"] is True
    assert document["detector_evidence"]["source"] == "boto3"
    assert document["detector_evidence"]["executed"] is False
    assert manual_cli_registration_problems(document) == []
    transcript = json.loads((ROOT / document["cli_inventory"]["transcript"]).read_text(encoding="utf-8-sig"))
    assert transcript == {"Trails": []}
    assert "NextToken" not in transcript
    assert hashlib.sha256((ROOT / document["cli_inventory"]["transcript"]).read_bytes()).hexdigest() == document["cli_inventory"]["transcript_sha256"]
    copied = dict(document)
    copied["derived_from_detector"] = True
    assert validate_registered_ground_truth(copied)
    independent = json.loads(json.dumps(document))
    independent["cli_inventory"]["fully_independent_validation"] = True
    assert validate_registered_ground_truth(independent)
    scope = load_json(SCOPE)
    scope["operator_approved"] = True
    scope["live_execution_authorised"] = True
    blockers = execution_blockers(
        scope,
        expected_account_id="123456789012",
        confirmation="I APPROVE READ-ONLY CLOUDTRAIL EXPERIMENT FOR THE AUTHORISED ACCOUNT",
        experiment_id="EXP-CT-LIVE",
        ground_truth=document,
    )
    assert blockers == []
    real_blockers = execution_blockers(
        load_json(SCOPE),
        expected_account_id="123456789012",
        confirmation="I APPROVE READ-ONLY CLOUDTRAIL EXPERIMENT FOR THE AUTHORISED ACCOUNT",
        experiment_id="EXP-CT-LIVE",
        ground_truth=document,
    )
    assert any("operator_approved is not true" in item for item in real_blockers)
    assert any("live_execution_authorised is not true" in item for item in real_blockers)
    assert all("inventory" not in item for item in real_blockers)


def _registered_cli_document() -> dict:
    document = json.loads(GROUND.read_text(encoding="utf-8"))
    document["observation_status"] = "observed"
    document["account_list_complete"] = True
    document["operator_inventory_supplied"] = True
    document["cli_expected_outcomes_registered_manually"] = True
    document["derived_from_detector"] = False
    document["ready_for_execution"] = False
    document["trails"] = []
    document["cli_inventory"]["status"] = "complete"
    document["cli_inventory"]["pagination"] = "complete"
    document["cli_inventory"]["collected_before_detector"] = True
    return document


def test_manual_cli_registration_rejects_partial_pagination_and_detector_labels():
    document = _registered_cli_document()
    assert manual_cli_registration_problems(document) == []
    partial = json.loads(json.dumps(document))
    partial["cli_inventory"]["pagination"] = "partial"
    assert any("pagination" in item for item in manual_cli_registration_problems(partial))
    predicted = json.loads(json.dumps(document))
    predicted["derived_from_detector"] = True
    assert any("Detector predictions" in item for item in manual_cli_registration_problems(predicted))
    late = json.loads(json.dumps(document))
    late["cli_inventory"]["collected_before_detector"] = False
    assert any("before the detector" in item for item in manual_cli_registration_problems(late))
    claimed_independent = json.loads(json.dumps(document))
    claimed_independent["cli_inventory"]["fully_independent_validation"] = True
    assert any("not fully independent" in item for item in manual_cli_registration_problems(claimed_independent))
    other_identity = json.loads(json.dumps(document))
    other_identity["cli_inventory"]["identity"] = "other-user"
    assert any("dissertation-scanner" in item for item in manual_cli_registration_problems(other_identity))
    scope = load_json(SCOPE)
    scope["operator_approved"] = True
    scope["live_execution_authorised"] = True
    blocked = execution_blockers(
        scope,
        expected_account_id="123456789012",
        confirmation="I APPROVE READ-ONLY CLOUDTRAIL EXPERIMENT FOR THE AUTHORISED ACCOUNT",
        experiment_id="EXP-CT-LIVE",
        ground_truth=partial,
    )
    assert blocked
    assert load_json(SCOPE)["operator_approved"] is False
    assert load_json(SCOPE)["live_execution_authorised"] is False
    assert hashlib.sha256(COPY.read_bytes()).hexdigest() == hashlib.sha256(ORIGINAL.read_bytes()).hexdigest()
    from PIL import Image

    redacted = Image.open(ROOT / "evidence" / "CloudTrail" / "EXP_CT_LIVE_01_Trail_Inventory_redacted.png").convert("RGB")
    original = Image.open(ORIGINAL).convert("RGB")
    assert hashlib.sha256(COPY.read_bytes()).hexdigest() != hashlib.sha256(
        (ROOT / "evidence" / "CloudTrail" / "EXP_CT_LIVE_01_Trail_Inventory_redacted.png").read_bytes()
    ).hexdigest()
    chip = [redacted.getpixel((x, y)) for y in range(82, 98) for x in range(940, 1050)]
    assert chip
    assert max(sum(pixel) for pixel in chip) < 120
    assert max(sum(original.getpixel((x, y))) for y in range(82, 98) for x in range(940, 1050)) > 400
