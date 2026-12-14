"""CloudTrail controlled-experiment tests. No test calls AWS."""

from __future__ import annotations

import csv
import hashlib
import json
from dataclasses import replace
from pathlib import Path

from tests.aws_security.dashboard_interface import assert_locked_row
from src.aws_security.cloudtrail_checks import evaluate_cloudtrail
from src.aws_security.cloudtrail_experiment import (
    CONFIRMATION_PHRASE,
    MEASURED_ITERATIONS,
    WARMUP_ITERATIONS,
    assessment_coverage,
    build_section,
    compare_case,
    evaluate_case,
    execute_cloudtrail_read,
    execution_blockers,
    load_json,
    main,
    measure_case,
    output_directory_allowed,
    partition_case_review,
    plan_lines,
    review_blocks_generation,
    validate_scope,
    validate_unobserved_ground_truth,
)
from src.aws_security.collector import ReadOnlyViolation, invoke
from src.aws_security.schemas import EXPECTED_REGION, EvaluationConfig

ROOT = Path(__file__).resolve().parents[2]
CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
PREP = CONTROLLED / "cloudtrail_preparation"
SCOPE = CONTROLLED / "cloudtrail_experiment_scope.json"
GROUND = PREP / "cloudtrail_live_ground_truth.json"
SPECIFICATIONS = PREP / "cloudtrail_fixture_specifications.json"
EXPECTED = PREP / "cloudtrail_expected_outcomes.json"
ACCOUNT = "123456789012"


class Creds:
    def __init__(self, access_key: str = "ASIATESTTESTTESTTEST", token: str = "temporary-session-token"):
        self.access_key = access_key
        self.token = token


class RaisingFactory:
    def __call__(self, **kwargs):
        raise AssertionError("A dry run or a refused run created a session.")


class Identity:
    def get_caller_identity(self):
        return {
            "Arn": f"arn:aws:iam::{ACCOUNT}:user/dissertation-scanner",
            "Account": ACCOUNT,
            "UserId": "AIDACLTEST",
        }


class TrailClient:
    def __init__(self):
        self.calls = []

    def list_trails(self, **kwargs):
        self.calls.append(("list_trails", kwargs.get("NextToken")))
        return {
            "Trails": [
                {
                    "Name": "london-multi",
                    "TrailARN": "arn:aws:cloudtrail:eu-west-2:123456789012:trail/london-multi",
                    "HomeRegion": "eu-west-2",
                },
                {
                    "Name": "foreign-multi",
                    "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/foreign-multi",
                    "HomeRegion": "us-east-1",
                },
            ]
        }

    def describe_trails(self, includeShadowTrails=True):
        self.calls.append(("describe_trails", includeShadowTrails))
        return {
            "trailList": [
                {
                    "Name": "london-multi",
                    "TrailARN": "arn:aws:cloudtrail:eu-west-2:123456789012:trail/london-multi",
                    "HomeRegion": "eu-west-2",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": True,
                },
                {
                    "Name": "foreign-multi",
                    "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/foreign-multi",
                    "HomeRegion": "us-east-1",
                    "IsMultiRegionTrail": True,
                    "LogFileValidationEnabled": False,
                },
            ]
        }

    def get_trail_status(self, Name):
        self.calls.append(("get_trail_status", Name))
        return {"IsLogging": True}

    def create_trail(self, **kwargs):
        raise AssertionError("create_trail was invoked")


class Session:
    region_name = EXPECTED_REGION

    def __init__(self, client: TrailClient):
        self.client_impl = client

    def get_credentials(self):
        return self

    def get_frozen_credentials(self):
        return Creds()

    def client(self, name, **kwargs):
        if name == "sts":
            return Identity()
        if name == "cloudtrail":
            if kwargs.get("region_name") not in (None, EXPECTED_REGION):
                raise AssertionError(kwargs.get("region_name"))
            return self.client_impl
        raise AssertionError(name)


def _cases():
    specifications = load_json(SPECIFICATIONS)
    expected = {item["case_id"]: item for item in load_json(EXPECTED)["cases"]}
    return specifications["cases"], expected


def _approved_scope() -> dict:
    scope = load_json(SCOPE)
    scope["operator_approved"] = True
    scope["live_execution_authorised"] = True
    return scope


def _observed_ground_truth() -> dict:
    return {
        "experiment_id": "EXP-CT-LIVE",
        "observation_status": "observed",
        "region": "eu-west-2",
        "account_list_complete": True,
        "derived_from_detector": False,
        "cli_expected_outcomes_registered_manually": True,
        "cli_inventory": {
            "status": "complete",
            "collection_method": "manual_aws_cli",
            "identity": "dissertation-scanner",
            "authentication": "mfa_temporary_credentials",
            "region": "eu-west-2",
            "pagination": "complete",
            "collected_before_detector": True,
            "same_identity_as_detector": True,
            "same_api_as_detector": True,
            "fully_independent_validation": False,
        },
        "detector_evidence": {"source": "boto3", "identity": "dissertation-scanner", "executed": False},
        "trails": [
            {
                "name": "london-multi",
                "home_region": "eu-west-2",
                "is_multi_region": True,
                "log_file_validation_enabled": True,
                "is_logging": True,
            },
            {
                "name": "foreign-multi",
                "home_region": "us-east-1",
                "is_multi_region": True,
                "log_file_validation_enabled": False,
                "is_logging": None,
            },
        ],
        "expected_assessments": [
            {"rule_id": "CT-001", "resource_id": "london-multi", "status": "PASS", "metrics": "binary"},
            {"rule_id": "CT-003", "resource_id": "london-multi", "status": "PASS", "metrics": "binary"},
            {"rule_id": "CT-001", "resource_id": "foreign-multi", "status": "UNKNOWN", "metrics": "excluded"},
            {"rule_id": "CT-003", "resource_id": "foreign-multi", "status": "FAIL", "metrics": "binary"},
            {"rule_id": "CT-002", "resource_id": "account", "status": "PASS", "metrics": "binary"},
        ],
    }


def test_checked_in_scope_and_ground_truth_stay_closed():
    scope = load_json(SCOPE)
    assert validate_scope(scope) == []
    assert scope["operator_approved"] is False
    assert scope["live_execution_authorised"] is False
    assert scope["authorised_home_regions"] == ["eu-west-2"]
    document = load_json(GROUND)
    assert validate_unobserved_ground_truth(document) == []
    assert document["observation_status"] == "observed"
    assert document["ground_truth_ready"] is True
    assert document["account_list_complete"] is True
    assert document["ready_for_execution"] is False
    assert [item["status"] for item in document["expected_assessments"]] == ["FAIL", "FAIL", "NOT_APPLICABLE"]
    assert [item["resource_id"] for item in document["expected_assessments"]] == ["account", "account", "account"]
    screenshot = ROOT / document["screenshot"]
    assert screenshot.is_file()
    assert "123456789012" not in SCOPE.read_text(encoding="utf-8")
    assert "123456789012" not in GROUND.read_text(encoding="utf-8")


def test_specification_outcomes_match_the_detector_without_blocking():
    cases, expected = _cases()
    reviews = []
    compared_rows = []
    for case in cases:
        actual = evaluate_case(case)
        review = partition_case_review(case["case_id"], actual, expected[case["case_id"]]["expected"])
        reviews.append(review)
        compared = compare_case(actual, expected[case["case_id"]]["expected"])
        compared_rows.extend(compared)
        assert review["prediction_disagreements"] == []
        assert review["non_binary_disagreements"] == []
    assert len(cases) == 21
    assert review_blocks_generation(reviews) is False
    coverage = assessment_coverage(compared_rows)
    assert coverage["assessments"] == 69
    assert coverage["binary_included"] == 39
    assert coverage["excluded"] == 30
    assert coverage["true_positives"] == 12
    assert coverage["true_negatives"] == 27
    assert coverage["false_positives"] == 0
    assert coverage["false_negatives"] == 0
    saved = list(csv.DictReader((PREP / "cloudtrail_classification_metrics.csv").open(encoding="utf-8")))
    stored = {row["metric"]: row["value"] for row in saved}
    assert stored["true_positives"] == "12"
    assert stored["true_negatives"] == "27"
    assert stored["false_positives"] == "0"
    assert stored["false_negatives"] == "0"
    assert stored["accuracy"].startswith("1.000")
    assert "undefined" not in stored["recall"]


def test_incomplete_collection_and_missing_fields_do_not_pass():
    cases, _expected = _cases()
    by_id = {case["case_id"]: evaluate_case(case) for case in cases}

    def statuses(case_id: str, rule_id: str) -> set[str]:
        return {row["assessment_status"] for row in by_id[case_id] if row["rule_id"] == rule_id}

    assert statuses("EXP-CT-A", "CT-001") == {"FAIL"}
    assert statuses("EXP-CT-A", "CT-003") == {"NOT_APPLICABLE"}
    assert "PASS" not in statuses("EXP-CT-B", "CT-001")
    assert statuses("EXP-CT-B", "CT-001") == {"UNKNOWN"}
    assert statuses("EXP-CT-J", "CT-001") == {"UNKNOWN"}
    assert statuses("EXP-CT-J", "CT-002") == {"UNKNOWN"}
    assert statuses("EXP-CT-J2", "CT-002") == {"UNKNOWN"}
    assert statuses("EXP-CT-K", "CT-001") == {"ERROR"}
    assert "PASS" not in statuses("EXP-CT-K", "CT-002")
    assert statuses("EXP-CT-L", "CT-001") == {"ERROR"}
    assert statuses("EXP-CT-M", "CT-001") == {"ERROR"}
    assert statuses("EXP-CT-N", "CT-001") == {"UNKNOWN"}
    assert statuses("EXP-CT-N", "CT-003") == {"UNKNOWN"}
    assert statuses("EXP-CT-P", "CT-001") == {"UNKNOWN"}
    assert statuses("EXP-CT-Q", "CT-001") == {"ERROR"}
    assert statuses("EXP-CT-R", "CT-001") == {"UNKNOWN"}
    assert statuses("EXP-CT-T", "CT-001") == {"UNKNOWN"}
    absent = next(case for case in cases if case["case_id"] == "EXP-CT-A")
    finding = next(item for item in evaluate_cloudtrail(build_section(absent), EvaluationConfig()) if item.rule_id == "CT-001")
    assert "event history" in finding.limitations
    text = json.dumps(by_id["EXP-CT-C"])
    assert "PASS" in text
    assert statuses("EXP-CT-C", "CT-002") == {"FAIL"}
    assert statuses("EXP-CT-D", "CT-002") == {"PASS"}
    assert statuses("EXP-CT-E", "CT-001") == {"FAIL"}
    assert statuses("EXP-CT-E", "CT-003") == {"PASS"}
    assert statuses("EXP-CT-F", "CT-003") == {"FAIL"}
    assert statuses("EXP-CT-G", "CT-003") == {"UNKNOWN"}
    assert statuses("EXP-CT-O", "CT-001") == {"FAIL"}
    assert statuses("EXP-CT-O", "CT-002") == {"FAIL"}
    assert statuses("EXP-CT-O", "CT-003") == {"FAIL"}


def test_binary_disagreement_stays_in_the_metrics_and_does_not_block(monkeypatch):
    monkeypatch.setattr(
        "src.aws_security.cloudtrail_experiment.measure_case",
        lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("timing")),
    )
    expected = [
        {"rule_id": "CT-001", "resource_id": "london-multi", "status": "PASS", "finding_class": "none", "priority_score": None, "metrics": "binary"},
        {"rule_id": "CT-002", "resource_id": "account", "status": "PASS", "finding_class": "none", "priority_score": None, "metrics": "binary"},
        {"rule_id": "CT-003", "resource_id": "london-multi", "status": "PASS", "finding_class": "none", "priority_score": None, "metrics": "binary"},
    ]
    preserved = json.loads(json.dumps(expected))
    actual = [
        {"rule_id": "CT-001", "resource_id": "london-multi", "assessment_status": "FAIL", "finding_class": "control_gap", "priority_score": 31},
        {"rule_id": "CT-002", "resource_id": "account", "assessment_status": "PASS", "finding_class": "none", "priority_score": None},
        {"rule_id": "CT-003", "resource_id": "london-multi", "assessment_status": "PASS", "finding_class": "none", "priority_score": None},
    ]
    review = partition_case_review("SYNTHETIC", actual, expected)
    assert review["prediction_disagreements"][0]["classification"] == "FP"
    assert review["schema_errors"] == []
    assert review["configuration_errors"] == []
    assert review_blocks_generation([review]) is False
    coverage = assessment_coverage(compare_case(actual, expected))
    assert coverage["false_positives"] == 1
    assert coverage["true_negatives"] == 2
    assert coverage["binary_included"] == 3
    assert coverage["accuracy_percent"] == 66.67
    false_negative = [dict(actual[0], assessment_status="PASS", finding_class="none", priority_score=None)]
    false_negative_expected = [dict(expected[0], status="FAIL", finding_class="control_gap", priority_score=31)]
    fn_review = partition_case_review("SYNTHETIC", false_negative, false_negative_expected)
    assert fn_review["prediction_disagreements"][0]["classification"] == "FN"
    assert review_blocks_generation([fn_review]) is False
    assert compare_case(false_negative, false_negative_expected)[0]["classification"] == "FN"
    assert expected == preserved


def test_schema_and_score_defects_are_not_false_predictions():
    expected = [{"rule_id": "CT-001", "resource_id": "registered", "status": "PASS", "finding_class": "none", "priority_score": None, "metrics": "binary"}]
    actual = [{"rule_id": "CT-001", "resource_id": "other", "assessment_status": "FAIL", "finding_class": "control_gap", "priority_score": 31}]
    review = partition_case_review("SYNTHETIC", actual, expected)
    assert review["schema_errors"][0]["problem"] == "resource_set_mismatch"
    assert review["prediction_disagreements"] == []
    assert review_blocks_generation([review]) is True
    scored = [{"rule_id": "CT-001", "resource_id": "trail", "assessment_status": "FAIL", "finding_class": "control_gap", "priority_score": 99}]
    registered = [{"rule_id": "CT-001", "resource_id": "trail", "status": "FAIL", "finding_class": "control_gap", "priority_score": 31, "metrics": "binary"}]
    score_review = partition_case_review("SYNTHETIC", scored, registered)
    assert score_review["configuration_errors"][0]["problem"] == "priority_score"
    assert score_review["prediction_disagreements"] == []
    assert compare_case(scored, registered)[0]["classification"] == "TP"


def test_saved_timing_protocol_is_local_and_was_not_rewritten_by_this_test():
    timing_path = PREP / "offline_fixtures" / "EXP-CT-A" / "timing_samples.json"
    before = hashlib.sha256(timing_path.read_bytes()).hexdigest()
    payload = json.loads(timing_path.read_text(encoding="utf-8"))
    assert payload["warmup_iterations"] == WARMUP_ITERATIONS == 5
    assert payload["measured_iterations"] == MEASURED_ITERATIONS == 30
    assert len(payload["samples"]) == 30
    assert "There were no AWS calls." in payload["timer_note"]
    case = load_json(SPECIFICATIONS)["cases"][0]
    measured = measure_case(case, warmup_iterations=1, measured_iterations=2)
    assert measured["measured_iterations"] == 2
    assert "There were no AWS calls." in measured["timer_note"]
    assert hashlib.sha256(timing_path.read_bytes()).hexdigest() == before


def test_dry_run_prints_the_loaded_scope_and_makes_no_aws_call(capsys):
    code = main(["--scope", str(SCOPE), "--experiment", "EXP-CT-LIVE"], session_factory=RaisingFactory())
    assert code == 0
    output = capsys.readouterr().out
    assert "execution mode: dry run" in output
    assert "operator approval: not approved" in output
    assert "live execution authorisation: not authorised" in output
    assert "operator ground truth: empty account inventory registered; live execution is a separate authorisation" in output
    assert "AWS API calls: not permitted" in output
    assert "cloudtrail:ListTrails is not called in this run" in output
    assert "cloudtrail:DescribeTrails is not called in this run" in output
    assert "GetTrailStatus is permitted only when HomeRegion is eu-west-2" not in output
    assert "Dry run only. No AWS calls were made." in output
    assert load_json(SCOPE)["operator_approved"] is False


def test_closed_scope_refuses_execution_before_a_session_exists(capsys):
    code = main(
        ["--scope", str(SCOPE), "--execute", "--experiment", "EXP-CT-LIVE", "--confirm", CONFIRMATION_PHRASE, "--expected-account-id", ACCOUNT],
        session_factory=RaisingFactory(),
    )
    assert code == 2
    output = capsys.readouterr().out
    assert "operator approval: not approved" in output
    assert "Execution refused. No AWS calls were made." in output


def test_ready_ground_truth_still_refuses_while_the_scope_is_closed(capsys):
    code = main(
        [
            "--scope",
            str(SCOPE),
            "--execute",
            "--experiment",
            "EXP-CT-LIVE",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--ground-truth",
            str(GROUND),
        ],
        session_factory=RaisingFactory(),
    )
    assert code == 2
    output = capsys.readouterr().out
    assert "operator_approved is not true" in output
    assert "inventory has not been supplied" not in output


def test_mocked_live_read_keeps_a_false_positive_and_skips_the_foreign_status(tmp_path, monkeypatch):
    client = TrailClient()
    session = Session(client)
    scope = _approved_scope()
    ground = _observed_ground_truth()
    report = execute_cloudtrail_read(
        scope,
        experiment_id="EXP-CT-LIVE",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        ground_truth=ground,
        session=session,
        credentials=Creds(),
        client_factory=lambda: {"cloudtrail": client},
        output_dir=tmp_path,
        run_stamp="TEST",
    )
    assert report["executed"] is True
    assert report["valid_for_accuracy"] is True
    assert ("get_trail_status", "london-multi") in client.calls
    assert ("get_trail_status", "foreign-multi") not in client.calls
    assert ("list_trails", None) in client.calls
    assert ("describe_trails", True) in client.calls
    assert all(call[0] != "create_trail" for call in client.calls)
    coverage = report["assessment_coverage"]
    assert coverage["false_positives"] == 0
    assert coverage["true_negatives"] == 3

    def disagree(service_section, config):
        findings = evaluate_cloudtrail(service_section, config)
        replaced = []
        for finding in findings:
            if finding.rule_id == "CT-001" and finding.resource_identifier == "london-multi":
                replaced.append(
                    replace(
                        finding,
                        assessment_status="FAIL",
                        finding_class="control_gap",
                        exposure_indicator="none",
                        permission_indicator="none",
                        impact_key="impact_trail_absent",
                    )
                )
            else:
                replaced.append(finding)
        return replaced

    monkeypatch.setattr("src.aws_security.cloudtrail_experiment.evaluate_cloudtrail", disagree)
    disagreed = execute_cloudtrail_read(
        scope,
        experiment_id="EXP-CT-LIVE",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        ground_truth=ground,
        session=session,
        credentials=Creds(),
        client_factory=lambda: {"cloudtrail": client},
        output_dir=None,
    )
    assert disagreed["valid_for_accuracy"] is True
    false_positive = next(row for row in disagreed["comparisons"] if row["rule_id"] == "CT-001" and row["resource_id"] == "london-multi")
    assert false_positive["classification"] == "FP"
    assert false_positive["metrics_inclusion"] == "binary"
    assert disagreed["assessment_coverage"]["false_positives"] == 1
    assert disagreed["assessment_coverage"]["accuracy_percent"] == 75.0


def test_long_term_credentials_and_preserved_directories_are_refused():
    scope = _approved_scope()
    refused = execute_cloudtrail_read(
        scope,
        experiment_id="EXP-CT-LIVE",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        ground_truth=_observed_ground_truth(),
        session=Session(TrailClient()),
        credentials=Creds(access_key="AKIAIOSFODNN7EXAMPLE", token="temporary-session-token"),
        client_factory=lambda: (_ for _ in ()).throw(AssertionError("client")),
    )
    assert refused["executed"] is False
    assert refused["aws_call_count"] == 0
    blocked = output_directory_allowed(CONTROLLED / "ec2_preparation", ROOT)
    assert blocked
    assert output_directory_allowed(CONTROLLED / "cloudtrail_runs", ROOT) is None
    try:
        invoke(TrailClient(), "create_trail", Name="nope")
    except ReadOnlyViolation:
        return
    raise AssertionError("create_trail was not blocked")


def test_plan_for_an_approved_scope_names_only_the_required_calls():
    lines = plan_lines(
        _approved_scope(),
        experiment_id="EXP-CT-LIVE",
        execute=True,
        confirmation=CONFIRMATION_PHRASE,
        expected_account_id=ACCOUNT,
        ground_truth=_observed_ground_truth(),
    )
    text = "\n".join(lines)
    assert "AWS API calls: permitted" in text
    assert "cloudtrail:ListTrails is permitted in eu-west-2 and every pagination token is followed" in text
    assert "cloudtrail:DescribeTrails with includeShadowTrails true is permitted" in text
    assert "GetTrailStatus is permitted only when HomeRegion is eu-west-2" in text
    assert "not called: GetTrail, GetEventSelectors" in text
    assert "ListTrails," not in text
    assert execution_blockers(
        _approved_scope(),
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        experiment_id="EXP-CT-LIVE",
        ground_truth=_observed_ground_truth(),
    ) == []


def test_risk_scores_match_the_published_weights():
    rows = list(csv.DictReader((PREP / "cloudtrail_risk_findings.csv").open(encoding="utf-8")))
    assert rows
    distinctive = {(row["rule_id"], row["priority_score"], row["priority_band"], row["finding_class"]) for row in rows}
    assert distinctive == {
        ("CT-001", "31", "Medium", "control_gap"),
        ("CT-002", "21", "Low", "control_gap"),
        ("CT-003", "18", "Low", "control_gap"),
    }


def test_protected_manifests_still_match_after_cloudtrail_preparation():
    manifests = [
        (ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv", 109),
        (CONTROLLED / "s3_completed_research_hashes.csv", 61),
        (CONTROLLED / "vpc_exp_a_evidence_hashes.csv", 7),
        (CONTROLLED / "vpc_completed_evaluation_hashes.csv", 65),
        (CONTROLLED / "ec2_research_integrity_manifest.csv", 330),
        (CONTROLLED / "ec2_completed_evaluation_hashes.csv", 31),
    ]
    for path, count in manifests:
        rows = list(csv.DictReader(path.open(encoding="utf-8")))
        assert len(rows) == count
        for row in rows:
            file_path = ROOT / row["relative_path"]
            assert_locked_row(row["relative_path"], file_path.read_bytes(), row["sha256"], row["bytes"])
