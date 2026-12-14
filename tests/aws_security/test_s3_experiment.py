"""Offline tests for the controlled S3 experiment. No test contacts AWS."""

import csv
import json
from pathlib import Path

from botocore.exceptions import ClientError

from src.aws_security.risk_prioritisation import DEFAULT_WEIGHTS, band_for_score
from src.aws_security.s3_experiment import (
    CONFIRMATION_PHRASE,
    aggregate_experiments,
    binary_metrics,
    execute_s3_experiment,
    load_json,
    main,
    validate_scope,
)

ROOT = Path(__file__).resolve().parents[2]
CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
SCOPE = CONTROLLED / "s3_experiment_scope.json"
GROUND = CONTROLLED / "s3_expected_outcomes.json"
ACCOUNT = "123456789012"
TOKEN = "session-token-value"
SECRET = "secret-value-must-not-be-exported"


class RaisingFactory:
    def __call__(self, **_kwargs):
        raise AssertionError("session created")


class Frozen:
    def __init__(self, access_key="ASIAEXAMPLE11111111", token=TOKEN):
        self.access_key = access_key
        self.token = token
        self.secret_key = SECRET


class Credentials:
    def __init__(self, frozen):
        self._frozen = frozen

    def get_frozen_credentials(self):
        return self._frozen


def _deny(code):
    raise ClientError({"Error": {"Code": code, "Message": f"account {ACCOUNT}"}}, code)


class BucketClient:
    def __init__(self, *, versioning=None, region="eu-west-2", encryption_denied=False, versioning_denied=False):
        self.versioning = {} if versioning is None else versioning
        self.region = region
        self.encryption_denied = encryption_denied
        self.versioning_denied = versioning_denied
        self.calls = []

    def get_bucket_location(self, **kwargs):
        self._accept(kwargs)
        return {"LocationConstraint": self.region}

    def get_public_access_block(self, **kwargs):
        self._accept(kwargs)
        return {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
                "Note": f"account {ACCOUNT}",
            }
        }

    def get_bucket_policy_status(self, **kwargs):
        self._accept(kwargs)
        _deny("NoSuchBucketPolicy")

    def get_bucket_policy(self, **kwargs):
        self._accept(kwargs)
        _deny("NoSuchBucketPolicy")

    def get_bucket_acl(self, **kwargs):
        self._accept(kwargs)
        return {"Grants": [{"Grantee": {"Type": "CanonicalUser", "ID": ACCOUNT}, "Permission": "FULL_CONTROL"}]}

    def get_bucket_encryption(self, **kwargs):
        self._accept(kwargs)
        if self.encryption_denied:
            _deny("AccessDenied")
        return {
            "ServerSideEncryptionConfiguration": {
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]
            }
        }

    def get_bucket_versioning(self, **kwargs):
        self._accept(kwargs)
        if self.versioning_denied:
            _deny("AccessDenied")
        return self.versioning

    def list_objects_v2(self, **_kwargs):
        raise AssertionError("object list")

    def put_bucket_versioning(self, **_kwargs):
        raise AssertionError("versioning write")

    def _accept(self, kwargs):
        assert kwargs.get("Bucket") == "dissertation-security-lab-20261207"
        self.calls.append(kwargs)


class AccountClient:
    def get_public_access_block(self, **kwargs):
        assert kwargs["AccountId"] == ACCOUNT
        return {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            }
        }


class Session:
    region_name = "eu-west-2"

    def __init__(self, bucket):
        self.bucket = bucket
        self._frozen = Frozen()

    def get_credentials(self):
        return Credentials(self._frozen)

    def client(self, name, **_kwargs):
        if name == "sts":
            return self
        if name == "s3":
            return self.bucket
        if name == "s3control":
            return AccountClient()
        raise AssertionError(name)

    def get_caller_identity(self):
        return {
            "Account": ACCOUNT,
            "Arn": f"arn:aws:iam::{ACCOUNT}:user/dissertation-scanner",
            "UserId": "AIDAEXAMPLE123456",
        }


def _approved(scope):
    copied = dict(scope)
    copied["operator_approved"] = True
    return copied


def _run(tmp_path, bucket, experiment="EXP-S3-A", ground=None, stamp="20261207T010000Z"):
    scope = _approved(load_json(SCOPE))
    truth = ground or load_json(GROUND)
    calls = {"factory": 0}

    def factory():
        calls["factory"] += 1
        return {"s3": bucket, "s3control": AccountClient()}

    report = execute_s3_experiment(
        scope,
        truth,
        experiment_id=experiment,
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=Session(bucket),
        credentials=Frozen(),
        client_factory=factory,
        output_dir=tmp_path,
        run_stamp=stamp,
        client_source="injected_session",
    )
    report["factory_calls"] = calls["factory"]
    return report


def _read_outputs(tmp_path, experiment="EXP-S3-A", stamp="20261207T010000Z"):
    directory = tmp_path / experiment / stamp
    summary = json.loads((directory / "execution_summary.json").read_text(encoding="utf-8"))
    evidence = json.loads((directory / "configuration_evidence.json").read_text(encoding="utf-8"))
    outcomes = list(csv.DictReader((directory / "actual_rule_outcomes.csv").open(encoding="utf-8")))
    compared = list(csv.DictReader((directory / "expected_vs_actual.csv").open(encoding="utf-8")))
    risks = list(csv.DictReader((directory / "risk_findings.csv").open(encoding="utf-8")))
    api = list(csv.DictReader((directory / "api_performance.csv").open(encoding="utf-8")))
    text = "\n".join(path.read_text(encoding="utf-8") for path in directory.iterdir())
    return summary, evidence, outcomes, compared, risks, api, text


def test_checked_in_scope_and_ground_truth_are_not_a_live_authorisation():
    scope = load_json(SCOPE)
    truth = load_json(GROUND)
    assert scope["operator_approved"] is False
    assert scope["bucket_name"] == "dissertation-security-lab-20261207"
    assert validate_scope(scope) == []
    assert truth["experiments"]["EXP-S3-A"]["observation_status"] == "observed"
    assert truth["experiments"]["EXP-S3-A"]["versioning"] == "Disabled"
    assert truth["experiments"]["EXP-S3-A"]["expected"]["S3-003"] == "FAIL"
    experiment_b = truth["experiments"]["EXP-S3-B"]
    assert experiment_b["observation_status"] == "observed"
    assert experiment_b["versioning"] == "Enabled"
    assert experiment_b["expected"] == {"S3-001": "PASS", "S3-002": "PASS", "S3-003": "PASS"}
    assert experiment_b["independently_observed"]["versioning"] == "Enabled"
    assert experiment_b["unchanged_configuration_assumption"]["applies_to_expected_outcomes"] == ["S3-001", "S3-002"]
    experiment_c = truth["experiments"]["EXP-S3-C"]
    assert experiment_c["observation_status"] == "observed"
    assert experiment_c["versioning"] == "Suspended"
    assert experiment_c["expected"] == {"S3-001": "PASS", "S3-002": "PASS", "S3-003": "FAIL"}
    assert experiment_c["independently_observed"]["versioning"] == "Suspended"
    assert experiment_c["unchanged_configuration_assumption"]["applies_to_expected_outcomes"] == ["S3-001", "S3-002"]
    assert experiment_c["expected_s3_003_finding"] == {
        "finding_class": "control_gap",
        "priority_score": 18,
        "priority_band": "Low",
        "basis": experiment_c["expected_s3_003_finding"]["basis"],
    }
    screenshots = truth["local_screenshots"]
    assert (ROOT / screenshots[0]["path"]).is_file()
    assert "versioning" in screenshots[0]["not_shown_in_this_file"]
    versioning_shot = ROOT / screenshots[1]["path"]
    assert versioning_shot.is_file()
    assert versioning_shot.name == "EXP_S3_B_01_Versioning_Enabled.png"
    assert "Bucket Versioning Enabled" in screenshots[1]["observed_in_this_file"]
    assert "default encryption" in screenshots[1]["not_shown_in_this_file"]
    suspended_shot = ROOT / screenshots[2]["path"]
    assert suspended_shot.is_file()
    assert suspended_shot.name == "EXP_S3_C_01_Versioning_Suspended.png"
    assert "Bucket Versioning Suspended" in screenshots[2]["observed_in_this_file"]
    assert "default encryption" in screenshots[2]["not_shown_in_this_file"]


def test_dry_run_does_not_create_a_session(capsys):
    code = main(["--scope", str(SCOPE), "--experiment", "EXP-S3-A"], session_factory=RaisingFactory())
    assert code == 0
    output = capsys.readouterr().out
    assert "No AWS calls were made." in output
    assert "Observation status: observed" in output


def test_experiment_b_dry_run_is_selectable_and_execute_stays_unapproved(tmp_path, capsys):
    dry_run = main(["--scope", str(SCOPE), "--experiment", "EXP-S3-B"], session_factory=RaisingFactory())
    assert dry_run == 0
    output = capsys.readouterr().out
    assert "Observation status: observed" in output
    assert "No AWS calls were made." in output
    refused = main(
        [
            "--scope",
            str(SCOPE),
            "--experiment",
            "EXP-S3-B",
            "--execute",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--output-dir",
            str(tmp_path),
        ],
        session_factory=RaisingFactory(),
    )
    assert refused == 2
    dry_run_c = main(["--scope", str(SCOPE), "--experiment", "EXP-S3-C"], session_factory=RaisingFactory())
    assert dry_run_c == 0
    assert "Observation status: observed" in capsys.readouterr().out
    refused_c = main(
        [
            "--scope",
            str(SCOPE),
            "--experiment",
            "EXP-S3-C",
            "--execute",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--output-dir",
            str(tmp_path),
        ],
        session_factory=RaisingFactory(),
    )
    assert refused_c == 2
    unknown = main(
        ["--scope", str(SCOPE), "--experiment", "EXP-S3-Z"],
        session_factory=RaisingFactory(),
    )
    assert unknown == 2
    assert list(tmp_path.iterdir()) == []


def test_scope_rejects_any_other_bucket():
    scope = load_json(SCOPE)
    scope["bucket_name"] = "other-bucket"
    assert any("dissertation-security-lab-20261207" in item for item in validate_scope(scope))


def test_long_lived_key_is_refused_before_clients(tmp_path):
    def factory():
        raise AssertionError("clients created")

    report = execute_s3_experiment(
        _approved(load_json(SCOPE)),
        load_json(GROUND),
        experiment_id="EXP-S3-A",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=Session(BucketClient()),
        credentials=Frozen(access_key="AKIAEXAMPLE11111111"),
        client_factory=factory,
        output_dir=tmp_path,
    )
    assert report["executed"] is False
    assert report["identity"]["status"] == "temporary_credentials_required"


def test_observed_disabled_bucket_matches_experiment_a_and_redacts_identifiers(tmp_path):
    report = _run(tmp_path, BucketClient())
    assert report["executed"] is True
    assert report["valid_for_accuracy"] is True
    assert report["live_aws_evidence"] is False
    summary, evidence, outcomes, compared, risks, api, text = _read_outputs(tmp_path)
    by_rule = {row["rule_id"]: row for row in outcomes}
    assert by_rule["S3-001"]["assessment_status"] == "PASS"
    assert by_rule["S3-002"]["assessment_status"] == "PASS"
    assert by_rule["S3-003"]["assessment_status"] == "FAIL"
    assert by_rule["S3-003"]["finding_class"] == "control_gap"
    labels = {row["rule_id"]: row["classification"] for row in compared}
    assert labels == {"S3-001": "TN", "S3-002": "TN", "S3-003": "TP"}
    assert evidence["policy_absent"] is True
    assert evidence["encryption_algorithm"] == "AES256"
    assert evidence["observed_versioning"] == "Disabled"
    assert evidence["observed_region"] == "eu-west-2"
    policy_calls = [row for row in api if row["operation"] == "get_bucket_policy"]
    assert policy_calls[0]["outcome"] == "error"
    assert policy_calls[0]["error_class"] == "not_found"
    score = DEFAULT_WEIGHTS["resource_data"] + DEFAULT_WEIGHTS["impact_s3_versioning"]
    risk = {row["rule_id"]: row for row in risks}
    assert risk["S3-003"]["priority_score"] == str(score)
    assert risk["S3-003"]["priority_band"] == band_for_score(score)
    assert risk["S3-001"]["priority_score"] == ""
    for field in ("authentication_ms", "configuration_collection_ms", "rule_evaluation_ms", "risk_scoring_ms", "end_to_end_ms"):
        assert isinstance(summary[field], (int, float))
    assert summary["api_duration_sum_ms"] >= 0
    assert "does not reimplement the rules" in summary["timer_definitions"]["rule_evaluation_ms"]
    assert ACCOUNT not in text
    assert TOKEN not in text
    assert SECRET not in text
    assert "AKIA" not in text


def test_versioning_mismatch_is_preserved_and_excluded_from_accuracy(tmp_path):
    report = _run(tmp_path, BucketClient(versioning={"Status": "Enabled"}))
    assert report["valid_for_accuracy"] is False
    assert report["invalid_reason"] == "versioning_state_mismatch"
    summary, _evidence, _outcomes, compared, _risks, _api, _text = _read_outputs(tmp_path)
    assert summary["versioning_expected"] == "Disabled"
    assert summary["versioning_observed"] == "Enabled"
    assert {row["classification"] for row in compared} == {""}
    assert {row["exclusion_reason"] for row in compared} == {"versioning_state_mismatch"}
    aggregate = aggregate_experiments(tmp_path, load_json(GROUND))
    assert aggregate["metrics_calculated"] is False
    assert aggregate["excluded_count"] == 3


def test_access_denied_is_not_a_pass(tmp_path):
    report = _run(tmp_path, BucketClient(encryption_denied=True))
    assert report["valid_for_accuracy"] is True
    _summary, _evidence, outcomes, compared, _risks, api, _text = _read_outputs(tmp_path)
    by_rule = {row["rule_id"]: row for row in outcomes}
    assert by_rule["S3-002"]["assessment_status"] == "ERROR"
    excluded = {row["rule_id"]: row["exclusion_reason"] for row in compared}
    assert excluded["S3-002"] == "ERROR"
    assert "get_bucket_encryption" in {row["operation"] for row in api if row["error_class"] == "access_denied"}
    version_denied = _run(
        tmp_path,
        BucketClient(versioning_denied=True),
        stamp="20261207T010001Z",
    )
    assert version_denied["invalid_reason"] == "missing_versioning_evidence"
    _summary, _evidence, outcomes, compared, _risks, _api, _text = _read_outputs(tmp_path, stamp="20261207T010001Z")
    assert {row["rule_id"]: row["assessment_status"] for row in outcomes}["S3-003"] == "ERROR"


def test_existing_directory_is_not_overwritten(tmp_path):
    first = _run(tmp_path, BucketClient())
    assert first["executed"] is True
    calls = {"factory": 0}

    def factory():
        calls["factory"] += 1
        raise AssertionError("second run created clients")

    second = execute_s3_experiment(
        _approved(load_json(SCOPE)),
        load_json(GROUND),
        experiment_id="EXP-S3-A",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=Session(BucketClient()),
        credentials=Frozen(),
        client_factory=factory,
        output_dir=tmp_path,
        run_stamp="20261207T010000Z",
    )
    assert second["executed"] is False
    assert calls["factory"] == 0
    assert "overwrite" in second["blockers"][0].lower()


def test_archive_directory_is_rejected(tmp_path):
    scope_path = tmp_path / "scope.json"
    scope_path.write_text(json.dumps(_approved(load_json(SCOPE))), encoding="utf-8")
    archive = ROOT / "research_results" / "aws_multiservice" / "archive"
    code = main(
        [
            "--scope",
            str(scope_path),
            "--ground-truth",
            str(GROUND),
            "--experiment",
            "EXP-S3-A",
            "--execute",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--output-dir",
            str(archive),
        ],
        session_factory=RaisingFactory(),
    )
    assert code == 2


def test_binary_metrics_use_fail_as_the_positive_class_and_exclude_non_binary_rows():
    metrics = binary_metrics(
        [
            {"classification": "TP"},
            {"classification": "TP"},
            {"classification": "TN"},
            {"classification": "FP"},
            {"classification": "FN"},
        ]
    )
    assert metrics["true_positives"] == 2
    assert metrics["true_negatives"] == 1
    assert metrics["false_positives"] == 1
    assert metrics["false_negatives"] == 1
    assert metrics["accuracy"] == 3 / 5
    assert metrics["precision"] == 2 / 3
    assert metrics["recall"] == 2 / 3
    assert metrics["false_positive_rate"] == 1 / 2
    assert metrics["false_negative_rate"] == 1 / 3
    assert metrics["f1_score"] == 2 * (2 / 3) * (2 / 3) / ((2 / 3) + (2 / 3))
    assert "not nine independent resources" in metrics["repeated_observation_note"]


def test_empty_run_directory_does_not_calculate_final_metrics(tmp_path):
    report = aggregate_experiments(tmp_path / "missing", load_json(GROUND))
    assert report["metrics_calculated"] is False
    assert report["metrics"]["accuracy"] is None
    assert report["metrics"]["f1_score"] is None
    statuses = {item["experiment_id"]: item["reason"] for item in report["unexecuted_or_not_yet_valid"]}
    assert statuses["EXP-S3-A"] == "observed_but_no_valid_completed_run"
    assert statuses["EXP-S3-B"] == "observed_but_no_valid_completed_run"
    assert statuses["EXP-S3-C"] == "observed_but_no_valid_completed_run"
