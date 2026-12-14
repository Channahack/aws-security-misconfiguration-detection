"""Offline tests for the controlled EC2 preparation. No test calls AWS."""

from __future__ import annotations

import csv
import hashlib
import json
import re
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from botocore.exceptions import ClientError

from tests.aws_security.dashboard_interface import assert_locked_row

from src.aws_security.ec2_checks import evaluate_ec2 as detector_evaluate_ec2
from src.aws_security.ec2_experiment import (
    CONFIRMATION_PHRASE,
    GROUP_ID,
    HISTORICAL_VPC_RUN,
    LIVE_EXPECTED,
    MEASURED_ITERATIONS,
    SUBNET_DEVIATION,
    WARMUP_ITERATIONS,
    assessment_coverage,
    classify_binary_assessment,
    compare_case,
    evaluate_case,
    execute_ec2_read,
    execution_blockers,
    live_expected_problems,
    plan_lines,
    load_json,
    main,
    measure_case,
    output_directory_allowed,
    redact_text,
    validate_scope,
)
from src.aws_security.risk_prioritisation import (
    CLASS_SCORE_CAPS,
    DEFAULT_WEIGHTS,
    EXPOSURE_COMPONENTS,
    IMPACT_BY_RULE,
    RESOURCE_BY_RULE,
    band_for_score,
)
from src.aws_security.schemas import COLLECTOR_OPERATIONS, FORBIDDEN_OPERATIONS

ROOT = Path(__file__).resolve().parents[2]
PREP = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "ec2_preparation"
SCOPE = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "ec2_experiment_scope.json"
SPECIFICATIONS = PREP / "ec2_fixture_specifications.json"
EXPECTED = PREP / "ec2_expected_outcomes.json"
HASH_MANIFEST = ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv"
S3_MANIFEST = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "s3_completed_research_hashes.csv"
VPC_A_MANIFEST = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_exp_a_evidence_hashes.csv"
VPC_COMPLETED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_completed_evaluation_hashes.csv"
EC2_CONTROLLED = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
EC2_INTEGRITY = EC2_CONTROLLED / "ec2_research_integrity_manifest.csv"
EC2_COMPLETED = EC2_CONTROLLED / "ec2_completed_evaluation_hashes.csv"
EC2_EVALUATION = EC2_CONTROLLED / "ec2_final_evaluation"
VPC_A_RUN = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_runs" / "EXP-VPC-A" / "20261207T231209Z"
ACCOUNT = "123456789012"
INSTANCE_ID = "i-0ec2a00000000001"
LIVE_EXPECTED_PATH = PREP / "ec2_live_baseline_expected.json"
EC2_A_RUN = (
    ROOT
    / "research_results"
    / "aws_multiservice"
    / "controlled_experiments"
    / "ec2_runs"
    / "EXP-EC2-A"
    / "20261208T203209Z"
)
EC2_A_EVIDENCE_HASHES = {
    "actual_rule_outcomes.csv": "a07ee869680a8165b33c81d155e8a9179dd0aae6db4634152134d6cf81edf3a6",
    "api_performance.csv": "4e473a4225bcc0478028a022320e75457313e23ccc93346b5669468cc3314f68",
    "configuration_evidence.json": "1f1644c315bc952712ebf9a22602f048f111c250e2323cd2b4b1dda5b7566982",
    "execution_summary.json": "a088bd97b3cfbde7286b584bfd80fc91465f55814492e7b2d5ac581d652fbf96",
    "expected_vs_actual.csv": "bd69b0420ba3ffdd93c14567d2ec916236b57d949f56d92d29d92f72d280afc9",
    "isolation_verification.json": "8109fac2d1d21e385a0dfc7e3c1b4a7c461515a2014e0ba5e095a3d1401de71c",
    "risk_findings.csv": "e6e53fc07ac05e87cdda5a195c42d3395835c79b7067dda4890e2137206f6a50",
}
NOT_CALLED = (
    "not called: RunInstances, TerminateInstances, CreateVolume, AllocateAddress, "
    "DescribeImages, DescribeInstanceCreditSpecifications, DescribeInstanceAttribute, "
    "DescribeRouteTables, or any KMS call"
)


class Creds:
    access_key = "ASIATESTTESTTESTTEST"
    token = "temporary-session-token"


class RaisingFactory:
    def __call__(self, **_kwargs):
        raise AssertionError("session created")


class FakeSession:
    def __init__(self, region="eu-west-2", user="dissertation-scanner"):
        self.region_name = region
        self.user = user
        self.sts_calls = 0

    def client(self, name, **_kwargs):
        assert name == "sts"
        return self

    def get_caller_identity(self):
        self.sts_calls += 1
        return {
            "Arn": f"arn:aws:iam::{ACCOUNT}:user/{self.user}",
            "Account": ACCOUNT,
            "UserId": "AIDATESTTESTTESTTEST",
        }


class FakeEc2:
    def __init__(self, error=None, public_ip=None, hop_limit=1, open_group=False, instance_id=INSTANCE_ID):
        self.error = error
        self.public_ip = public_ip
        self.hop_limit = hop_limit
        self.open_group = open_group
        self.instance_id = instance_id
        self.calls = []

    def describe_instances(self, **kwargs):
        self.calls.append(("describe_instances", kwargs))
        assert kwargs.get("InstanceIds") == [self.instance_id]
        assert "Filters" not in kwargs
        if self.error:
            raise self.error
        instance = {
            "InstanceId": self.instance_id,
            "InstanceType": "t3.micro",
            "ImageId": "ami-ec2lab",
            "SubnetId": "subnet-ec2lab",
            "VpcId": "vpc-07a1eb52264a86536",
            "Tags": [{"Key": "Name", "Value": "dissertation-ec2-security-lab"}],
            "SecurityGroups": [{"GroupId": GROUP_ID, "GroupName": "dissertation-vpc-security-lab"}],
            "Monitoring": {"State": "disabled"},
            "MetadataOptions": {
                "HttpTokens": "required",
                "HttpEndpoint": "enabled",
                "HttpPutResponseHopLimit": self.hop_limit,
            },
            "BlockDeviceMappings": [
                {"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": "vol-ec2labbaseline", "DeleteOnTermination": True}}
            ],
            "NetworkInterfaces": [],
        }
        if self.public_ip:
            instance["PublicIpAddress"] = self.public_ip
        return {"Reservations": [{"Instances": [instance]}]}

    def describe_volumes(self, **kwargs):
        self.calls.append(("describe_volumes", kwargs))
        assert kwargs.get("VolumeIds") == ["vol-ec2labbaseline"]
        return {
            "Volumes": [
                {
                    "VolumeId": "vol-ec2labbaseline",
                    "Encrypted": True,
                    "Size": 8,
                    "VolumeType": "gp3",
                    "KmsKeyId": f"arn:aws:kms:eu-west-2:{ACCOUNT}:key/ec2lab",
                }
            ]
        }

    def describe_security_groups(self, **kwargs):
        self.calls.append(("describe_security_groups", kwargs))
        assert kwargs.get("GroupIds") == [GROUP_ID]
        permissions = []
        if self.open_group:
            permissions = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [], "UserIdGroupPairs": [], "PrefixListIds": []}]
        return {
            "SecurityGroups": [
                {
                    "GroupId": GROUP_ID,
                    "GroupName": "dissertation-vpc-security-lab",
                    "VpcId": "vpc-07a1eb52264a86536",
                    "Description": "research group",
                    "IpPermissions": [],
                    "IpPermissionsEgress": permissions,
                }
            ]
        }

    def describe_vpcs(self, **_kwargs):
        self.calls.append(("describe_vpcs", {}))
        return {"Vpcs": [{"VpcId": "vpc-07a1eb52264a86536", "CidrBlock": "10.0.0.0/16"}]}

    def describe_network_interfaces(self, **kwargs):
        self.calls.append(("describe_network_interfaces", kwargs))
        assert kwargs.get("Filters") == [{"Name": "group-id", "Values": [GROUP_ID]}]
        return {"NetworkInterfaces": [{"NetworkInterfaceId": "eni-ec2lab", "Attachment": {"InstanceId": self.instance_id}}]}

    def run_instances(self, **_kwargs):
        self.calls.append(("run_instances", {}))
        raise AssertionError("run_instances was called")


def denied(operation):
    return ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}}, operation)


def approved_scope(instance_ids=None, experiment="EXP-EC2-A"):
    scope = load_json(SCOPE)
    scope["operator_approved"] = True
    scope["live_execution_authorised"] = True
    scope["instance_ids"] = [INSTANCE_ID] if instance_ids is None else instance_ids
    scope["authorised_live_case"] = experiment
    return scope


def read_live(directory: Path) -> str:
    return "\n".join(path.read_text(encoding="utf-8") for path in directory.rglob("*") if path.is_file())


def formula(rule_id: str, exposure: str | None, finding_class: str) -> tuple[int, str, bool]:
    total = DEFAULT_WEIGHTS[IMPACT_BY_RULE[rule_id]] + DEFAULT_WEIGHTS[RESOURCE_BY_RULE[rule_id]]
    mapped = EXPOSURE_COMPONENTS.get(exposure or "")
    if mapped:
        total += DEFAULT_WEIGHTS[mapped]
    cap = CLASS_SCORE_CAPS[finding_class]
    score = min(total, cap, 100)
    return score, band_for_score(score), total > cap


def by_rule(rows):
    return {(row["rule_id"], row["resource_id"]): row for row in rows}


def test_ground_truth_is_independent_of_the_detector():
    source = (PREP / "build_ec2_ground_truth.py").read_text(encoding="utf-8")
    assert "from src.aws_security.ec2_checks" not in source
    assert "import evaluate_ec2" not in source
    assert "apply_severity(" not in source
    specifications = load_json(SPECIFICATIONS)
    expected = load_json(EXPECTED)
    assert specifications["label"].startswith("EC2 FIXTURE SPECIFICATIONS")
    assert expected["label"].startswith("INDEPENDENT EC2 GROUND TRUTH")
    assert {item["case_id"] for item in specifications["cases"]} == {item["case_id"] for item in expected["cases"]}


def test_every_hand_specified_outcome_matches_the_detector_and_the_weights():
    specifications = {item["case_id"]: item for item in load_json(SPECIFICATIONS)["cases"]}
    non_binary = {"UNKNOWN", "ERROR", "NOT_APPLICABLE"}
    for document in load_json(EXPECTED)["cases"]:
        actual = by_rule(evaluate_case(specifications[document["case_id"]]))
        compared = compare_case(list(actual.values()), document["expected"])
        assert {(row["rule_id"], row["resource_id"]) for row in document["expected"]} == set(actual)
        for expected in document["expected"]:
            found = actual[(expected["rule_id"], expected["resource_id"])]
            assert found["assessment_status"] == expected["status"]
            assert found["finding_class"] == expected["finding_class"]
            assert found["priority_band"] == expected["priority_band"]
            if expected["priority_score"] is None:
                assert found["priority_score"] is None
            else:
                score, band, capped = formula(expected["rule_id"], expected["exposure"], expected["finding_class"])
                assert expected["priority_score"] == score
                assert found["priority_score"] == score
                assert found["priority_band"] == band
                assert capped is False
                assert found["priority_cap_applied"] == ""
            if expected["exposure"] is not None:
                assert found["exposure"] == expected["exposure"]
            elif expected["status"] == "PASS":
                assert found["exposure"] == "none"
            elif expected["status"] == "NOT_APPLICABLE":
                assert found["exposure"] == "none"
            else:
                assert found["exposure"] == "unknown"
            if expected["status"] in non_binary:
                assert found["assessment_status"] != "PASS"
        for row in compared:
            if row["metrics_inclusion"] == "excluded":
                assert row["actual_status"] in non_binary
                assert row["classification"] == ""
            else:
                assert row["classification"] in {"TP", "TN"}


def test_registered_predicate_cases():
    specifications = {item["case_id"]: item for item in load_json(SPECIFICATIONS)["cases"]}

    def status(case_id, rule_id):
        rows = evaluate_case(specifications[case_id])
        return [row for row in rows if row["rule_id"] == rule_id]

    hop = status("EXP-EC2-D", "EC2-001")
    assert hop[0]["assessment_status"] == "PASS"
    disabled = status("EXP-EC2-C", "EC2-001")
    assert specifications["EXP-EC2-C"]["instance"]["metadata_http_tokens"] == "optional"
    assert disabled[0]["assessment_status"] == "PASS"
    loopback = status("EXP-EC2-U", "EC2-003")[0]
    site_local = status("EXP-EC2-X", "EC2-003")[0]
    assert loopback["assessment_status"] == "FAIL"
    assert site_local["assessment_status"] == "FAIL"
    assert loopback["exposure"] == "contextual_public_ipv6"
    assert site_local["exposure"] == "contextual_public_ipv6"
    local = status("EXP-EC2-K", "EC2-003")[0]
    assert local["assessment_status"] == "PASS"
    public = status("EXP-EC2-L", "EC2-003")[0]
    assert public["finding_class"] == "contextual_indicator"
    assert public["priority_score"] == 23
    combined = evaluate_case(specifications["EXP-EC2-O"])
    scores = {row["rule_id"]: row["priority_score"] for row in combined}
    assert scores == {"EC2-001": 33, "EC2-002": 30, "EC2-003": 23}
    mixed = status("EXP-EC2-G", "EC2-002")
    assert {row["resource_id"]: row["assessment_status"] for row in mixed} == {
        "vol-ec2labencrypted": "PASS",
        "vol-ec2labcleartext": "FAIL",
    }
    denied_volumes = status("EXP-EC2-J", "EC2-002")
    assert denied_volumes[0]["resource_id"] == specifications["EXP-EC2-J"]["instance"]["instance_id"]
    assert denied_volumes[0]["assessment_status"] == "ERROR"
    empty = status("EXP-EC2-S", "EC2-001")
    assert empty[0]["assessment_status"] == "NOT_APPLICABLE"
    assert empty[0]["resource_id"] == "authorised-scope"
    unauthorised = status("EXP-EC2-T", "EC2-003")
    assert unauthorised[0]["assessment_status"] == "UNKNOWN"
    section_error = status("EXP-EC2-R", "EC2-002")
    assert section_error[0]["assessment_status"] == "ERROR"
    assert section_error[0]["resource_id"] == "authorised-scope"
    missing = status("EXP-EC2-Q", "EC2-001")
    assert missing[0]["assessment_status"] == "UNKNOWN"
    text_encryption = status("EXP-EC2-W", "EC2-002")[0]
    assert text_encryption["assessment_status"] == "UNKNOWN"
    assert specifications["EXP-EC2-W"]["instance"]["volumes"][0]["encrypted"] == "true"


def test_checked_in_scope_stays_closed():
    scope = load_json(SCOPE)
    assert scope["operator_approved"] is False
    assert scope["live_execution_authorised"] is False
    assert scope["instance_ids"] == []
    assert scope["authorised_live_case"] == "EXP-EC2-A"
    assert scope["region"] == "eu-west-2"
    assert validate_scope(scope) == []
    assert live_expected_problems(load_json(LIVE_EXPECTED_PATH)) == []
    assert load_json(LIVE_EXPECTED_PATH)["expected"] == LIVE_EXPECTED
    assert load_json(LIVE_EXPECTED_PATH)["instance_id"] is None
    assert "EXP-EC2-B" in scope["offline_only_cases"]
    assert "EXP-EC2-A" not in scope["offline_only_cases"]
    for name in ("vpc_experiment_scope.json", "s3_experiment_scope.json"):
        other = load_json(SCOPE.parent / name)
        assert other["operator_approved"] is False
    proposed = load_json(ROOT / "research_results" / "aws_multiservice" / "proposed_live_scope.json")
    assert proposed["operator_approved"] is False


def test_dry_run_makes_no_session_and_unapproved_execute_is_refused(capsys):
    factory = RaisingFactory()
    code = main(["--scope", str(SCOPE)], session_factory=factory)
    assert code == 0
    assert "No AWS calls were made." in capsys.readouterr().out
    code = main(["--scope", str(SCOPE), "--execute", "--experiment", "EXP-EC2-A"], session_factory=factory)
    assert code == 2
    assert "No AWS calls were made." in capsys.readouterr().out


def _run_scope(scope, extra, factory, directory: Path) -> int:
    path = directory / "scope.json"
    path.write_text(json.dumps(scope), encoding="utf-8")
    return main(
        ["--scope", str(path), "--ground-truth", str(LIVE_EXPECTED_PATH), *extra],
        session_factory=factory,
    )


def test_empty_instance_scope_reports_that_no_instance_is_registered(capsys):
    lines = plan_lines(load_json(SCOPE), experiment_id=None, execute=False)
    assert lines == [
        "offline fixtures use evaluate_ec2 and apply_severity and are outside this AWS read",
        "no EC2 instance is registered in the loaded scope",
        "selected experiment: not selected",
        "operator approval: not approved",
        "live execution authorisation: not authorised",
        "execution mode: dry run",
        "AWS API calls: not permitted",
        "positive misconfiguration cases remain restricted to offline fixtures",
        "sts:GetCallerIdentity for dissertation-scanner is not called in this run",
        "ec2:DescribeInstances is not called in this run",
        "ec2:DescribeVolumes is not called in this run",
        "ec2:DescribeSecurityGroups, ec2:DescribeVpcs and ec2:DescribeNetworkInterfaces are not called in this run",
        NOT_CALLED,
    ]
    code = main(["--scope", str(SCOPE), "--ground-truth", str(LIVE_EXPECTED_PATH)], session_factory=RaisingFactory())
    assert code == 0
    output = capsys.readouterr().out
    assert "no EC2 instance is registered in the loaded scope" in output
    assert "execution mode: dry run" in output
    assert "AWS API calls: not permitted" in output
    assert "Dry run only. No AWS calls were made." in output
    assert "no live instance is named in the checked-in scope" not in output


def test_approved_empty_instance_list_still_refuses_a_live_read(capsys, tmp_path):
    scope = approved_scope(instance_ids=[])
    lines = plan_lines(
        scope,
        experiment_id="EXP-EC2-A",
        execute=True,
        confirmation=CONFIRMATION_PHRASE,
        expected_account_id=ACCOUNT,
    )
    assert "no EC2 instance is registered in the loaded scope" in lines
    assert "operator approval: approved" in lines
    assert "live execution authorisation: authorised" in lines
    assert "execution mode: live" in lines
    assert "AWS API calls: not permitted" in lines
    assert "selected experiment: EXP-EC2-A" in lines
    code = _run_scope(
        scope,
        ["--execute", "--experiment", "EXP-EC2-A", "--confirm", CONFIRMATION_PHRASE, "--expected-account-id", ACCOUNT],
        RaisingFactory(),
        tmp_path,
    )
    assert code == 2
    output = capsys.readouterr().out
    assert "no EC2 instance is registered in the loaded scope" in output
    assert "Execution refused. No AWS calls were made." in output
    assert "exactly one explicit instance id" in output


def test_registered_instance_scope_names_the_instance_and_keeps_a_dry_run_closed(capsys, tmp_path):
    scope = approved_scope()
    assert execution_blockers(
        scope,
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        experiment_id="EXP-EC2-A",
    ) == []
    lines = plan_lines(
        scope,
        experiment_id="EXP-EC2-A",
        execute=False,
        confirmation=CONFIRMATION_PHRASE,
        expected_account_id=ACCOUNT,
    )
    assert lines[1] == f"registered EC2 instance: {INSTANCE_ID}"
    assert lines[2] == "selected experiment: EXP-EC2-A"
    assert lines[3] == "operator approval: approved"
    assert lines[4] == "live execution authorisation: authorised"
    assert lines[5] == "execution mode: dry run"
    assert lines[6] == "AWS API calls: not permitted"
    assert lines[7] == "positive misconfiguration cases remain restricted to offline fixtures"
    assert "is permitted for this live read" not in "\n".join(lines)
    code = _run_scope(
        scope,
        ["--experiment", "EXP-EC2-A", "--confirm", CONFIRMATION_PHRASE, "--expected-account-id", ACCOUNT],
        RaisingFactory(),
        tmp_path,
    )
    assert code == 0
    output = capsys.readouterr().out
    assert f"registered EC2 instance: {INSTANCE_ID}" in output
    assert "execution mode: dry run" in output
    assert "AWS API calls: not permitted" in output
    assert "Dry run only. No AWS calls were made." in output
    assert "no live instance is named in the checked-in scope" not in output
    assert "is permitted for this live read" not in output


def test_live_execution_plan_with_mocked_clients_reflects_the_registered_scope(capsys, tmp_path):
    holder = {}

    class PreparedFactory:
        def __call__(self, **kwargs):
            assert kwargs["region_name"] == "eu-west-2"
            session = FakeSession()
            session.ec2 = FakeEc2()
            holder["session"] = session
            holder["ec2"] = session.ec2

            def client(name, **_kwargs):
                if name == "sts":
                    return session
                if name == "ec2":
                    return session.ec2
                raise AssertionError(name)

            session.client = client
            session.get_credentials = lambda: session
            session.get_frozen_credentials = lambda: Creds()
            return session

    scope = approved_scope()
    code = _run_scope(
        scope,
        [
            "--execute",
            "--experiment",
            "EXP-EC2-A",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--output-dir",
            str(tmp_path / "runs"),
        ],
        PreparedFactory(),
        tmp_path,
    )
    assert code == 0
    output = capsys.readouterr().out
    assert f"registered EC2 instance: {INSTANCE_ID}" in output
    assert "selected experiment: EXP-EC2-A" in output
    assert "operator approval: approved" in output
    assert "live execution authorisation: authorised" in output
    assert "execution mode: live" in output
    assert "AWS API calls: permitted" in output
    assert f"ec2:DescribeInstances filtered to {INSTANCE_ID} is permitted for this live read" in output
    assert "positive misconfiguration cases remain restricted to offline fixtures" in output
    assert "no live instance is named in the checked-in scope" not in output
    assert "Valid for accuracy evaluation: True" in output
    assert holder["session"].sts_calls == 1
    assert [name for name, _kwargs in holder["ec2"].calls] == [
        "describe_instances",
        "describe_volumes",
        "describe_security_groups",
        "describe_vpcs",
        "describe_network_interfaces",
    ]


def test_missing_operator_approval_is_shown_and_makes_no_aws_call(capsys, tmp_path):
    scope = approved_scope()
    scope["operator_approved"] = False
    lines = plan_lines(
        scope,
        experiment_id="EXP-EC2-A",
        execute=True,
        confirmation=CONFIRMATION_PHRASE,
        expected_account_id=ACCOUNT,
    )
    assert f"registered EC2 instance: {INSTANCE_ID}" in lines
    assert "operator approval: not approved" in lines
    assert "live execution authorisation: authorised" in lines
    assert "execution mode: live" in lines
    assert "AWS API calls: not permitted" in lines
    assert "positive misconfiguration cases remain restricted to offline fixtures" in lines
    code = _run_scope(
        scope,
        ["--execute", "--experiment", "EXP-EC2-A", "--confirm", CONFIRMATION_PHRASE, "--expected-account-id", ACCOUNT],
        RaisingFactory(),
        tmp_path,
    )
    assert code == 2
    output = capsys.readouterr().out
    assert "operator approval: not approved" in output
    assert "AWS API calls: not permitted" in output
    assert "Execution refused. No AWS calls were made." in output
    assert "operator_approved is not true" in output


def test_missing_live_execution_authorisation_is_shown_and_makes_no_aws_call(capsys, tmp_path):
    scope = approved_scope()
    scope["live_execution_authorised"] = False
    lines = plan_lines(
        scope,
        experiment_id="EXP-EC2-A",
        execute=True,
        confirmation=CONFIRMATION_PHRASE,
        expected_account_id=ACCOUNT,
    )
    assert f"registered EC2 instance: {INSTANCE_ID}" in lines
    assert "operator approval: approved" in lines
    assert "live execution authorisation: not authorised" in lines
    assert "selected experiment: EXP-EC2-A" in lines
    assert "execution mode: live" in lines
    assert "AWS API calls: not permitted" in lines
    code = _run_scope(
        scope,
        ["--execute", "--experiment", "EXP-EC2-A", "--confirm", CONFIRMATION_PHRASE, "--expected-account-id", ACCOUNT],
        RaisingFactory(),
        tmp_path,
    )
    assert code == 2
    output = capsys.readouterr().out
    assert "live execution authorisation: not authorised" in output
    assert "AWS API calls: not permitted" in output
    assert "Execution refused. No AWS calls were made." in output
    assert "live_execution_authorised is not true" in output


def test_execution_plan_messages_follow_the_loaded_scope():
    source = (ROOT / "src" / "aws_security" / "ec2_experiment.py").read_text(encoding="utf-8")
    assert "no live instance is named in the checked-in scope" not in source
    several = approved_scope(instance_ids=[INSTANCE_ID, "i-0123456789abcdef0"])
    several_lines = plan_lines(
        several,
        experiment_id="EXP-EC2-A",
        execute=True,
        confirmation=CONFIRMATION_PHRASE,
        expected_account_id=ACCOUNT,
    )
    assert several_lines[1] == "the loaded scope does not register exactly one EC2 instance id"
    assert "AWS API calls: not permitted" in several_lines
    assert not any(line.startswith("registered EC2 instance:") for line in several_lines)
    opened = approved_scope()
    opened["authorised_live_case"] = "EXP-EC2-L"
    opened["offline_only_cases"] = [item for item in opened["offline_only_cases"] if item != "EXP-EC2-L"]
    opened_lines = plan_lines(opened, experiment_id="EXP-EC2-L", execute=False)
    assert "positive misconfiguration cases are not restricted to offline fixtures" in opened_lines
    assert "execution mode: dry run" in opened_lines
    assert "AWS API calls: not permitted" in opened_lines
    assert "selected experiment: EXP-EC2-L" in opened_lines


def test_approved_execute_uses_the_injected_session_and_writes_evidence(capsys, tmp_path):
    prepared = {"calls": 0}

    class PreparedFactory:
        def __call__(self, **kwargs):
            prepared["calls"] += 1
            assert kwargs["region_name"] == "eu-west-2"
            session = FakeSession()
            session.ec2 = FakeEc2()

            def client(name, **_kwargs):
                if name == "sts":
                    return session
                if name == "ec2":
                    return session.ec2
                raise AssertionError(name)

            session.client = client
            session.get_credentials = lambda: session
            session.get_frozen_credentials = lambda: Creds()
            return session

    path = tmp_path / "approved_scope.json"
    path.write_text(json.dumps(approved_scope()), encoding="utf-8")
    code = main(
        [
            "--scope",
            str(path),
            "--execute",
            "--experiment",
            "EXP-EC2-A",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--output-dir",
            str(tmp_path / "runs"),
            "--ground-truth",
            str(LIVE_EXPECTED_PATH),
        ],
        session_factory=PreparedFactory(),
    )
    assert code == 0
    assert prepared["calls"] == 1
    assert "Valid for accuracy evaluation: True" in capsys.readouterr().out
    summaries = list((tmp_path / "runs").rglob("execution_summary.json"))
    assert len(summaries) == 1
    summary = json.loads(summaries[0].read_text(encoding="utf-8"))
    assert summary["valid_for_accuracy"] is True
    assert summary["offline_fixtures_combined"] is False
    assert "run_instances" not in summaries[0].parent.joinpath("api_performance.csv").read_text(encoding="utf-8")


def test_live_read_refuses_an_empty_list_and_an_offline_case():
    scope = approved_scope(instance_ids=[])
    called = {"count": 0}

    def factory():
        called["count"] += 1
        return {"ec2": FakeEc2()}

    empty = execute_ec2_read(
        scope,
        experiment_id="EXP-EC2-A",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=FakeSession(),
        credentials=Creds(),
        client_factory=factory,
    )
    assert empty["executed"] is False
    assert called["count"] == 0
    offline = execute_ec2_read(
        approved_scope(),
        experiment_id="EXP-EC2-B",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=FakeSession(),
        credentials=Creds(),
        client_factory=factory,
    )
    assert offline["executed"] is False
    assert any("offline fixture" in item for item in offline["blockers"])
    assert called["count"] == 0
    assert execution_blockers(load_json(SCOPE), expected_account_id=ACCOUNT, confirmation=CONFIRMATION_PHRASE, experiment_id="EXP-EC2-A")


def test_injected_secure_instance_passes_and_a_denial_is_not_a_pass(tmp_path):
    client = FakeEc2()
    report = execute_ec2_read(
        approved_scope(),
        experiment_id="EXP-EC2-A",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=FakeSession(),
        credentials=Creds(),
        client_factory=lambda: {"ec2": client},
        output_dir=tmp_path / "secure",
        run_stamp="20261208T000000Z",
    )
    assert [row["assessment_status"] for row in report["outcomes"]] == ["PASS", "PASS", "PASS"]
    assert report["valid_for_accuracy"] is True
    names = [name for name, _kwargs in client.calls]
    assert names == [
        "describe_instances",
        "describe_volumes",
        "describe_security_groups",
        "describe_vpcs",
        "describe_network_interfaces",
    ]
    assert "run_instances" not in names
    evidence = tmp_path / "secure" / "EXP-EC2-A" / "20261208T000000Z"
    text = read_live(evidence)
    assert ACCOUNT not in text
    assert "AKIA" not in text
    assert SUBNET_DEVIATION in text
    assert "private subnet" not in text.lower()
    assert HISTORICAL_VPC_RUN in text
    assert "historical_evidence_modified" in text
    compared = list(csv.DictReader((evidence / "expected_vs_actual.csv").open(encoding="utf-8")))
    assert [row["classification"] for row in compared] == ["TN", "TN", "TN"]
    denied_client = FakeEc2(error=denied("DescribeInstances"))
    denied_report = execute_ec2_read(
        approved_scope(),
        experiment_id="EXP-EC2-A",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=FakeSession(),
        credentials=Creds(),
        client_factory=lambda: {"ec2": denied_client},
        output_dir=tmp_path / "denied",
        run_stamp="20261208T000001Z",
    )
    assert denied_report["outcomes"]
    assert {row["assessment_status"] for row in denied_report["outcomes"]} == {"ERROR"}
    assert denied_report["valid_for_accuracy"] is False
    assert "run_instances" not in [name for name, _kwargs in denied_client.calls]
    assert "describe_volumes" not in [name for name, _kwargs in denied_client.calls]
    assert "describe_security_groups" not in [name for name, _kwargs in denied_client.calls]


def test_baseline_gate_rejects_a_public_address_an_open_group_and_a_higher_hop_limit(tmp_path):
    public = FakeEc2(public_ip="203.0.113.10")
    public_report = execute_ec2_read(
        approved_scope(),
        experiment_id="EXP-EC2-A",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=FakeSession(),
        credentials=Creds(),
        client_factory=lambda: {"ec2": public},
        output_dir=tmp_path / "public",
        run_stamp="20261208T000002Z",
    )
    assert public_report["valid_for_accuracy"] is False
    assert any(row["rule_id"] == "EC2-003" and row["assessment_status"] == "FAIL" for row in public_report["outcomes"])
    opened = FakeEc2(open_group=True)
    opened_report = execute_ec2_read(
        approved_scope(),
        experiment_id="EXP-EC2-A",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=FakeSession(),
        credentials=Creds(),
        client_factory=lambda: {"ec2": opened},
        output_dir=tmp_path / "open",
        run_stamp="20261208T000003Z",
    )
    assert opened_report["valid_for_accuracy"] is False
    assert {row["assessment_status"] for row in opened_report["outcomes"]} == {"PASS"}
    hopped = FakeEc2(hop_limit=2)
    hopped_report = execute_ec2_read(
        approved_scope(),
        experiment_id="EXP-EC2-A",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=FakeSession(),
        credentials=Creds(),
        client_factory=lambda: {"ec2": hopped},
        output_dir=tmp_path / "hop",
        run_stamp="20261208T000004Z",
    )
    assert hopped_report["valid_for_accuracy"] is False
    assert any(row["rule_id"] == "EC2-001" and row["assessment_status"] == "PASS" for row in hopped_report["outcomes"])


def test_preserved_output_directories_are_refused_before_a_session(capsys, tmp_path):
    path = tmp_path / "approved_scope.json"
    path.write_text(json.dumps(approved_scope()), encoding="utf-8")
    blocked = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_runs"
    code = main(
        [
            "--scope",
            str(path),
            "--execute",
            "--experiment",
            "EXP-EC2-A",
            "--confirm",
            CONFIRMATION_PHRASE,
            "--expected-account-id",
            ACCOUNT,
            "--output-dir",
            str(blocked),
            "--ground-truth",
            str(LIVE_EXPECTED_PATH),
        ],
        session_factory=RaisingFactory(),
    )
    assert code == 2
    assert "No AWS calls were made." in capsys.readouterr().out


def test_local_timing_uses_the_documented_iteration_counts():
    case = load_json(SPECIFICATIONS)["cases"][0]
    measured = measure_case(case)
    assert measured["warmup_iterations"] == WARMUP_ITERATIONS == 5
    assert measured["measured_iterations"] == MEASURED_ITERATIONS == 30
    assert len(measured["samples"]) == 30
    assert "There were no AWS calls." in measured["timer_note"]


def test_output_directories_and_operations_stay_restricted():
    experiments = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments"
    assert output_directory_allowed(experiments / "vpc_runs" / "EXP-VPC-A", ROOT)
    assert output_directory_allowed(experiments / "final_evaluation", ROOT)
    assert output_directory_allowed(experiments / "ec2_offline_fixtures", ROOT)
    assert output_directory_allowed(experiments / "ec2_preparation", ROOT)
    assert "describe_instances" in COLLECTOR_OPERATIONS
    assert "describe_volumes" in COLLECTOR_OPERATIONS
    assert "run_instances" in FORBIDDEN_OPERATIONS
    assert "terminate_instances" in FORBIDDEN_OPERATIONS
    assert "create_volume" not in COLLECTOR_OPERATIONS
    assert "allocate_address" not in COLLECTOR_OPERATIONS
    assert redact_text(f"account {ACCOUNT} key AKIAIOSFODNN7EXAMPLE") == "account [account] key [access-key]"


def test_protected_research_and_completed_vpc_evaluation_hashes_match():
    rows = list(csv.DictReader(HASH_MANIFEST.open(encoding="utf-8")))
    assert len(rows) == 109
    for row in rows:
        path = ROOT / row["relative_path"]
        assert_locked_row(row["relative_path"], path.read_bytes(), row["sha256"], row["bytes"])
    recorded = list(csv.DictReader(S3_MANIFEST.open(encoding="utf-8")))
    assert len(recorded) == 61
    for row in recorded:
        path = ROOT / row["relative_path"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"], row["relative_path"]
        assert path.stat().st_size == int(row["bytes"])
    vpc_rows = list(csv.DictReader(VPC_A_MANIFEST.open(encoding="utf-8")))
    assert len(vpc_rows) == 7
    assert {row["relative_path"] for row in vpc_rows} == {
        (VPC_A_RUN / name).relative_to(ROOT).as_posix()
        for name in (
            "execution_summary.json",
            "actual_rule_outcomes.csv",
            "expected_vs_actual.csv",
            "risk_findings.csv",
            "api_performance.csv",
            "configuration_evidence.json",
            "isolation_verification.json",
        )
    }
    for row in vpc_rows:
        path = ROOT / row["relative_path"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"], row["relative_path"]
        assert path.stat().st_size == int(row["bytes"])
    completed = list(csv.DictReader(VPC_COMPLETED.open(encoding="utf-8")))
    prefixes = (
        ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_final_evaluation",
        ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_offline_fixtures",
    )
    present = {
        path.relative_to(ROOT).as_posix()
        for prefix in prefixes
        for path in prefix.rglob("*")
        if path.is_file()
    }
    assert present
    assert {row["relative_path"] for row in completed} == present
    assert VPC_COMPLETED.relative_to(ROOT).as_posix() not in present
    for row in completed:
        path = ROOT / row["relative_path"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"], row["relative_path"]
        assert path.stat().st_size == int(row["bytes"])
    assert not re.search(r"\b\d{12}\b", SCOPE.read_text(encoding="utf-8"))


def _detector_returning(failed_rules: set[str]):
    def evaluate(section, config):
        findings = detector_evaluate_ec2(section, config)
        return [replace(item, assessment_status="FAIL") if item.rule_id in failed_rules else item for item in findings]

    return evaluate


def _controlled_read(tmp_path: Path, client, stamp: str):
    return execute_ec2_read(
        approved_scope(),
        experiment_id="EXP-EC2-A",
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=FakeSession(),
        credentials=Creds(),
        client_factory=lambda: {"ec2": client},
        output_dir=tmp_path / stamp,
        run_stamp=stamp,
    )


def test_valid_secure_configuration_with_correct_predictions_stays_in_the_matrix(tmp_path):
    report = _controlled_read(tmp_path, FakeEc2(), "20261210T000001Z")
    coverage = report["assessment_coverage"]
    assert report["valid_for_accuracy"] is True
    assert report["invalid_reason"] == ""
    assert [row["classification"] for row in report["comparisons"]] == ["TN", "TN", "TN"]
    assert coverage["true_negatives"] == 3
    assert coverage["false_positives"] == 0
    assert coverage["binary_included"] == 3
    assert coverage["excluded"] == 0
    assert coverage["accuracy_percent"] == 100.0


def test_valid_secure_configuration_keeps_one_false_positive(tmp_path):
    with patch("src.aws_security.ec2_experiment.evaluate_ec2", _detector_returning({"EC2-003"})):
        report = _controlled_read(tmp_path, FakeEc2(), "20261210T000002Z")
    coverage = report["assessment_coverage"]
    assert report["valid_for_accuracy"] is True
    assert report["invalid_reason"] == ""
    by_rule = {row["rule_id"]: row for row in report["comparisons"]}
    assert by_rule["EC2-001"]["classification"] == "TN"
    assert by_rule["EC2-002"]["classification"] == "TN"
    assert by_rule["EC2-003"]["classification"] == "FP"
    assert by_rule["EC2-003"]["metrics_inclusion"] == "binary"
    assert by_rule["EC2-003"]["exclusion_reason"] == ""
    assert coverage == {
        "assessments": 3,
        "binary_included": 3,
        "excluded": 0,
        "true_positives": 0,
        "true_negatives": 2,
        "false_positives": 1,
        "false_negatives": 0,
        "accuracy_percent": 66.67,
        "exclusion_reasons": {},
    }


def test_valid_secure_configuration_keeps_multiple_false_positives(tmp_path):
    with patch("src.aws_security.ec2_experiment.evaluate_ec2", _detector_returning({"EC2-001", "EC2-003"})):
        report = _controlled_read(tmp_path, FakeEc2(), "20261210T000003Z")
    coverage = report["assessment_coverage"]
    assert report["valid_for_accuracy"] is True
    assert coverage["true_negatives"] == 1
    assert coverage["false_positives"] == 2
    assert coverage["false_negatives"] == 0
    assert coverage["binary_included"] == 3
    assert coverage["accuracy_percent"] == 33.33
    assert {row["classification"] for row in report["comparisons"]} == {"TN", "FP"}


def test_valid_positive_offline_fixture_keeps_a_false_negative():
    case_id = "EXP-EC2-L"
    specifications = {item["case_id"]: item for item in load_json(SPECIFICATIONS)["cases"]}
    expected_document = next(item for item in load_json(EXPECTED)["cases"] if item["case_id"] == case_id)
    expected_fail = next(row for row in expected_document["expected"] if row["rule_id"] == "EC2-003")
    assert expected_fail["status"] == "FAIL"
    assert expected_fail["metrics"] == "binary"
    detected = evaluate_case(specifications[case_id])
    assert next(row["assessment_status"] for row in detected if row["rule_id"] == "EC2-003") == "FAIL"
    substituted = []
    for row in detected:
        copied = dict(row)
        if copied["rule_id"] == "EC2-003":
            copied["assessment_status"] = "PASS"
        substituted.append(copied)
    compared = compare_case(substituted, expected_document["expected"])
    false_negative = next(row for row in compared if row["rule_id"] == "EC2-003")
    assert false_negative["expected_status"] == "FAIL"
    assert false_negative["actual_status"] == "PASS"
    assert false_negative["classification"] == "FN"
    assert false_negative["metrics_inclusion"] == "binary"
    assert false_negative["exclusion_reason"] == ""
    coverage = assessment_coverage(compared)
    assert coverage["false_negatives"] == 1
    assert coverage["binary_included"] == coverage["assessments"]
    stored = next(row for row in load_json(EXPECTED)["cases"] if row["case_id"] == case_id)
    assert next(row["status"] for row in stored["expected"] if row["rule_id"] == "EC2-003") == "FAIL"


def test_invalid_experimental_configuration_is_excluded_from_accuracy(tmp_path):
    report = _controlled_read(tmp_path, FakeEc2(public_ip="203.0.113.10"), "20261210T000004Z")
    assert report["valid_for_accuracy"] is False
    assert "A public IPv4 address is present." in report["invalid_reason"]
    assert "not all PASS" not in report["invalid_reason"]
    assert any(row["rule_id"] == "EC2-003" and row["assessment_status"] == "FAIL" for row in report["outcomes"])
    coverage = report["assessment_coverage"]
    assert coverage["binary_included"] == 0
    assert coverage["accuracy_percent"] is None
    assert coverage["false_positives"] == 0
    assert all(row["metrics_inclusion"] == "excluded" for row in report["comparisons"])
    assert all(row["classification"] == "" for row in report["comparisons"])
    assert all("A public IPv4 address is present." in row["exclusion_reason"] for row in report["comparisons"])


def test_missing_ground_truth_evidence_invalidates_the_experiment(tmp_path):
    class VolumeDenied(FakeEc2):
        def describe_volumes(self, **kwargs):
            self.calls.append(("describe_volumes", kwargs))
            raise denied("DescribeVolumes")

    report = _controlled_read(tmp_path, VolumeDenied(), "20261210T000005Z")
    assert report["valid_for_accuracy"] is False
    assert "Ground truth for EC2-002 cannot be established." in report["invalid_reason"]
    assert "not all PASS" not in report["invalid_reason"]
    assert report["assessment_coverage"]["binary_included"] == 0
    assert report["assessment_coverage"]["accuracy_percent"] is None


def test_api_collection_failure_is_invalid_and_keeps_the_error_outcome(tmp_path):
    report = _controlled_read(tmp_path, FakeEc2(error=denied("DescribeInstances")), "20261210T000006Z")
    assert report["valid_for_accuracy"] is False
    assert "Instance collection failed." in report["invalid_reason"]
    assert "not all PASS" not in report["invalid_reason"]
    assert {row["assessment_status"] for row in report["outcomes"]} == {"ERROR"}
    coverage = report["assessment_coverage"]
    assert coverage["binary_included"] == 0
    assert coverage["excluded"] == 3
    assert all(row["classification"] == "" for row in report["comparisons"])
    assert all("Instance collection failed." in row["exclusion_reason"] for row in report["comparisons"])


def test_unknown_and_not_applicable_have_explicit_exclusion_reasons():
    unknown = classify_binary_assessment("PASS", "UNKNOWN")
    error = classify_binary_assessment("FAIL", "ERROR")
    not_applicable = classify_binary_assessment("NOT_APPLICABLE", "NOT_APPLICABLE")
    assert unknown == {
        "classification": "",
        "metrics_inclusion": "excluded",
        "exclusion_reason": "UNKNOWN is excluded from the binary confusion matrix",
    }
    assert error["exclusion_reason"] == "ERROR is excluded from the binary confusion matrix"
    assert not_applicable["exclusion_reason"] == "NOT_APPLICABLE is excluded from the binary confusion matrix"
    specifications = {item["case_id"]: item for item in load_json(SPECIFICATIONS)["cases"]}
    expected = {item["case_id"]: item for item in load_json(EXPECTED)["cases"]}
    for case_id, status in (("EXP-EC2-E", "UNKNOWN"), ("EXP-EC2-S", "NOT_APPLICABLE")):
        compared = compare_case(evaluate_case(specifications[case_id]), expected[case_id]["expected"])
        matched = [row for row in compared if row["actual_status"] == status]
        assert matched
        assert all(row["metrics_inclusion"] == "excluded" and row["classification"] == "" for row in matched)
        assert all(status in row["exclusion_reason"] for row in matched)
        coverage = assessment_coverage(compared)
        assert coverage["excluded"] >= len(matched)
        assert status not in {row["classification"] for row in compared}


def test_incorrect_resource_identity_invalidates_the_read(tmp_path):
    class WrongInstance(FakeEc2):
        def describe_instances(self, **kwargs):
            payload = super().describe_instances(**kwargs)
            payload["Reservations"][0]["Instances"][0]["InstanceId"] = "i-0abc1234567890abc"
            return payload

    report = _controlled_read(tmp_path, WrongInstance(), "20261210T000007Z")
    assert report["valid_for_accuracy"] is False
    assert report["invalid_reason"] == "The collected instance id does not match the authorised instance."
    assert report["assessment_coverage"]["binary_included"] == 0
    assert report["assessment_coverage"]["accuracy_percent"] is None
    assert report["outcomes"]
    assert all("authorised instance" in row["exclusion_reason"] for row in report["comparisons"])


def test_missing_operator_approval_refuses_before_a_client_is_created(capsys, tmp_path):
    scope = approved_scope()
    scope["operator_approved"] = False
    code = _run_scope(
        scope,
        ["--execute", "--experiment", "EXP-EC2-A", "--confirm", CONFIRMATION_PHRASE, "--expected-account-id", ACCOUNT],
        RaisingFactory(),
        tmp_path,
    )
    assert code == 2
    output = capsys.readouterr().out
    assert "operator approval: not approved" in output
    assert "AWS API calls: not permitted" in output
    assert "No AWS calls were made." in output


def test_dry_run_with_a_closed_scope_makes_no_aws_call(capsys):
    code = main(
        ["--scope", str(SCOPE), "--experiment", "EXP-EC2-A", "--ground-truth", str(LIVE_EXPECTED_PATH)],
        session_factory=RaisingFactory(),
    )
    assert code == 0
    output = capsys.readouterr().out
    assert "execution mode: dry run" in output
    assert "AWS API calls: not permitted" in output
    assert "Dry run only. No AWS calls were made." in output
    assert load_json(SCOPE)["instance_ids"] == []
    assert load_json(SCOPE)["operator_approved"] is False
    assert load_json(SCOPE)["live_execution_authorised"] is False


def _offline_generator():
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "ec2_offline_generator_under_test",
        PREP / "run_ec2_offline_evaluation.py",
    )
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _detector_row(rule_id: str, resource_id: str, status: str, finding_class: str = "none", score=None) -> dict:
    return {
        "rule_id": rule_id,
        "resource_id": resource_id,
        "assessment_status": status,
        "finding_class": finding_class,
        "priority_score": score,
    }


def _registered_row(
    rule_id: str,
    resource_id: str,
    status: str,
    finding_class: str = "none",
    score=None,
    metrics: str = "binary",
) -> dict:
    return {
        "rule_id": rule_id,
        "resource_id": resource_id,
        "status": status,
        "finding_class": finding_class,
        "priority_score": score,
        "metrics": metrics,
    }


def test_binary_false_positive_is_included_and_does_not_block_generation(monkeypatch):
    generator = _offline_generator()
    monkeypatch.setattr(generator, "measure_case", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("timing")))
    expected = [
        _registered_row("EC2-001", "i-lab", "PASS"),
        _registered_row("EC2-002", "vol-lab", "PASS"),
        _registered_row("EC2-003", "i-lab", "PASS"),
    ]
    preserved = json.loads(json.dumps(expected))
    actual = [
        _detector_row("EC2-001", "i-lab", "PASS"),
        _detector_row("EC2-002", "vol-lab", "FAIL", "misconfiguration", 30),
        _detector_row("EC2-003", "i-lab", "PASS"),
    ]
    review = generator.partition_case_review("SYNTHETIC", actual, expected)
    assert review["schema_errors"] == []
    assert review["configuration_errors"] == []
    assert review["prediction_disagreements"] == [
        {
            "case_id": "SYNTHETIC",
            "rule_id": "EC2-002",
            "resource_id": "vol-lab",
            "expected_status": "PASS",
            "actual_status": "FAIL",
            "classification": "FP",
        }
    ]
    assert generator.review_blocks_generation([review]) is False
    compared = compare_case(actual, expected)
    included = [row for row in compared if row["metrics_inclusion"] == "binary"]
    coverage = assessment_coverage(compared)
    metrics = generator.binary_metrics(included)
    assert coverage == {
        "assessments": 3,
        "binary_included": 3,
        "excluded": 0,
        "true_positives": 0,
        "true_negatives": 2,
        "false_positives": 1,
        "false_negatives": 0,
        "accuracy_percent": 66.67,
        "exclusion_reasons": {},
    }
    assert metrics["false_positives"] == 1
    assert metrics["true_negatives"] == 2
    assert metrics["assessments_in_metrics"] == 3
    assert metrics["accuracy"] == 2 / 3
    assert expected == preserved


def test_binary_false_negative_keeps_the_expected_label_in_the_metrics(monkeypatch):
    generator = _offline_generator()
    monkeypatch.setattr(generator, "measure_case", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("timing")))
    expected = [_registered_row("EC2-003", "i-lab", "FAIL", "contextual_indicator", 23)]
    actual = [_detector_row("EC2-003", "i-lab", "PASS", "none", None)]
    review = generator.partition_case_review("SYNTHETIC", actual, expected)
    assert review["prediction_disagreements"][0]["classification"] == "FN"
    assert review["schema_errors"] == []
    assert review["configuration_errors"] == []
    assert generator.review_blocks_generation([review]) is False
    compared = compare_case(actual, expected)
    metrics = generator.binary_metrics(compared)
    assert metrics["false_negatives"] == 1
    assert metrics["assessments_in_metrics"] == 1
    assert metrics["accuracy"] == 0
    assert expected[0]["status"] == "FAIL"


def test_schema_mismatch_is_not_recorded_as_an_incorrect_prediction():
    generator = _offline_generator()
    expected = [_registered_row("EC2-001", "i-registered", "PASS")]
    actual = [_detector_row("EC2-001", "i-other", "FAIL", "misconfiguration", 33)]
    review = generator.partition_case_review("SYNTHETIC", actual, expected)
    assert review["schema_errors"]
    assert review["schema_errors"][0]["problem"] == "resource_set_mismatch"
    assert review["prediction_disagreements"] == []
    assert review["configuration_errors"] == []
    assert generator.review_blocks_generation([review]) is True
    compared = compare_case(actual, expected)
    assert compared[0]["classification"] == ""
    assert compared[0]["metrics_inclusion"] == "excluded"


def test_matching_label_with_a_different_score_is_a_configuration_error():
    generator = _offline_generator()
    expected = [_registered_row("EC2-001", "i-lab", "FAIL", "misconfiguration", 33)]
    actual = [_detector_row("EC2-001", "i-lab", "FAIL", "misconfiguration", 99)]
    review = generator.partition_case_review("SYNTHETIC", actual, expected)
    assert review["prediction_disagreements"] == []
    assert review["configuration_errors"][0]["problem"] == "priority_score"
    assert generator.review_blocks_generation([review]) is True
    assert compare_case(actual, expected)[0]["classification"] == "TP"


def test_non_binary_disagreement_has_an_explicit_exclusion_reason(monkeypatch):
    generator = _offline_generator()
    monkeypatch.setattr(generator, "measure_case", lambda *args, **kwargs: (_ for _ in ()).throw(AssertionError("timing")))
    expected = [_registered_row("EC2-001", "i-lab", "FAIL", "misconfiguration", 33)]
    actual = [_detector_row("EC2-001", "i-lab", "UNKNOWN")]
    review = generator.partition_case_review("SYNTHETIC", actual, expected)
    assert review["prediction_disagreements"] == []
    assert review["configuration_errors"] == []
    assert "UNKNOWN" in review["non_binary_disagreements"][0]["exclusion_reason"]
    assert generator.review_blocks_generation([review]) is False
    coverage = assessment_coverage(compare_case(actual, expected))
    assert coverage["binary_included"] == 0
    assert coverage["excluded"] == 1
    assert coverage["false_positives"] == 0
    assert coverage["false_negatives"] == 0
    assert coverage["accuracy_percent"] is None


def test_saved_fixtures_have_no_prediction_disagreement_and_timings_are_not_rewritten():
    generator = _offline_generator()
    timing_path = (
        ROOT
        / "research_results"
        / "aws_multiservice"
        / "controlled_experiments"
        / "ec2_offline_fixtures"
        / "EXP-EC2-A"
        / "timing_samples.json"
    )
    before = hashlib.sha256(timing_path.read_bytes()).hexdigest()
    specifications = load_json(SPECIFICATIONS)
    expected_by_case = {item["case_id"]: item for item in load_json(EXPECTED)["cases"]}
    reviews = []
    for case in specifications["cases"]:
        actual = evaluate_case(case)
        reviews.append(generator.partition_case_review(case["case_id"], actual, expected_by_case[case["case_id"]]["expected"]))
    assert len(reviews) == 27
    assert generator.review_blocks_generation(reviews) is False
    assert sum(len(item["prediction_disagreements"]) for item in reviews) == 0
    assert sum(len(item["schema_errors"]) for item in reviews) == 0
    assert sum(len(item["configuration_errors"]) for item in reviews) == 0
    source = (PREP / "run_ec2_offline_evaluation.py").read_text(encoding="utf-8")
    assert source.index("if blocking:") < source.index("measured = measure_case")
    assert hashlib.sha256(timing_path.read_bytes()).hexdigest() == before


def test_preserved_exp_ec2_a_evidence_is_unchanged():
    present = {path.name for path in EC2_A_RUN.iterdir() if path.is_file()}
    assert present == set(EC2_A_EVIDENCE_HASHES)
    for name, digest in EC2_A_EVIDENCE_HASHES.items():
        path = EC2_A_RUN / name
        assert hashlib.sha256(path.read_bytes()).hexdigest() == digest
    text = (EC2_A_RUN / "execution_summary.json").read_text(encoding="utf-8")
    assert '"valid_for_accuracy": true' in text
    assert '"aws_call_count": 6' in text
    assert '"authentication_ms": 638.409' in text
    assert '"collection_ms": 588.203' in text
    assert '"verification_ms": 357.179' in text
    assert '"evaluation_ms": 0.056' in text
    assert '"scoring_ms": 0.054' in text
    assert '"end_to_end_ms": 1633.586' in text
    compared = list(csv.DictReader((EC2_A_RUN / "expected_vs_actual.csv").open(encoding="utf-8")))
    counts = {label: 0 for label in ("TN", "TP", "FP", "FN")}
    for row in compared:
        assert row["classification"] in counts
        counts[row["classification"]] += 1
    assert counts == {"TN": 3, "TP": 0, "FP": 0, "FN": 0}


def test_ec2_completed_evaluation_preserves_evidence_and_stays_closed():
    from PIL import Image as PILImage

    rows = list(csv.DictReader(EC2_INTEGRITY.open(encoding="utf-8")))
    assert len(rows) == 330
    assert not any(row["relative_path"].endswith("run_ec2_offline_evaluation.py") for row in rows)
    assert not any("ec2_final_evaluation/" in row["relative_path"] for row in rows)
    for row in rows:
        path = ROOT / row["relative_path"]
        assert_locked_row(row["relative_path"], path.read_bytes(), row["sha256"], row["bytes"])
    completed = list(csv.DictReader(EC2_COMPLETED.open(encoding="utf-8")))
    present = {path.relative_to(ROOT).as_posix() for path in EC2_EVALUATION.rglob("*") if path.is_file()}
    assert present
    assert {row["relative_path"] for row in completed} == present
    assert EC2_COMPLETED.relative_to(ROOT).as_posix() not in present
    for row in completed:
        path = ROOT / row["relative_path"]
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"], row["relative_path"]
        assert path.stat().st_size == int(row["bytes"])
    verification = list(csv.DictReader((EC2_EVALUATION / "protected_hash_verification.csv").open(encoding="utf-8")))
    assert len(verification) == 330
    assert all(row["match"] == "yes" for row in verification)
    scope = load_json(SCOPE)
    assert scope["operator_approved"] is False
    assert scope["live_execution_authorised"] is False
    assert scope["instance_ids"] == []
    facts = json.loads((EC2_EVALUATION / "evaluation_facts.json").read_text(encoding="utf-8"))
    assert facts["aws_calls_made_by_this_evaluation"] == 0
    assert facts["aws_resources_changed"] is False
    assert facts["historical_timing_benchmark_rerun"] is False
    assert facts["evidence_classes_pooled"] is False
    assert facts["live_valid_for_accuracy"] is True
    assert [facts[key] for key in ("live_true_positives", "live_true_negatives", "live_false_positives", "live_false_negatives")] == [0, 3, 0, 0]
    assert facts["live_aws_api_calls"] == 6
    assert facts["live_end_to_end_ms"] == "1633.586"
    assert facts["live_recall"] == "undefined"
    assert facts["live_precision"] == "undefined"
    assert facts["live_f1_score"] == "undefined"
    assert facts["live_false_negative_rate"] == "undefined"
    assert [facts[key] for key in ("offline_fixtures", "offline_assessments", "offline_binary_assessments", "offline_excluded_assessments")] == [27, 82, 58, 24]
    assert [facts[key] for key in ("offline_true_positives", "offline_true_negatives", "offline_false_positives", "offline_false_negatives")] == [11, 47, 0, 0]
    assert facts["risk_scores"] == [
        {"rule_id": "EC2-001", "score": 33, "band": "Medium", "finding_class": "misconfiguration"},
        {"rule_id": "EC2-002", "score": 30, "band": "Medium", "finding_class": "misconfiguration"},
        {"rule_id": "EC2-003", "score": 23, "band": "Low", "finding_class": "contextual_indicator"},
    ]
    for name in (
        "EC2_CONTROLLED_EXPERIMENT_EVALUATION.md",
        "EC2_CONTROLLED_EXPERIMENT_EVALUATION.pdf",
        "EC2_CRITICAL_ANALYSIS.md",
        "EC2_RESEARCH_LIMITATIONS.md",
        "EC2_REPRODUCIBILITY_GUIDE.md",
        "live_classification_metrics.csv",
        "offline_classification_metrics.csv",
        "per_rule_metrics.csv",
        "assessment_coverage.csv",
        "detection_time_summary.csv",
        "risk_prioritisation_results.csv",
        "evidence_inventory.csv",
        "protected_hash_verification.csv",
        "evaluation_facts.json",
        "generate_ec2_final_evaluation.py",
    ):
        assert (EC2_EVALUATION / name).is_file()
    for stem in (
        "fig_ec2_methodology",
        "fig_ec2_live_confusion_matrix",
        "fig_ec2_offline_confusion_matrix",
        "fig_ec2_per_rule_performance",
        "fig_ec2_live_detection_time",
        "fig_ec2_offline_processing_time",
        "fig_ec2_risk_prioritisation",
        "fig_ec2_assessment_coverage",
    ):
        png = EC2_EVALUATION / "figures" / f"{stem}.png"
        svg = EC2_EVALUATION / "figures" / f"{stem}.svg"
        assert png.is_file() and svg.is_file()
        with PILImage.open(png) as image:
            dpi = image.info.get("dpi")
            assert dpi is not None
            assert abs(dpi[0] - 300) <= 1 and abs(dpi[1] - 300) <= 1
    assert "boto3" not in (PREP / "run_ec2_offline_evaluation.py").read_text(encoding="utf-8")
    assert "boto3" not in (EC2_EVALUATION / "generate_ec2_final_evaluation.py").read_text(encoding="utf-8")
