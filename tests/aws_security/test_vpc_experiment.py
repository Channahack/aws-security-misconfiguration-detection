"""Offline tests for the controlled VPC security-group experiment."""

from __future__ import annotations

import csv
import hashlib
import json
import re
from pathlib import Path

from botocore.exceptions import ClientError

from tests.aws_security.dashboard_interface import assert_locked_row

from src.aws_security.network_checks import evaluate_network
from src.aws_security.risk_prioritisation import (
    CLASS_SCORE_CAPS,
    DEFAULT_WEIGHTS,
    EXPOSURE_COMPONENTS,
    IMPACT_BY_RULE,
    RESOURCE_BY_RULE,
    apply_severity,
    band_for_score,
)
from src.aws_security.schemas import COLLECTOR_OPERATIONS, EvaluationConfig, FORBIDDEN_OPERATIONS, section
from src.aws_security.vpc_experiment import (
    CONFIRMATION_PHRASE,
    EVIDENCE_LABEL,
    GROUP_ID,
    GROUP_NAME,
    OFFLINE_EVIDENCE_LABEL,
    VPC_ID,
    aggregate_experiments,
    evaluate_offline_fixture,
    execute_vpc_experiment,
    execution_blockers,
    load_json,
    main,
    validate_scope,
)

ROOT = Path(__file__).resolve().parents[2]
SCOPE = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_experiment_scope.json"
GROUND = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_expected_outcomes.json"
HASH_MANIFEST = ROOT / "backups" / "pre_aws_multiservice_20261206" / "protected_hashes_before.csv"
S3_MANIFEST = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "s3_completed_research_hashes.csv"
VPC_A_MANIFEST = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_exp_a_evidence_hashes.csv"
VPC_A_RUN = ROOT / "research_results" / "aws_multiservice" / "controlled_experiments" / "vpc_runs" / "EXP-VPC-A" / "20261207T231209Z"
ACCOUNT = "123456789012"
ACCOUNT_PATTERN = re.compile(r"\b\d{12}\b")


class Creds:
    access_key = "ASIATESTTESTTESTTEST"
    token = "temporary-session-token"


class RaisingFactory:
    def __call__(self, **_kwargs):
        raise AssertionError("session created")


class FakeSession:
    def __init__(self, account=ACCOUNT, user="dissertation-scanner", region="eu-west-2"):
        self.region_name = region
        self.account = account
        self.user = user
        self.sts_calls = 0

    def client(self, name, **_kwargs):
        assert name == "sts"
        return self

    def get_caller_identity(self):
        self.sts_calls += 1
        return {
            "Arn": f"arn:aws:iam::{self.account}:user/{self.user}",
            "Account": self.account,
            "UserId": "AIDAVPCSCANNEREXAMPLE",
        }


class FakeEc2:
    def __init__(self, group=None, interfaces=None, sg_error=None, eni_error=None, eni_page=None):
        self.group = group if group is not None else aws_group()
        self.interfaces = [] if interfaces is None else interfaces
        self.sg_error = sg_error
        self.eni_error = eni_error
        self.eni_page = eni_page
        self.calls = []

    def describe_security_groups(self, **kwargs):
        self.calls.append(("describe_security_groups", kwargs))
        if self.sg_error:
            raise self.sg_error
        assert kwargs["GroupIds"] == [GROUP_ID]
        return {"SecurityGroups": [self.group]}

    def describe_vpcs(self, **_kwargs):
        self.calls.append(("describe_vpcs", {}))
        return {"Vpcs": [{"VpcId": self.group["VpcId"], "CidrBlock": "10.0.0.0/16"}]}

    def describe_network_interfaces(self, **kwargs):
        self.calls.append(("describe_network_interfaces", kwargs))
        if self.eni_error:
            raise self.eni_error
        assert kwargs["Filters"] == [{"Name": "group-id", "Values": [GROUP_ID]}]
        if self.eni_page is not None:
            return self.eni_page
        return {"NetworkInterfaces": self.interfaces}


def aws_group(permissions=None, egress=None, name=GROUP_NAME, vpc=VPC_ID, group_id=GROUP_ID, description="research group"):
    return {
        "GroupId": group_id,
        "GroupName": name,
        "VpcId": vpc,
        "Description": description,
        "IpPermissions": permissions or [],
        "IpPermissionsEgress": egress or [],
    }


def world_rule(protocol, start=None, end=None):
    rule = {"IpProtocol": protocol, "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": [], "PrefixListIds": [], "UserIdGroupPairs": []}
    if start is not None:
        rule["FromPort"] = start
        rule["ToPort"] = end
    return rule


def denied(operation):
    return ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": "denied"}}, operation)


def run(tmp_path, ec2, experiment="EXP-VPC-A", session=None, factory=None):
    scope = load_json(SCOPE)
    scope["operator_approved"] = True
    used = factory or (lambda: {"ec2": ec2})
    return execute_vpc_experiment(
        scope,
        load_json(GROUND),
        experiment_id=experiment,
        expected_account_id=ACCOUNT,
        confirmation=CONFIRMATION_PHRASE,
        session=session or FakeSession(),
        credentials=Creds(),
        client_factory=used,
        output_dir=tmp_path,
        run_stamp="20261207T120000Z",
        client_source="injected_session",
    )


def read_outputs(tmp_path, experiment="EXP-VPC-A"):
    directory = tmp_path / experiment / "20261207T120000Z"
    summary = json.loads((directory / "execution_summary.json").read_text(encoding="utf-8"))
    isolation = json.loads((directory / "isolation_verification.json").read_text(encoding="utf-8"))
    compared = list(csv.DictReader((directory / "expected_vs_actual.csv").open(encoding="utf-8")))
    text = "\n".join(path.read_text(encoding="utf-8") for path in directory.iterdir())
    return directory, summary, isolation, compared, text


def formula_score(rule_id, exposure):
    total = (
        DEFAULT_WEIGHTS[EXPOSURE_COMPONENTS[exposure]]
        + DEFAULT_WEIGHTS[IMPACT_BY_RULE[rule_id]]
        + DEFAULT_WEIGHTS[RESOURCE_BY_RULE[rule_id]]
    )
    cap = CLASS_SCORE_CAPS["misconfiguration"]
    score = min(total, cap)
    return score, band_for_score(score), total > cap


def test_checked_in_scope_is_not_approved_and_only_baseline_is_observed():
    scope = load_json(SCOPE)
    truth = load_json(GROUND)
    assert scope["operator_approved"] is False
    assert validate_scope(scope) == []
    assert truth["experiments"]["EXP-VPC-A"]["observation_status"] == "observed"
    assert truth["experiments"]["EXP-VPC-A"]["expected"] == {"VPC-001": "PASS", "VPC-002": "PASS", "VPC-003": "PASS"}
    for experiment_id in ("EXP-VPC-B", "EXP-VPC-C", "EXP-VPC-D", "EXP-VPC-E"):
        assert truth["experiments"][experiment_id]["observation_status"] == "planned"
        assert truth["experiments"][experiment_id]["not_an_observed_fact"] is True
    screenshots = {item["path"]: item for item in truth["local_screenshots"]}
    assert (ROOT / "research_results/aws_multiservice/evidence/VPC/EXP_VPC_A_01_Baseline_Created.png").is_file()
    assert (ROOT / "research_results/aws_multiservice/evidence/VPC/EXP_VPC_A_03_Resource_Isolation.png").is_file()
    missing = screenshots["research_results/aws_multiservice/evidence/VPC/EXP_VPC_A_02_Research_Tags.png"]
    assert missing["present"] is False
    assert not (ROOT / missing["path"]).exists()
    published = "\n".join(
        path.read_text(encoding="utf-8")
        for path in (
            GROUND,
            SCOPE,
            ROOT / "research_results/aws_multiservice/controlled_experiments/VPC_EXPERIMENT_PROTOCOL.md",
            ROOT / "research_results/aws_multiservice/controlled_experiments/vpc_ground_truth.csv",
        )
    )
    assert ACCOUNT_PATTERN.search(published) is None


def test_registered_scores_match_the_unchanged_formula():
    truth = load_json(GROUND)
    assert formula_score("VPC-001", "internet_ssh") == (73, "High", False)
    assert formula_score("VPC-002", "internet_rdp") == (73, "High", False)
    assert formula_score("VPC-003", "internet_all_ports") == (83, "Critical", False)
    for experiment_id in ("EXP-VPC-B", "EXP-VPC-C", "EXP-VPC-D"):
        for finding in truth["experiments"][experiment_id]["expected_findings"]:
            score, band, capped = formula_score(finding["rule_id"], finding["exposure"])
            assert finding["priority_score"] == score
            assert finding["priority_band"] == band
            assert capped is False
            assert finding["finding_class"] == "misconfiguration"


def test_engine_confirms_each_registered_state():
    cases = {
        "none": ([], {"VPC-001": "PASS", "VPC-002": "PASS", "VPC-003": "PASS"}, {}),
        "ssh_world": ([world_rule("tcp", 22, 22)], {"VPC-001": "FAIL", "VPC-002": "PASS", "VPC-003": "PASS"}, {"VPC-001": 73}),
        "rdp_world": ([world_rule("tcp", 3389, 3389)], {"VPC-001": "PASS", "VPC-002": "FAIL", "VPC-003": "PASS"}, {"VPC-002": 73}),
        "all_traffic_world": ([world_rule("-1")], {"VPC-001": "FAIL", "VPC-002": "FAIL", "VPC-003": "FAIL"}, {"VPC-001": 73, "VPC-002": 73, "VPC-003": 83}),
    }
    for state, (permissions, expected, scores) in cases.items():
        rules = []
        for permission in permissions:
            rules.append(
                {
                    "ip_protocol": permission["IpProtocol"],
                    "from_port": permission.get("FromPort"),
                    "to_port": permission.get("ToPort"),
                    "ipv4_cidrs": ["0.0.0.0/0"],
                    "ipv6_cidrs": [],
                    "prefix_list_ids": [],
                    "source_security_group_ids": [],
                    "interpretable": True,
                    "unresolved_cidr": False,
                }
            )
        payload = section(
            "named",
            [
                {
                    "group_id": GROUP_ID,
                    "group_name": GROUP_NAME,
                    "region": "eu-west-2",
                    "vpc_id": VPC_ID,
                    "inbound_rules": rules,
                    "outbound_rule_count": 0,
                    "identity_error": None,
                }
            ],
        )
        ranked = apply_severity(evaluate_network(payload, EvaluationConfig(evidence_source="unit", session_region="eu-west-2")))
        actual = {item.finding.rule_id: item for item in ranked}
        assert {rule_id: item.finding.assessment_status for rule_id, item in actual.items()} == expected
        for rule_id, score in scores.items():
            assert actual[rule_id].score == score
            assert actual[rule_id].band == band_for_score(score)
def test_offline_fixtures_match_registered_outcomes_without_calling_aws():
    truth = load_json(GROUND)
    expected = {
        "EXP-VPC-B": {"VPC-001": ("FAIL", "TP", 73, "High"), "VPC-002": ("PASS", "TN", "", "not_scored"), "VPC-003": ("PASS", "TN", "", "not_scored")},
        "EXP-VPC-C": {"VPC-001": ("PASS", "TN", "", "not_scored"), "VPC-002": ("FAIL", "TP", 73, "High"), "VPC-003": ("PASS", "TN", "", "not_scored")},
        "EXP-VPC-D": {"VPC-001": ("FAIL", "TP", 73, "High"), "VPC-002": ("FAIL", "TP", 73, "High"), "VPC-003": ("FAIL", "TP", 83, "Critical")},
        "EXP-VPC-E": {"VPC-001": ("PASS", "TN", "", "not_scored"), "VPC-002": ("PASS", "TN", "", "not_scored"), "VPC-003": ("PASS", "TN", "", "not_scored")},
    }
    before = {path.name: path.read_bytes() for path in VPC_A_RUN.iterdir()}
    for experiment_id, rules in expected.items():
        result = evaluate_offline_fixture(experiment_id, truth)
        assert result["evidence_label"] == OFFLINE_EVIDENCE_LABEL
        assert result["evidence_label"] != EVIDENCE_LABEL
        assert result["live_aws_evidence"] is False
        assert result["aws_call_count"] == 0
        assert result["installed_on_aws"] is False
        assert result["valid_for_accuracy"] is True
        assert result["outbound_rule_count"] == 0
        outcomes = {row["rule_id"]: row for row in result["outcomes"]}
        classes = {row["rule_id"]: row["classification"] for row in result["comparisons"]}
        for rule_id, (status, classification, score, band) in rules.items():
            assert outcomes[rule_id]["assessment_status"] == status
            assert classes[rule_id] == classification
            assert outcomes[rule_id]["priority_score"] == score
            assert outcomes[rule_id]["priority_band"] == band
            if score != "":
                assert sum(outcomes[rule_id]["components"].values()) == score
                assert outcomes[rule_id]["priority_cap_applied"] == ""
    try:
        evaluate_offline_fixture("EXP-VPC-A", truth)
    except ValueError as error:
        assert "preserved live baseline" in str(error)
    else:
        raise AssertionError("The live baseline was accepted as an offline fixture.")
    assert {path.name: path.read_bytes() for path in VPC_A_RUN.iterdir()} == before


def test_dry_run_for_baseline_makes_no_session(capsys):
    code = main(["--scope", str(SCOPE), "--experiment", "EXP-VPC-A"], session_factory=RaisingFactory())
    assert code == 0
    output = capsys.readouterr().out
    assert "Observation status: observed" in output
    assert "No AWS calls were made." in output
    assert "DescribeNetworkInterfaces" in output


def test_permissive_experiments_cannot_run_live_even_when_marked_observed(tmp_path):
    scope = load_json(SCOPE)
    scope["operator_approved"] = True
    truth = load_json(GROUND)
    for experiment_id in ("EXP-VPC-B", "EXP-VPC-C", "EXP-VPC-D"):
        truth["experiments"][experiment_id]["observation_status"] = "observed"
        blockers = execution_blockers(
            scope,
            truth,
            experiment_id=experiment_id,
            expected_account_id=ACCOUNT,
            confirmation=CONFIRMATION_PHRASE,
        )
        assert any("offline configuration fixture" in item for item in blockers)
        report = execute_vpc_experiment(
            scope,
            truth,
            experiment_id=experiment_id,
            expected_account_id=ACCOUNT,
            confirmation=CONFIRMATION_PHRASE,
            session=FakeSession(),
            credentials=Creds(),
            client_factory=RaisingFactory(),
            output_dir=tmp_path / experiment_id,
            client_source="injected_session",
        )
        assert report["executed"] is False
        assert not (tmp_path / experiment_id).exists()


def test_planned_experiment_and_unapproved_scope_do_not_create_a_session(tmp_path):
    refused = main(
        [
            "--scope",
            str(SCOPE),
            "--experiment",
            "EXP-VPC-B",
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
    assert list(tmp_path.iterdir()) == []


def test_baseline_evaluation_exports_passing_evidence(tmp_path):
    ec2 = FakeEc2(group=aws_group(description=f"owner {ACCOUNT}"))
    report = run(tmp_path, ec2)
    directory, summary, isolation, compared, text = read_outputs(tmp_path)
    assert report["valid_for_accuracy"] is True
    assert summary["identity"]["user_name"] == "dissertation-scanner"
    assert summary["identity"]["account_matched"] is True
    assert summary["region"] == "eu-west-2"
    assert summary["security_group_id"] == GROUP_ID
    assert summary["vpc_id"] == VPC_ID
    assert isolation["verified"] is True
    assert isolation["interface_count"] == 0
    assert {row["rule_id"]: row["classification"] for row in compared} == {"VPC-001": "TN", "VPC-002": "TN", "VPC-003": "TN"}
    risks = list(csv.DictReader((directory / "risk_findings.csv").open(encoding="utf-8")))
    assert {row["priority_band"] for row in risks} == {"not_scored"}
    for name in (
        "authentication_ms",
        "configuration_collection_ms",
        "isolation_verification_ms",
        "rule_evaluation_ms",
        "risk_scoring_ms",
        "end_to_end_ms",
    ):
        assert name in summary
    assert ACCOUNT not in text
    assert "[account]" in text
    assert GROUP_ID in text
    assert "authorize_security_group_ingress" not in text


def test_unexpected_inbound_is_invalid_and_excluded(tmp_path):
    report = run(tmp_path, FakeEc2(group=aws_group([world_rule("tcp", 22, 22)])))
    _directory, summary, _isolation, compared, _text = read_outputs(tmp_path)
    assert report["valid_for_accuracy"] is False
    assert summary["invalid_reason"] == "inbound_state_mismatch"
    assert summary["inbound_state_observed"] == "ssh_world"
    assert {row["classification"] for row in compared} == {""}
    assert {row["actual_status"] for row in compared} == {"PASS", "FAIL"}
    aggregated = aggregate_experiments(tmp_path, load_json(GROUND))
    assert aggregated["metrics_calculated"] is False
    assert aggregated["excluded_count"] == 3


def test_unexpected_outbound_rules_are_invalid(tmp_path):
    report = run(tmp_path, FakeEc2(group=aws_group(egress=[world_rule("-1")])))
    _directory, summary, _isolation, compared, _text = read_outputs(tmp_path)
    assert report["valid_for_accuracy"] is False
    assert summary["invalid_reason"] == "outbound_rules_present"
    assert {row["classification"] for row in compared} == {""}
    assert all(row["actual_status"] == "PASS" for row in compared)


def test_attached_network_interface_aborts_before_evaluation(tmp_path):
    interface = {"NetworkInterfaceId": "eni-0123456789abcdef0", "PrivateIpAddress": "10.9.9.9", "OwnerId": ACCOUNT}
    report = run(tmp_path, FakeEc2(interfaces=[interface]))
    _directory, summary, isolation, compared, text = read_outputs(tmp_path)
    assert report["valid_for_accuracy"] is False
    assert summary["invalid_reason"] == "network_interface_attached"
    assert isolation["interface_count"] == 1
    assert summary["rule_evaluation_ms"] == 0
    assert all(row["actual_status"] == "" for row in compared)
    assert "10.9.9.9" not in text
    assert "eni-0123456789abcdef0" not in text
    assert ACCOUNT not in text


def test_isolation_permission_failure_and_incomplete_pagination_abort(tmp_path):
    denied_report = run(tmp_path, FakeEc2(eni_error=denied("DescribeNetworkInterfaces")))
    _directory, summary, isolation, compared, _text = read_outputs(tmp_path)
    assert denied_report["valid_for_accuracy"] is False
    assert summary["invalid_reason"] == "isolation_unverified"
    assert isolation["error_class"] == "access_denied"
    assert all(row["actual_status"] == "" for row in compared)
    second = tmp_path / "paged"
    paged = run(second, FakeEc2(eni_page={"NetworkInterfaces": [], "IsTruncated": True}))
    _directory, summary, isolation, _compared, _text = read_outputs(second)
    assert paged["valid_for_accuracy"] is False
    assert summary["invalid_reason"] == "isolation_unverified"
    assert isolation["error_code"] == "IncompletePagination"


def test_wrong_account_identity_region_vpc_and_group_stop(tmp_path):
    calls = {"used": False}

    def factory():
        calls["used"] = True
        raise AssertionError("ec2 client created")

    account = run(tmp_path / "account", FakeEc2(), session=FakeSession(account="999999999999"), factory=factory)
    assert account["valid_for_accuracy"] is False
    assert calls["used"] is False
    identity = run(tmp_path / "identity", FakeEc2(), session=FakeSession(user="someone-else"), factory=factory)
    assert identity["invalid_reason"] == "identity_mismatch"
    region = run(tmp_path / "region", FakeEc2(), session=FakeSession(region="us-east-1"), factory=factory)
    assert region["invalid_reason"] == "region_mismatch"
    vpc = run(tmp_path / "vpc", FakeEc2(group=aws_group(vpc="vpc-aaaaaaaaaaaaaaaaa")))
    assert vpc["invalid_reason"] == "vpc_mismatch"
    renamed = run(tmp_path / "name", FakeEc2(group=aws_group(name="other-group")))
    assert renamed["invalid_reason"] == "security_group_name_mismatch"
    default_group = run(tmp_path / "default", FakeEc2(group=aws_group(name="default")))
    assert default_group["invalid_reason"] == "default_security_group_rejected"
    other_id = run(tmp_path / "other", FakeEc2(group=aws_group(group_id="sg-0123456789abcdef0")))
    assert other_id["invalid_reason"] == "security_group_mismatch"


def test_security_group_permission_error_is_not_a_pass(tmp_path):
    report = run(tmp_path, FakeEc2(sg_error=denied("DescribeSecurityGroups")))
    directory, summary, _isolation, compared, _text = read_outputs(tmp_path)
    assert report["valid_for_accuracy"] is False
    assert summary["invalid_reason"] == "group_not_collected"
    assert all(row["actual_status"] == "" for row in compared)
    assert all(row["classification"] == "" for row in compared)
    actual = list(csv.DictReader((directory / "actual_rule_outcomes.csv").open(encoding="utf-8")))
    assert all(row["assessment_status"] != "PASS" for row in actual)
    assert (directory / "api_performance.csv").stat().st_size > 0


def test_valid_and_invalid_runs_keep_only_valid_rows_in_metrics(tmp_path):
    valid_root = tmp_path / "valid"
    invalid_root = tmp_path / "invalid"
    run(valid_root, FakeEc2())
    run(invalid_root, FakeEc2(group=aws_group([world_rule("tcp", 80, 80)])))
    target = valid_root / "EXP-VPC-A" / "20261207T130000Z"
    source = invalid_root / "EXP-VPC-A" / "20261207T120000Z"
    target.mkdir()
    for path in source.iterdir():
        target.joinpath(path.name).write_bytes(path.read_bytes())
    report = aggregate_experiments(valid_root, load_json(GROUND))
    assert report["metrics_calculated"] is True
    assert report["metrics"]["true_positives"] == 0
    assert report["metrics"]["true_negatives"] == 3
    assert report["metrics"]["false_positives"] == 0
    assert report["metrics"]["false_negatives"] == 0
    assert report["excluded_count"] == 3


def test_scope_rejects_any_other_security_group():
    scope = load_json(SCOPE)
    scope["security_group_id"] = "sg-0123456789abcdef0"
    assert validate_scope(scope)
    scope = load_json(SCOPE)
    scope["security_group_name"] = "default"
    assert any("default" in item for item in validate_scope(scope))


def test_network_interface_read_is_allowlisted_and_writes_are_not():
    assert "describe_network_interfaces" in COLLECTOR_OPERATIONS
    assert "authorize_security_group_ingress" in FORBIDDEN_OPERATIONS
    assert "create_security_group" not in COLLECTOR_OPERATIONS


def test_original_research_and_completed_s3_outputs_are_unchanged():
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
