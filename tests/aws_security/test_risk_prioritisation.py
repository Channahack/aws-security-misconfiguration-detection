"""Separate multi-service priority scores. Not the IAM notebook engine."""

from src.aws_security.risk_prioritisation import (
    CLASS_SCORE_CAPS,
    DEFAULT_THRESHOLDS,
    DEFAULT_WEIGHTS,
    METHODOLOGY_NOTE,
    WHY_BANDS_DIFFER,
    PrioritisationConfig,
    band_for_score,
    prioritise,
)
from src.aws_security.rule_engine import assess
from tests.aws_security.loaders import config_for, load_cases


def _case(case_id):
    return next(item for item in load_cases() if item["case_id"] == case_id)


def _ranked(case_id):
    case = _case(case_id)
    return assess(case["account"], config_for(case)).prioritised


def _by_rule(ranked, rule_id, resource=None):
    matches = [item for item in ranked if item.finding.rule_id == rule_id]
    if resource is not None:
        matches = [item for item in matches if item.finding.resource_identifier == resource]
    assert len(matches) == 1
    return matches[0]


def test_thresholds_are_not_the_iam_notebook_bands():
    upper = [high for _name, _low, high in DEFAULT_THRESHOLDS]
    assert upper == [9, 24, 49, 74, 100]
    assert 19 not in upper
    assert 39 not in upper
    assert 69 not in upper


def test_band_boundaries():
    assert band_for_score(0) == "Informational"
    assert band_for_score(9) == "Informational"
    assert band_for_score(10) == "Low"
    assert band_for_score(24) == "Low"
    assert band_for_score(25) == "Medium"
    assert band_for_score(49) == "Medium"
    assert band_for_score(50) == "High"
    assert band_for_score(74) == "High"
    assert band_for_score(75) == "Critical"
    assert band_for_score(100) == "Critical"


def test_default_scores_for_representative_findings():
    ranked = _ranked("account_mixed_indicators")
    public_bucket = _by_rule(ranked, "S3-001")
    ssh = _by_rule(ranked, "VPC-001")
    versioning = _by_rule(ranked, "S3-003")
    public_ip = _by_rule(ranked, "EC2-003")
    admin = _by_rule(ranked, "IAM-002")
    assert public_bucket.score == 80
    assert public_bucket.band == "Critical"
    assert ssh.score == 73
    assert ssh.band == "High"
    assert admin.score == 63
    assert admin.band == "High"
    assert admin.finding.finding_class == "permission_indicator"
    assert versioning.score == 18
    assert versioning.band == "Low"
    assert public_ip.score == 23
    assert public_ip.band == "Low"
    assert public_ip.finding.finding_class == "contextual_indicator"
    assert [item.finding.rule_id for item in ranked if item.score is not None][:3] == ["S3-001", "VPC-001", "IAM-002"]


def test_pass_and_error_are_not_scored_as_low_findings():
    compliant = _ranked("account_compliant_configuration")
    assert all(item.score is None and item.band == "not_scored" for item in compliant)
    denied = assess(
        {"cloudtrail": _case("cloudtrail_expired_credentials")["section"]},
        config_for(_case("cloudtrail_expired_credentials")),
    ).prioritised
    assert all(item.score is None for item in denied)
    assert all(item.band == "not_scored" for item in denied)
    assert all(item.finding.proposed_severity == "not_assessed" for item in denied)


def test_class_caps_hold_when_weights_are_inflated():
    ranked = _ranked("account_mixed_indicators")
    inflated = {key: 100 for key in DEFAULT_WEIGHTS}
    config = PrioritisationConfig(weights=inflated)
    rescored = prioritise([item.finding for item in ranked], config)
    by_rule = {item.finding.rule_id: item for item in rescored}
    assert by_rule["EC2-003"].score == CLASS_SCORE_CAPS["contextual_indicator"]
    assert by_rule["EC2-003"].cap_applied == "contextual_indicator"
    assert by_rule["IAM-002"].score == CLASS_SCORE_CAPS["permission_indicator"]
    assert by_rule["S3-003"].score == CLASS_SCORE_CAPS["control_gap"]
    assert by_rule["S3-001"].score == 100


def test_weights_are_configurable():
    ranked = _ranked("account_mixed_indicators")
    ssh = _by_rule(ranked, "VPC-001")
    weights = dict(DEFAULT_WEIGHTS)
    weights["internet_exposure_confirmed"] = 0
    weights["impact_ssh"] = 0
    weights["resource_compute"] = 0
    changed = prioritise([ssh.finding], PrioritisationConfig(weights=weights))[0]
    assert changed.score == 0
    assert changed.band == "Informational"
    assert changed.score < ssh.score


def test_production_context_adds_its_own_component():
    from dataclasses import replace

    ranked = _ranked("account_mixed_indicators")
    ssh = _by_rule(ranked, "VPC-001").finding
    production = prioritise([replace(ssh, resource_context={"environment": "prod"})])[0]
    assert production.score == 78
    assert production.components["resource_production_context"] == 5
    assert production.band == "Critical"


def test_methodology_note_denies_external_validation():
    ranked = _ranked("account_mixed_indicators")
    assert METHODOLOGY_NOTE in ranked[0].methodology_note
    assert "not an externally validated severity scale" in METHODOLOGY_NOTE
    assert "not the dissertation IAM notebook risk engine" in METHODOLOGY_NOTE
    assert "70 is Critical on the notebook scale and High on this scale" in WHY_BANDS_DIFFER


def test_bucket_configuration_weakness_is_not_confirmed_exposure():
    from src.aws_security.s3_checks import evaluate_s3

    case = _case("s3_public_policy_account_bpa_unknown")
    ranked = prioritise(evaluate_s3(case["section"], config_for(case)))
    finding = _by_rule(ranked, "S3-001")
    assert finding.finding.exposure_indicator == "bucket_configuration_weakness"
    assert finding.score == 20
    assert finding.band == "Low"
    assert "internet_exposure_confirmed" not in finding.components
