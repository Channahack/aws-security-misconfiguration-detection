"""Filtering and findings-panel logic. These tests do not rescore or retrain."""

import pandas as pd
import pytest

from src.charts import LEVEL_COLOURS, MODEL_COLOURS, PREDICTION_COLOURS
from src.findings import (
    SORT_ID,
    SORT_RISK_ASC,
    SORT_RISK_DESC,
    filter_findings,
    guidance_sections,
    score_breakdown,
    security_indicators,
)
from src.risk_engine import calculate_iam_risk, remediation_lines, risk_level
from src.schema import MODEL_NAMES


def _frame() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {
                "profile_id": "a.b",
                "entity_name": "Alpha role",
                "entity_type": "role",
                "environment": "prod",
                "prediction_label": "Misconfigured",
                "misconfiguration_score": 0.91,
                "risk_score": 70,
                "risk_level": "Critical",
                "label": 1,
                "vulnerabilities": "full_admin",
            },
            {
                "profile_id": "axb",
                "entity_name": "Beta user",
                "entity_type": "user",
                "environment": "dev",
                "prediction_label": "Compliant",
                "misconfiguration_score": 0.20,
                "risk_score": 10,
                "risk_level": "Low",
                "label": 0,
                "vulnerabilities": "",
            },
            {
                "profile_id": "c-1",
                "entity_name": "Gamma role",
                "entity_type": "role",
                "environment": "staging",
                "prediction_label": "Misconfigured",
                "misconfiguration_score": 0.55,
                "risk_score": 40,
                "risk_level": "High",
                "label": 1,
                "vulnerabilities": "wildcard_action",
            },
            {
                "profile_id": "d-2",
                "entity_name": "alpha backup",
                "entity_type": "user",
                "environment": "sandbox",
                "prediction_label": "Compliant",
                "misconfiguration_score": 0.40,
                "risk_score": 40,
                "risk_level": "High",
                "label": 0,
                "vulnerabilities": "",
            },
        ]
    )


def test_filter_does_not_change_the_metric_population():
    frame = _frame()
    before = frame.copy()
    population_labels = frame["label"].tolist()
    filtered = filter_findings(frame, risk_levels=["Critical"], predictions=["Misconfigured"])
    pd.testing.assert_frame_equal(frame, before)
    assert population_labels == [1, 0, 1, 0]
    assert filtered["profile_id"].tolist() == ["a.b"]
    assert len(filtered) < len(frame)


def test_search_matches_profile_id_or_entity_name_literally():
    frame = _frame()
    assert filter_findings(frame, query="a.b")["profile_id"].tolist() == ["a.b"]
    assert filter_findings(frame, query="AXB")["profile_id"].tolist() == ["axb"]
    matched = filter_findings(frame, query="alpha")["profile_id"].tolist()
    assert matched == ["a.b", "d-2"] or set(matched) == {"a.b", "d-2"}
    assert filter_findings(frame, query=".*").empty


def test_filters_combine_and_empty_selection_matches_nothing():
    frame = _frame()
    view = filter_findings(
        frame,
        risk_levels=["High"],
        environments=["staging"],
        entity_types=["role"],
        predictions=["Misconfigured"],
    )
    assert view["profile_id"].tolist() == ["c-1"]
    assert filter_findings(frame, risk_levels=[]).empty
    assert filter_findings(frame, environments=[]).empty
    assert filter_findings(frame, entity_types=[]).empty
    assert filter_findings(frame, predictions=[]).empty


def test_risk_score_sort_order():
    frame = _frame()
    highest = filter_findings(frame, sort_by=SORT_RISK_DESC)["profile_id"].tolist()
    lowest = filter_findings(frame, sort_by=SORT_RISK_ASC)["profile_id"].tolist()
    by_id = filter_findings(frame, sort_by=SORT_ID)["profile_id"].tolist()
    assert highest[0] == "a.b"
    assert lowest[0] == "axb"
    assert by_id == sorted(frame["profile_id"].tolist())
    tied = filter_findings(frame, risk_levels=["High"], sort_by=SORT_RISK_DESC)
    assert tied["misconfiguration_score"].tolist() == [0.55, 0.40]


def test_missing_column_is_reported():
    frame = _frame().drop(columns=["entity_name"])
    with pytest.raises(ValueError, match="entity_name"):
        filter_findings(frame)


def test_score_breakdown_uses_the_existing_cap():
    row = pd.Series(
        {
            "has_full_admin": 1,
            "has_public_principal": 1,
            "has_passrole_wildcard": 1,
            "priv_esc_action_count": 3,
            "has_wildcard_resource": 1,
            "has_wildcard_action": 1,
            "mfa_enabled": 0,
            "is_prod": 1,
        }
    )
    recorded = float(calculate_iam_risk(pd.DataFrame([row])).iloc[0])
    row["risk_score"] = recorded
    assert risk_level(recorded) == "Critical"
    report = score_breakdown(row)
    assert report["raw_points"] == 130
    assert report["recorded_score"] == 100
    assert report["capped"] is True
    assert "caps the result at 100" in report["note"]
    assert report["factors"][0]["points"] == 30


def test_uncapped_score_says_the_cap_does_not_apply():
    row = pd.Series(
        {
            "has_full_admin": 0,
            "has_public_principal": 0,
            "has_passrole_wildcard": 0,
            "priv_esc_action_count": 0,
            "has_wildcard_resource": 1,
            "has_wildcard_action": 0,
            "mfa_enabled": 1,
            "is_prod": 0,
            "risk_score": 10.0,
        }
    )
    report = score_breakdown(row)
    assert report["raw_points"] == 10
    assert report["capped"] is False
    assert "does not change this profile" in report["note"]


def test_operational_guidance_omits_generator_annotations():
    row = pd.Series(
        {
            "has_full_admin": 1,
            "has_public_principal": 0,
            "has_passrole_wildcard": 0,
            "priv_esc_action_count": 0,
            "has_wildcard_resource": 1,
            "has_wildcard_action": 1,
            "mfa_enabled": 1,
            "is_prod": 0,
            "label": 1,
            "vulnerabilities": "full_admin|missing_encryption",
        }
    )
    sections = guidance_sections(row)
    assert sections["labelled"] is True
    assert sections["tags"] == ["full_admin", "missing_encryption"]
    assert all(not line.startswith("Generator annotation") for line in sections["operational"])
    tagged = remediation_lines(row, ["full_admin"])
    assert any(line.startswith("Generator annotation") for line in tagged)


def test_unlabelled_row_hides_retrospective_tags():
    row = pd.Series(
        {
            "has_full_admin": 0,
            "has_public_principal": 0,
            "has_passrole_wildcard": 0,
            "priv_esc_action_count": 0,
            "has_wildcard_resource": 0,
            "has_wildcard_action": 0,
            "mfa_enabled": 1,
            "is_prod": 0,
            "vulnerabilities": "full_admin",
        }
    )
    sections = guidance_sections(row)
    assert sections["labelled"] is False
    assert sections["tags"] == []


def test_indicators_record_observations_without_claiming_a_vulnerability():
    row = pd.Series(
        {
            "has_wildcard_action": 1,
            "has_wildcard_resource": 0,
            "has_full_admin": 0,
            "has_public_principal": 0,
            "has_passrole_wildcard": 0,
            "priv_esc_action_count": 2,
            "mfa_enabled": 0,
            "has_encryption_condition": 1,
            "num_conditions": 1,
            "has_mfa_condition": 0,
            "has_ip_condition": 0,
            "cross_account_trust": 1,
        }
    )
    rows = security_indicators(row)
    names = [item["indicator"] for item in rows]
    for required in (
        "Wildcard actions",
        "Wildcard resources",
        "Full administrator access",
        "Public principals",
        "PassRole wildcard",
        "Privilege-escalation indicators",
        "MFA status",
        "Encryption condition",
        "Condition constraints",
        "Cross-account trust",
    ):
        assert required in names
    observed = {item["indicator"]: item["observed"] for item in rows}
    assert observed["Wildcard actions"] == "Present"
    assert observed["MFA status"] == "Disabled"
    assert observed["Privilege-escalation indicators"] == "2"
    assert observed["Condition constraints"] == "1"
    blob = " ".join(item["note"] for item in rows).lower()
    assert "cve-" not in blob
    assert "confirmed vulnerability" not in blob
    assert "observed" in blob


def test_risk_colours_stay_distinct_from_model_colours():
    assert LEVEL_COLOURS == {
        "Low": "#22C55E",
        "Medium": "#EAB308",
        "High": "#F97316",
        "Critical": "#EF4444",
    }
    assert set(MODEL_NAMES).issubset(MODEL_COLOURS)
    risk = {colour.lower() for colour in LEVEL_COLOURS.values()}
    assert risk.isdisjoint({colour.lower() for colour in MODEL_COLOURS.values()})
    assert risk.isdisjoint({colour.lower() for colour in PREDICTION_COLOURS.values()})
