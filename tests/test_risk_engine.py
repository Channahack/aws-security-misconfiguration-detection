import pandas as pd
import pytest

from src.data_loader import held_out_test
from src.risk_engine import (
    calculate_iam_risk,
    explain_risk_factors,
    risk_level,
    risk_levels,
)


def _row(**overrides):
    base = {
        "has_full_admin": 0,
        "has_public_principal": 0,
        "has_passrole_wildcard": 0,
        "priv_esc_action_count": 0,
        "has_wildcard_resource": 0,
        "has_wildcard_action": 0,
        "mfa_enabled": 1,
        "is_prod": 0,
    }
    base.update(overrides)
    return pd.DataFrame([base])


def test_zero_risk_and_notebook_bands():
    assert float(calculate_iam_risk(_row()).iloc[0]) == 0
    assert risk_level(0) == "Low"
    assert risk_level(19) == "Low"
    assert risk_level(20) == "Medium"
    assert risk_level(39) == "Medium"
    assert risk_level(40) == "High"
    assert risk_level(69) == "High"
    assert risk_level(70) == "Critical"
    assert risk_level(100) == "Critical"


def test_weights_and_cap_match_the_notebook():
    score = calculate_iam_risk(
        _row(
            has_full_admin=1,
            has_public_principal=1,
            has_passrole_wildcard=1,
            priv_esc_action_count=3,
            has_wildcard_resource=1,
            has_wildcard_action=1,
            mfa_enabled=0,
            is_prod=1,
        )
    ).iloc[0]
    # 30+25+20+20+10+10+10+5 = 130, capped at 100. Count of 3 still adds 20 once.
    assert float(score) == 100
    assert risk_level(score) == "Critical"
    factors = explain_risk_factors(
        _row(priv_esc_action_count=3, mfa_enabled=1).iloc[0]
    )
    assert factors[0]["factor"] == "Privilege escalation actions"
    assert factors[0]["points"] == 20


def test_partial_score_and_series_labels():
    frame = _row(has_wildcard_action=1, has_wildcard_resource=1, is_prod=1)
    score = calculate_iam_risk(frame)
    assert float(score.iloc[0]) == 25
    assert risk_levels(score).iloc[0] == "Medium"


def test_missing_column_is_rejected():
    with pytest.raises(ValueError, match="missing"):
        calculate_iam_risk(pd.DataFrame([{"has_full_admin": 1}]))


def test_real_profiles_stay_inside_the_scale():
    scores = calculate_iam_risk(held_out_test())
    assert scores.min() >= 0
    assert scores.max() <= 100
    assert set(risk_levels(scores)).issubset({"Low", "Medium", "High", "Critical"})
