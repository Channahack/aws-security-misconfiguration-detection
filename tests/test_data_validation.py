import pandas as pd

from src.data_loader import feature_columns, held_out_test, load_policy_index, load_profiles
from src.model_service import predict_features
from src.schema import MAX_UPLOAD_BYTES
from src.validation import csv_export, validate_feature_frame, validate_upload


def _csv_bytes(frame: pd.DataFrame) -> bytes:
    return frame.to_csv(index=False).encode("utf-8")


def test_feature_schema_rejects_missing_and_invalid_values():
    valid = held_out_test().head(4)
    result = validate_feature_frame(valid)
    assert result.ok
    assert list(result.frame.columns[-len(feature_columns()):]) == list(feature_columns())

    missing = valid.drop(columns=["has_full_admin"])
    failed = validate_feature_frame(missing)
    assert not failed.ok
    assert any("has_full_admin" in error for error in failed.errors)

    bad_type = valid.copy()
    bad_type["entity_type"] = "group"
    failed_type = validate_feature_frame(bad_type)
    assert not failed_type.ok
    assert any("entity_type" in error for error in failed_type.errors)

    negative = valid.copy()
    negative["access_key_age_days"] = -5
    failed_negative = validate_feature_frame(negative)
    assert not failed_negative.ok


def test_upload_rejects_models_empty_files_and_oversized_payloads():
    rejected = validate_upload("model.joblib", b"not really a model")
    assert not rejected.ok
    assert any("not loaded" in error for error in rejected.errors)

    empty = validate_upload("profiles.csv", b"")
    assert not empty.ok

    oversized = validate_upload("profiles.csv", b"a" * (MAX_UPLOAD_BYTES + 1))
    assert not oversized.ok
    assert any("upload limit" in error for error in oversized.errors)

    broken = validate_upload("profiles.csv", b"\x00\x01not,a,csv")
    assert not broken.ok


def test_valid_upload_can_be_scored_and_export_neutralises_formulas():
    sample = held_out_test().head(5)
    uploaded = validate_upload("heldout_sample.csv", _csv_bytes(sample))
    assert uploaded.ok, uploaded.errors
    batch = predict_features("Gradient Boosting", uploaded.frame)
    assert len(batch.labels) == 5

    exported = csv_export(
        pd.DataFrame({"profile_id": ["=cmd"], "note": ["+1"], "safe": ["abc"]})
    ).decode("utf-8")
    assert "'=cmd" in exported
    assert "'+1" in exported
    assert "abc" in exported


def test_every_csv_profile_has_a_json_policy_and_labels_are_not_features():
    profiles = load_profiles()
    policies = load_policy_index()
    assert set(profiles["profile_id"]) == set(policies)
    assert "label" not in feature_columns()
