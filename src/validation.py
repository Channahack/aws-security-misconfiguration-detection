"""Validate uploaded CSV assessments. Never execute or unpickle user files."""

from __future__ import annotations

import io
from dataclasses import dataclass, field

import pandas as pd

from src.data_loader import feature_columns
from src.schema import (
    ALLOWED_ENTITY_TYPES,
    ALLOWED_ENVIRONMENTS,
    BINARY_FEATURES,
    COUNT_FEATURES,
    MAX_UPLOAD_BYTES,
)

REJECTED_SUFFIXES = (".pkl", ".pickle", ".joblib", ".py", ".exe", ".dll", ".bat", ".ps1")


@dataclass
class ValidationResult:
    ok: bool
    frame: pd.DataFrame | None = None
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _fail(errors: list[str]) -> ValidationResult:
    return ValidationResult(ok=False, errors=errors)


def validate_upload(filename: str, payload: bytes) -> ValidationResult:
    name = (filename or "").strip()
    lower = name.lower()
    if any(lower.endswith(suffix) for suffix in REJECTED_SUFFIXES):
        return _fail(
            [
                "This application only accepts a CSV of IAM features. "
                "Model files and scripts are not loaded from uploads."
            ]
        )
    if not lower.endswith(".csv"):
        return _fail(["Upload a .csv file. Other formats are not accepted."])
    if not payload:
        return _fail(["The uploaded file is empty."])
    if len(payload) > MAX_UPLOAD_BYTES:
        limit_mb = MAX_UPLOAD_BYTES / (1024 * 1024)
        return _fail([f"The file is larger than the {limit_mb:.0f} MB upload limit."])
    try:
        frame = pd.read_csv(io.BytesIO(payload))
    except Exception:
        return _fail(
            [
                "The file could not be read as a CSV. "
                "Export a plain comma-separated table and try again."
            ]
        )
    if frame.empty:
        return _fail(["The CSV has headers but no data rows."])
    return validate_feature_frame(frame)


def validate_feature_frame(frame: pd.DataFrame) -> ValidationResult:
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(frame, pd.DataFrame) or frame.empty:
        return _fail(["There are no rows to assess."])
    if frame.columns.duplicated().any():
        duplicates = frame.columns[frame.columns.duplicated()].tolist()
        return _fail(["The table has duplicate column names: " + ", ".join(map(str, duplicates))])

    expected = list(feature_columns())
    missing = [column for column in expected if column not in frame.columns]
    if missing:
        return _fail(
            [
                "The table is missing columns the model was trained with: "
                + ", ".join(missing)
                + "."
            ]
        )

    extra = [
        column
        for column in frame.columns
        if column not in expected
        and column
        not in {
            "profile_id",
            "entity_name",
            "vulnerabilities",
            "label",
            "label_text",
        }
    ]
    if extra:
        warnings.append(
            "These extra columns are ignored and are not sent to the model: "
            + ", ".join(map(str, extra[:12]))
            + ("." if len(extra) <= 12 else " and others.")
        )

    cleaned = frame.copy()
    for column in (*BINARY_FEATURES, *COUNT_FEATURES):
        numeric = pd.to_numeric(cleaned[column], errors="coerce")
        invalid_mask = numeric.isna()
        if invalid_mask.any():
            examples = cleaned.index[invalid_mask].tolist()[:5]
            errors.append(
                f"Column '{column}' has non-numeric or blank values "
                f"(rows {', '.join(str(i) for i in examples)})."
            )
            continue
        if column in BINARY_FEATURES:
            unexpected = ~numeric.isin([0, 1])
            if unexpected.any():
                errors.append(
                    f"Column '{column}' must contain only 0 or 1. "
                    f"{int(unexpected.sum())} row(s) do not."
                )
        elif (numeric < 0).any():
            errors.append(f"Column '{column}' cannot contain negative numbers.")
        cleaned[column] = numeric

    for column, allowed in (
        ("entity_type", ALLOWED_ENTITY_TYPES),
        ("environment", ALLOWED_ENVIRONMENTS),
    ):
        values = cleaned[column].astype(str).str.strip().str.lower()
        unknown = sorted(set(values) - allowed)
        if unknown:
            errors.append(
                f"Column '{column}' has unsupported values: {', '.join(unknown)}. "
                f"Allowed values are {', '.join(sorted(allowed))}."
            )
        cleaned[column] = values

    if "label" in cleaned.columns:
        labels = pd.to_numeric(cleaned["label"], errors="coerce")
        if labels.isna().any() or not labels.isin([0, 1]).all():
            errors.append("If a label column is present, every value must be 0 or 1.")
        else:
            cleaned["label"] = labels.astype(int)
            warnings.append(
                "A label column was found. Metrics can be shown for this file, "
                "but they are not the dissertation benchmark unless every row is "
                "from the original held-out test split."
            )

    if {"environment", "is_prod"}.issubset(cleaned.columns) and not errors:
        prod_mismatch = (
            ((cleaned["environment"] == "prod") & (cleaned["is_prod"] != 1))
            | ((cleaned["environment"] != "prod") & (cleaned["is_prod"] != 0))
        )
        if prod_mismatch.any():
            warnings.append(
                f"{int(prod_mismatch.sum())} row(s) have an is_prod value that does not "
                "match the environment. The model was trained with both columns, so both "
                "values are kept as uploaded."
            )

    if errors:
        return ValidationResult(ok=False, errors=errors, warnings=warnings)

    ordered = list(feature_columns())
    front = [
        column
        for column in ("profile_id", "entity_name", "vulnerabilities", "label")
        if column in cleaned.columns
    ]
    result = cleaned.loc[:, front + ordered].copy()
    return ValidationResult(ok=True, frame=result, warnings=warnings)


def csv_export(frame: pd.DataFrame) -> bytes:
    """Export a table, neutralising spreadsheet formula characters."""
    exported = frame.copy()
    for column in exported.columns:
        if pd.api.types.is_object_dtype(exported[column]) or pd.api.types.is_string_dtype(
            exported[column]
        ):
            exported[column] = exported[column].map(_neutralise)
    return exported.to_csv(index=False).encode("utf-8")


def _neutralise(value) -> str:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return ""
    text = str(value)
    if text.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text
