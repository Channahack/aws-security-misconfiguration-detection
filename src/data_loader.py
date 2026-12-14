"""Load the dissertation dataset and reconstruct the original train/test split."""

from __future__ import annotations

import hashlib
import json
from functools import lru_cache
from pathlib import Path

import joblib
import pandas as pd
from sklearn.model_selection import train_test_split

from src.schema import (
    EXCLUDED_COLUMNS,
    HELD_OUT_SCOPE,
    HELDOUT_POSITIVES,
    HELDOUT_PROFILE_ID_SHA256,
    HELDOUT_SIZE,
    TRAIN_POSITIVES,
    TRAIN_SIZE,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DATA_CSV = PROJECT_ROOT / "02_iam_dataset.csv"
DATA_JSON = PROJECT_ROOT / "01_iam_dataset.json"
SUMMARY_JSON = PROJECT_ROOT / "03_dataset_summary.json"
CV_RESULTS = PROJECT_ROOT / "results" / "four_model_cv_comparison.csv"
FEATURE_COLUMNS_PATH = PROJECT_ROOT / "models" / "feature_columns.joblib"
MODELS_DIR = PROJECT_ROOT / "models"


def _read_trusted(path: Path) -> Path:
    """Resolve a project file and reject paths that escape the project root."""
    resolved = path.resolve()
    root = PROJECT_ROOT.resolve()
    if resolved != root and root not in resolved.parents:
        raise ValueError(f"Refusing to read a path outside the project: {path}")
    if not resolved.is_file():
        raise FileNotFoundError(f"Required project file is missing: {resolved}")
    return resolved


@lru_cache(maxsize=1)
def feature_columns() -> tuple[str, ...]:
    path = _read_trusted(FEATURE_COLUMNS_PATH)
    columns = list(joblib.load(path))
    if not columns or any(col in EXCLUDED_COLUMNS for col in columns):
        raise ValueError("Saved feature schema includes a non-feature column.")
    return tuple(columns)


@lru_cache(maxsize=1)
def load_profiles() -> pd.DataFrame:
    frame = pd.read_csv(_read_trusted(DATA_CSV))
    required = ("profile_id", "label", *feature_columns())
    missing = [col for col in required if col not in frame.columns]
    if missing:
        raise ValueError(f"Dataset is missing columns: {', '.join(missing)}")
    if frame["profile_id"].duplicated().any():
        raise ValueError("Dataset contains duplicate profile IDs.")
    return frame


@lru_cache(maxsize=1)
def load_cv_comparison() -> pd.DataFrame:
    frame = pd.read_csv(_read_trusted(CV_RESULTS))
    expected = {
        "Model",
        "CV Accuracy",
        "CV Precision",
        "CV Recall",
        "CV F1",
        "CV F1 Std",
    }
    missing = expected.difference(frame.columns)
    if missing:
        raise ValueError(f"Cross-validation file is missing columns: {sorted(missing)}")
    return frame


@lru_cache(maxsize=1)
def load_summary() -> dict:
    with _read_trusted(SUMMARY_JSON).open(encoding="utf-8") as handle:
        return json.load(handle)


@lru_cache(maxsize=1)
def load_policy_index() -> dict:
    with _read_trusted(DATA_JSON).open(encoding="utf-8") as handle:
        records = json.load(handle)
    if not isinstance(records, list):
        raise ValueError("IAM JSON dataset must be a list of profile records.")
    return {record["profile_id"]: record for record in records}


def held_out_split(
    frame: pd.DataFrame | None = None,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Reproduce the notebook split. Do not shuffle again or change the seed."""
    source = load_profiles() if frame is None else frame
    train, test = train_test_split(
        source,
        test_size=0.20,
        random_state=42,
        stratify=source["label"],
    )
    train = train.copy()
    test = test.copy()
    train["partition"] = "training"
    test["partition"] = "held_out_test"
    return train, test


def held_out_test() -> pd.DataFrame:
    _train, test = held_out_split()
    return test


def training_partition() -> pd.DataFrame:
    train, _test = held_out_split()
    return train


def all_profiles_with_partition() -> pd.DataFrame:
    train, test = held_out_split()
    return pd.concat([train, test], ignore_index=True)


def profiles_for_scope(scope: str) -> pd.DataFrame:
    if scope == HELD_OUT_SCOPE:
        return held_out_test()
    return all_profiles_with_partition()


def holdout_id_digest(test: pd.DataFrame | None = None) -> str:
    frame = held_out_test() if test is None else test
    payload = "\n".join(sorted(frame["profile_id"].astype(str)))
    return hashlib.sha256(payload.encode()).hexdigest()


def verify_holdout_integrity() -> dict:
    """Confirm the reconstructed split matches the notebook design."""
    train, test = held_out_split()
    overlap = set(train["profile_id"]).intersection(test["profile_id"])
    digest = holdout_id_digest(test)
    report = {
        "train_rows": int(len(train)),
        "test_rows": int(len(test)),
        "train_positives": int(train["label"].sum()),
        "test_positives": int(test["label"].sum()),
        "overlap": len(overlap),
        "digest": digest,
        "digest_matches": digest == HELDOUT_PROFILE_ID_SHA256,
        "test_only": bool((test["partition"] == "held_out_test").all()),
    }
    report["ok"] = (
        report["train_rows"] == TRAIN_SIZE
        and report["test_rows"] == HELDOUT_SIZE
        and report["train_positives"] == TRAIN_POSITIVES
        and report["test_positives"] == HELDOUT_POSITIVES
        and report["overlap"] == 0
        and report["digest_matches"]
        and report["test_only"]
    )
    return report


def model_feature_frame(frame: pd.DataFrame) -> pd.DataFrame:
    """Return model inputs with the saved column order and nothing else."""
    columns = list(feature_columns())
    missing = [col for col in columns if col not in frame.columns]
    if missing:
        raise ValueError("Missing feature columns: " + ", ".join(missing))
    return frame.loc[:, columns].copy()


def parse_vulnerabilities(value) -> list[str]:
    if value is None or (isinstance(value, float) and pd.isna(value)):
        return []
    text = str(value).strip()
    if not text or text.lower() == "nan":
        return []
    return [part for part in text.split("|") if part]


def class_feature_rates(frame: pd.DataFrame | None = None) -> pd.DataFrame:
    """Share of profiles in each synthetic class where a binary indicator is present."""
    source = load_profiles() if frame is None else frame
    from src.schema import BINARY_FEATURES

    rows = []
    for column in BINARY_FEATURES:
        for label, class_name in ((0, "Compliant"), (1, "Misconfigured")):
            subset = source.loc[source["label"] == label, column]
            rows.append(
                {
                    "feature": column,
                    "synthetic_class": class_name,
                    "rate": float(subset.mean()),
                    "count": int(subset.sum()),
                    "class_size": int(len(subset)),
                }
            )
    return pd.DataFrame(rows)


def load_published_model_metrics() -> pd.DataFrame:
    """Stored held-out metrics. This does not rescore the models."""
    path = PROJECT_ROOT / "research_results" / "final_evaluation" / "model_performance_comparison.csv"
    return pd.read_csv(_read_trusted(path))


def load_published_detection_time() -> dict[str, pd.DataFrame]:
    """Stored detection-time tables. This does not rerun the benchmark."""
    folder = PROJECT_ROOT / "research_results" / "detection_time_evaluation"
    names = {
        "efficiency": "accuracy_efficiency_comparison.csv",
        "throughput": "throughput_comparison.csv",
        "single": "single_profile_latency.csv",
    }
    return {key: pd.read_csv(_read_trusted(folder / name)) for key, name in names.items()}
