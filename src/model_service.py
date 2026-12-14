"""Load the saved pipelines and score IAM feature frames.

The pipelines contain the ColumnTransformer fitted in the notebook.
This module does not scale, encode, or refit anything.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from functools import lru_cache

import joblib
import numpy as np
import pandas as pd

from src.data_loader import MODELS_DIR, PROJECT_ROOT, model_feature_frame
from src.schema import DEFAULT_THRESHOLD, MODEL_FILES, MODEL_NAMES


class ModelInputError(ValueError):
    """Raised when a frame cannot be scored by a saved pipeline."""


def _trusted_model_path(model_name: str):
    if model_name not in MODEL_FILES:
        known = ", ".join(MODEL_NAMES)
        raise ModelInputError(f"Unknown model '{model_name}'. Choose one of: {known}.")
    path = (MODELS_DIR / MODEL_FILES[model_name]).resolve()
    root = PROJECT_ROOT.resolve()
    if path.parent != (MODELS_DIR).resolve() or root not in path.parents:
        raise ModelInputError("Refusing to load a model from an unexpected path.")
    if path.suffix != ".joblib" or not path.is_file():
        raise ModelInputError(f"Saved model file is missing: {path.name}")
    return path


@lru_cache(maxsize=len(MODEL_FILES))
def load_model(model_name: str):
    """Load one trusted pipeline shipped with this project."""
    return joblib.load(_trusted_model_path(model_name))


def clear_model_cache() -> None:
    load_model.cache_clear()


@dataclass(frozen=True)
class PredictionBatch:
    model_name: str
    labels: np.ndarray
    scores: np.ndarray
    threshold: float
    threshold_adjusted: bool
    latency_ms: float

    @property
    def positive_count(self) -> int:
        return int(np.sum(self.labels == 1))

    @property
    def negative_count(self) -> int:
        return int(np.sum(self.labels == 0))


def positive_class_index(model) -> int:
    classes = list(model.named_steps["classifier"].classes_)
    if 1 not in classes:
        raise ModelInputError("The saved classifier has no misconfigured class (1).")
    return classes.index(1)


def misconfiguration_scores(model, features: pd.DataFrame) -> np.ndarray:
    """Return P(misconfigured) from predict_proba.

    These are the model's own scores. They have not been calibrated to
    real-world frequencies.
    """
    if not hasattr(model, "predict_proba"):
        raise ModelInputError("This saved model does not provide predict_proba.")
    probabilities = model.predict_proba(features)
    index = positive_class_index(model)
    return np.asarray(probabilities[:, index], dtype=float)


def predict_features(
    model_name: str,
    frame: pd.DataFrame,
    threshold: float = DEFAULT_THRESHOLD,
) -> PredictionBatch:
    """Score a feature frame with one saved pipeline."""
    if frame is None or len(frame) == 0:
        raise ModelInputError("There are no profiles to score.")
    try:
        threshold = float(threshold)
    except (TypeError, ValueError) as exc:
        raise ModelInputError("The decision threshold must be a number.") from exc
    if not 0.0 < threshold < 1.0:
        raise ModelInputError("The decision threshold must be between 0 and 1.")

    features = model_feature_frame(frame)
    model = load_model(model_name)
    started = time.perf_counter()
    try:
        scores = misconfiguration_scores(model, features)
        # The notebook benchmark uses the classifier's own predict(), which
        # applies the default 0.50 rule. Keep that path byte-for-byte when
        # the user has not moved the threshold.
        if abs(threshold - DEFAULT_THRESHOLD) < 1e-9:
            labels = np.asarray(model.predict(features)).astype(int)
            adjusted = False
        else:
            labels = (scores >= threshold).astype(int)
            adjusted = True
    except ModelInputError:
        raise
    except Exception as exc:  # sklearn raises several exception types
        raise ModelInputError(
            "The selected model could not score this table. "
            "Check that every feature column has the expected kind of value."
        ) from exc
    elapsed_ms = (time.perf_counter() - started) * 1000.0
    return PredictionBatch(
        model_name=model_name,
        labels=labels,
        scores=scores,
        threshold=threshold,
        threshold_adjusted=adjusted,
        latency_ms=elapsed_ms,
    )


def median_latency_ms(
    model_name: str,
    frame: pd.DataFrame,
    repeats: int = 11,
) -> float:
    """Median wall-clock time for one predict call on this computer."""
    features = model_feature_frame(frame)
    model = load_model(model_name)
    model.predict(features)
    samples = []
    for _ in range(repeats):
        started = time.perf_counter()
        model.predict(features)
        samples.append((time.perf_counter() - started) * 1000.0)
    return float(np.median(samples))


def estimator_summary(model_name: str) -> dict:
    """Read hyperparameters from the saved estimator. Nothing is refit."""
    model = load_model(model_name)
    classifier = model.named_steps["classifier"]
    interesting = (
        "n_estimators",
        "max_depth",
        "learning_rate",
        "max_iter",
        "class_weight",
        "criterion",
        "random_state",
        "solver",
        "C",
    )
    parameters = {}
    for name in interesting:
        if hasattr(classifier, name):
            value = getattr(classifier, name)
            parameters[name] = "None (unlimited)" if value is None else value
    return {
        "model_name": model_name,
        "pipeline_steps": list(model.named_steps),
        "estimator": type(classifier).__name__,
        "parameters": parameters,
        "supports_probability": hasattr(model, "predict_proba"),
        "classes": [int(value) for value in classifier.classes_],
    }


def transformed_importance(model_name: str) -> pd.DataFrame | None:
    """Global importance on the pipeline's transformed columns.

    Logistic regression uses signed coefficients. The tree models use
    impurity importance. Both describe the transformed features, not a
    reason for one individual prediction.
    """
    model = load_model(model_name)
    preprocessor = model.named_steps["preprocessor"]
    classifier = model.named_steps["classifier"]
    names = [str(name) for name in preprocessor.get_feature_names_out()]
    cleaned = [
        name.replace("numeric__", "").replace("categorical__", "") for name in names
    ]
    if hasattr(classifier, "coef_"):
        values = np.asarray(classifier.coef_).ravel()
        frame = pd.DataFrame(
            {
                "transformed_feature": cleaned,
                "coefficient": values,
                "absolute_coefficient": np.abs(values),
            }
        )
        return frame.sort_values("absolute_coefficient", ascending=False)
    if hasattr(classifier, "feature_importances_"):
        values = np.asarray(classifier.feature_importances_).ravel()
        frame = pd.DataFrame(
            {"transformed_feature": cleaned, "impurity_importance": values}
        )
        return frame.sort_values("impurity_importance", ascending=False)
    return None
