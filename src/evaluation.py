"""Metrics for labelled predictions.

Benchmark helpers always rebuild the held-out test partition themselves.
They never accept the training partition as a substitute.
"""

from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)

from src.data_loader import held_out_test, load_cv_comparison
from src.model_service import median_latency_ms, predict_features
from src.schema import DEFAULT_THRESHOLD, MODEL_NAMES


def rule_based_detector(frame: pd.DataFrame) -> np.ndarray:
    """Notebook baseline: flag a profile if any of four high-risk flags is present."""
    flags = [
        "has_full_admin",
        "has_public_principal",
        "has_passrole_wildcard",
        "uses_notaction",
    ]
    missing = [col for col in flags if col not in frame.columns]
    if missing:
        raise ValueError("Rule-based detector is missing columns: " + ", ".join(missing))
    return frame[flags].eq(1).any(axis=1).astype(int).to_numpy()


def confusion_counts(y_true, y_pred) -> dict[str, int]:
    matrix = confusion_matrix(y_true, y_pred, labels=[0, 1])
    true_negative, false_positive, false_negative, true_positive = (
        int(matrix[0, 0]),
        int(matrix[0, 1]),
        int(matrix[1, 0]),
        int(matrix[1, 1]),
    )
    return {
        "true_negative": true_negative,
        "false_positive": false_positive,
        "false_negative": false_negative,
        "true_positive": true_positive,
        "matrix": matrix,
    }


def classification_metrics(y_true, y_pred) -> dict:
    """Accuracy, precision, recall, F1 and the confusion matrix.

    Precision, recall and F1 use the misconfigured class as the positive class.
    """
    y_true = np.asarray(y_true).astype(int)
    y_pred = np.asarray(y_pred).astype(int)
    if len(y_true) != len(y_pred):
        raise ValueError("Labels and predictions have different lengths.")
    if len(y_true) == 0:
        raise ValueError("Cannot score an empty set of profiles.")
    counts = confusion_counts(y_true, y_pred)
    metrics = {
        "accuracy": float(accuracy_score(y_true, y_pred)),
        "precision": float(precision_score(y_true, y_pred, zero_division=0)),
        "recall": float(recall_score(y_true, y_pred, zero_division=0)),
        "f1": float(f1_score(y_true, y_pred, zero_division=0)),
        "support": int(len(y_true)),
        "positive_support": int(np.sum(y_true == 1)),
        "negative_support": int(np.sum(y_true == 0)),
        **{key: value for key, value in counts.items() if key != "matrix"},
    }
    metrics["matrix"] = counts["matrix"]
    total = (
        metrics["true_positive"]
        + metrics["true_negative"]
        + metrics["false_positive"]
        + metrics["false_negative"]
    )
    if total != metrics["support"]:
        raise ValueError("Confusion-matrix counts do not add up to the number of profiles.")
    return metrics


def _require_held_out(frame: pd.DataFrame) -> None:
    if "partition" not in frame.columns or not (frame["partition"] == "held_out_test").all():
        raise ValueError(
            "Benchmark evaluation requires the held-out test partition. "
            "Training profiles were refused."
        )
    if len(frame) != 200:
        raise ValueError("The held-out test partition must contain 200 profiles.")


def score_labelled_frame(
    frame: pd.DataFrame,
    model_name: str,
    threshold: float = DEFAULT_THRESHOLD,
) -> dict:
    """Score a frame that already contains a label column.

    This does not check whether the rows were used in training. Callers that
    publish benchmark numbers must use ``benchmark_model`` instead.
    """
    if "label" not in frame.columns:
        raise ValueError("This table has no label column, so accuracy cannot be calculated.")
    batch = predict_features(model_name, frame, threshold)
    metrics = classification_metrics(frame["label"], batch.labels)
    metrics["model_name"] = model_name
    metrics["threshold"] = float(threshold)
    metrics["threshold_adjusted"] = batch.threshold_adjusted
    metrics["scores"] = batch.scores
    metrics["predictions"] = batch.labels
    metrics["latency_ms"] = batch.latency_ms
    return metrics


def evaluate_benchmark_frame(
    frame: pd.DataFrame,
    model_name: str,
    threshold: float = DEFAULT_THRESHOLD,
) -> dict:
    """Score a caller-supplied frame only when every row is held-out test data."""
    _require_held_out(frame)
    metrics = score_labelled_frame(frame, model_name, threshold)
    metrics["dataset"] = "held_out_test"
    metrics["benchmark"] = not metrics["threshold_adjusted"]
    return metrics


def benchmark_model(
    model_name: str,
    threshold: float = DEFAULT_THRESHOLD,
) -> dict:
    """Score one saved model on the reconstructed held-out test set only."""
    return evaluate_benchmark_frame(held_out_test(), model_name, threshold)


def benchmark_all(
    threshold: float = DEFAULT_THRESHOLD,
    include_latency: bool = False,
) -> pd.DataFrame:
    rows = []
    test = held_out_test()
    _require_held_out(test)
    for name in MODEL_NAMES:
        metrics = benchmark_model(name, threshold)
        row = {
            "Model": name,
            "Accuracy": metrics["accuracy"],
            "Precision": metrics["precision"],
            "Recall": metrics["recall"],
            "F1": metrics["f1"],
            "True positives": metrics["true_positive"],
            "False positives": metrics["false_positive"],
            "True negatives": metrics["true_negative"],
            "False negatives": metrics["false_negative"],
            "Threshold": metrics["threshold"],
            "Threshold adjusted": metrics["threshold_adjusted"],
        }
        if include_latency:
            row["Median latency (ms)"] = median_latency_ms(name, test)
        rows.append(row)
    rule_pred = rule_based_detector(test)
    rule_metrics = classification_metrics(test["label"], rule_pred)
    rows.append(
        {
            "Model": "Rule-based baseline",
            "Accuracy": rule_metrics["accuracy"],
            "Precision": rule_metrics["precision"],
            "Recall": rule_metrics["recall"],
            "F1": rule_metrics["f1"],
            "True positives": rule_metrics["true_positive"],
            "False positives": rule_metrics["false_positive"],
            "True negatives": rule_metrics["true_negative"],
            "False negatives": rule_metrics["false_negative"],
            "Threshold": None,
            "Threshold adjusted": False,
        }
    )
    return pd.DataFrame(rows)


def error_examples(
    model_name: str,
    threshold: float = DEFAULT_THRESHOLD,
    limit: int = 5,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Return held-out false positives and false negatives for one model."""
    test = held_out_test().copy()
    _require_held_out(test)
    batch = predict_features(model_name, test, threshold)
    test["prediction"] = batch.labels
    test["misconfiguration_score"] = batch.scores
    false_positives = test[(test["label"] == 0) & (test["prediction"] == 1)].head(limit)
    false_negatives = test[(test["label"] == 1) & (test["prediction"] == 0)].head(limit)
    return false_positives, false_negatives


def recommendation(objective: str, test_metrics: pd.DataFrame | None = None) -> dict:
    """Recommend a model without treating the test set as a tuning set.

    Measured objectives use the training-set cross-validation file written
    by the notebook. Interpretability is qualitative and is labelled as such.
    """
    cv = load_cv_comparison().set_index("Model")
    machine_learning = [name for name in MODEL_NAMES if name in cv.index]
    table = cv.loc[machine_learning]
    if test_metrics is None:
        test_metrics = benchmark_all(DEFAULT_THRESHOLD)
    learned = test_metrics[test_metrics["Model"].isin(MODEL_NAMES)].copy()

    if objective == "Balanced performance":
        ordered = table.sort_values(["CV F1", "CV F1 Std"], ascending=[False, True])
        winner = ordered.index[0]
        runner = ordered.index[1]
        gap = float(ordered.iloc[0]["CV F1"] - ordered.iloc[1]["CV F1"])
        spread = float(ordered.iloc[0]["CV F1 Std"])
        basis = "measured_cv"
        close = gap < spread
        reason = (
            f"{winner} has the highest mean cross-validation F1 "
            f"({ordered.iloc[0]['CV F1']:.4f}) on the training partition. "
            f"{runner} is next at {ordered.iloc[1]['CV F1']:.4f}. "
            f"The gap is {gap:.4f}. {winner}'s fold-to-fold F1 standard deviation "
            f"is {spread:.4f}."
        )
        if close:
            reason += (
                " That gap is smaller than the leading model's own variation across "
                "folds, so these results do not support a claim of statistical superiority."
            )
        test_leader = learned.sort_values("F1", ascending=False).iloc[0]["Model"]
        reason += (
            f" On this particular held-out split, the highest F1 is {test_leader}. "
            "That split is reported as a check. It was not used to train or to choose the model."
        )
    elif objective == "Minimise missed misconfigurations":
        ordered = table.sort_values(["CV Recall", "CV F1"], ascending=False)
        winner = ordered.index[0]
        basis = "measured_cv"
        reason = (
            f"{winner} has the highest mean cross-validation recall "
            f"({ordered.iloc[0]['CV Recall']:.4f}). Recall counts how many synthetic "
            "misconfigurations the model finds. A higher recall leaves fewer missed "
            "threats, which can come with more false alarms."
        )
    elif objective == "Minimise false alarms":
        ordered = table.sort_values(["CV Precision", "CV F1"], ascending=False)
        winner = ordered.index[0]
        basis = "measured_cv"
        reason = (
            f"{winner} has the highest mean cross-validation precision "
            f"({ordered.iloc[0]['CV Precision']:.4f}). Precision counts how many "
            "flagged profiles are actually misconfigured in the synthetic labels. "
            "Fewer false alarms can mean more missed misconfigurations."
        )
    elif objective == "Prefer interpretability":
        winner = "Logistic Regression"
        basis = "qualitative"
        reason = (
            "Logistic regression is preferred here because each feature has a single "
            "readable weight, and its training accuracy (below 1.0) shows it did not "
            "memorise the training profiles. A decision tree can also be drawn as "
            "yes/no questions, but the saved tree reaches perfect training accuracy, "
            "so those questions describe the training profiles very closely. "
            "This preference is qualitative. It is not a claim that logistic regression "
            "won the cross-validation comparison."
        )
    else:
        raise ValueError(f"Unknown recommendation objective: {objective}")

    return {
        "objective": objective,
        "model": winner,
        "basis": basis,
        "reason": reason,
    }


def recompute_training_cv() -> pd.DataFrame:
    """Refit temporary clones on the training partition only.

    Saved model files are not opened for writing. The held-out test partition
    is not used.
    """
    from sklearn.base import clone
    from sklearn.model_selection import StratifiedKFold, cross_validate

    from src.data_loader import model_feature_frame, training_partition
    from src.model_service import load_model

    train = training_partition()
    if not (train["partition"] == "training").all() or len(train) != 800:
        raise ValueError("Cross-validation must run on the 800 training profiles only.")
    features = model_feature_frame(train)
    target = train["label"]
    splitter = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    scoring = {
        "accuracy": "accuracy",
        "precision": "precision",
        "recall": "recall",
        "f1": "f1",
    }
    rows = []
    for name in MODEL_NAMES:
        scores = cross_validate(
            clone(load_model(name)),
            features,
            target,
            cv=splitter,
            scoring=scoring,
            n_jobs=1,
        )
        rows.append(
            {
                "Model": name,
                "CV Accuracy": float(np.mean(scores["test_accuracy"])),
                "CV Precision": float(np.mean(scores["test_precision"])),
                "CV Recall": float(np.mean(scores["test_recall"])),
                "CV F1": float(np.mean(scores["test_f1"])),
                "CV F1 Std": float(np.std(scores["test_f1"])),
            }
        )
    return pd.DataFrame(rows).sort_values("CV F1", ascending=False)
