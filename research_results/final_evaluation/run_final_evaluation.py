"""Reproduce the dissertation's final four-model evaluation.

Run from the project root:

    python research_results/final_evaluation/run_final_evaluation.py

The script loads the saved pipelines and scores the reconstructed stratified
80/20 split (test_size=0.20, random_state=42). It does not fit replacement
models, does not write into models/, and does not edit the notebook or the
dataset. Cross-validation uses clones in memory so the saved files stay as
they are.

Official cross-validation means are the values in
results/four_model_cv_comparison.csv. Fold scores are exported only when a
fresh five-fold run on the training partition reproduces those means.
"""

from __future__ import annotations

import hashlib
import sys
from datetime import datetime, timezone
from pathlib import Path

import numpy as np
import pandas as pd
import sklearn
from sklearn.base import clone
from sklearn.metrics import f1_score, roc_auc_score
from sklearn.model_selection import StratifiedKFold, cross_validate

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from src.data_loader import (  # noqa: E402
    feature_columns,
    held_out_test,
    holdout_id_digest,
    load_cv_comparison,
    load_summary,
    model_feature_frame,
    parse_vulnerabilities,
    training_partition,
    verify_holdout_integrity,
)
from src.evaluation import benchmark_model, recommendation  # noqa: E402
from src.model_service import load_model, predict_features  # noqa: E402
from src.risk_engine import calculate_iam_risk, risk_level, risk_levels  # noqa: E402
from src.schema import (  # noqa: E402
    DEFAULT_THRESHOLD,
    HELDOUT_POSITIVES,
    HELDOUT_PROFILE_ID_SHA256,
    HELDOUT_SIZE,
    MODEL_NAMES,
    TRAIN_POSITIVES,
    TRAIN_SIZE,
)

OUT_DIR = ROOT / "research_results" / "final_evaluation"
FIGURE_DIR = OUT_DIR / "figures"

MODEL_COLOURS = {
    "Logistic Regression": "#0072B2",
    "Decision Tree": "#E69F00",
    "Random Forest": "#009E73",
    "Gradient Boosting": "#CC79A7",
}
SLUG = {
    "Logistic Regression": "logistic_regression",
    "Decision Tree": "decision_tree",
    "Random Forest": "random_forest",
    "Gradient Boosting": "gradient_boosting",
}
LEVEL_ORDER = ["Low", "Medium", "High", "Critical"]
LEVEL_COLOURS = {
    "Low": "#2A9D8F",
    "Medium": "#E9C46A",
    "High": "#F4A261",
    "Critical": "#E76F51",
}
FOCUS_TAGS = [
    "missing_encryption",
    "wildcard_resource",
    "no_mfa_on_privileged",
    "no_condition_constraints",
]
TAG_DISPLAY = {
    "missing_encryption": "Missing encryption",
    "wildcard_resource": "Wildcard resources",
    "no_mfa_on_privileged": "Missing MFA on privileged access",
    "no_condition_constraints": "Missing condition constraints",
    "wildcard_action": "Wildcard action",
    "full_admin": "Full administrator",
    "public_principal": "Public principal",
    "passrole_wildcard": "PassRole wildcard",
    "privilege_escalation": "Privilege escalation",
    "notaction_allow": "NotAction allow",
    "cross_account_no_externalid": "Cross-account trust without external ID",
    "(no annotation)": "No vulnerability annotation",
    "(any other tag)": "Any tag outside the four named categories",
}
REPORT_PARAMETERS = [
    "solver",
    "penalty",
    "C",
    "max_iter",
    "class_weight",
    "criterion",
    "splitter",
    "max_depth",
    "min_samples_split",
    "min_samples_leaf",
    "max_features",
    "n_estimators",
    "learning_rate",
    "subsample",
    "loss",
    "bootstrap",
    "random_state",
]
SKIP_DIRS = {".git", ".pytest_cache", "__pycache__", "research_results"}
CV_TOLERANCE = 1e-10


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def iter_protected_files(root: Path) -> list[Path]:
    found = []
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
            continue
        found.append(path)
    return sorted(found)


def protected_signatures(root: Path) -> dict[str, str]:
    return {
        path.relative_to(root).as_posix(): file_sha256(path) for path in iter_protected_files(root)
    }


def write_csv(frame: pd.DataFrame, name: str) -> Path:
    path = OUT_DIR / name
    frame.to_csv(path, index=False, lineterminator="\n")
    return path


def in_model_order(frame: pd.DataFrame, column: str = "model") -> pd.DataFrame:
    order = {name: index for index, name in enumerate(MODEL_NAMES)}
    copy = frame.copy()
    copy["_order"] = copy[column].map(order)
    copy = copy.sort_values("_order").drop(columns="_order")
    return copy.reset_index(drop=True)


def display_tag(tag: str) -> str:
    return TAG_DISPLAY.get(tag, tag.replace("_", " "))


def focus_group(tag: str) -> str:
    if tag == "missing_encryption":
        return "Missing encryption"
    if tag == "wildcard_resource":
        return "Wildcard resources"
    if tag == "no_mfa_on_privileged":
        return "Missing MFA on privileged access"
    if tag == "no_condition_constraints":
        return "Missing condition constraints"
    return "Other"


def jsonable(value):
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def parameter_text(params: dict) -> str:
    parts = []
    for key in sorted(params):
        value = params[key]
        rendered = "None" if value is None else str(value)
        parts.append(f"{key}={rendered}")
    return "; ".join(parts)


def blank_risk_row() -> dict:
    return {
        "has_full_admin": 0,
        "has_public_principal": 0,
        "has_passrole_wildcard": 0,
        "priv_esc_action_count": 0,
        "has_wildcard_resource": 0,
        "has_wildcard_action": 0,
        "mfa_enabled": 1,
        "is_prod": 0,
    }


def probe_risk(**overrides) -> float:
    row = blank_risk_row()
    row.update(overrides)
    return float(calculate_iam_risk(pd.DataFrame([row])).iloc[0])


def require_generator_snippets() -> None:
    source = (ROOT / "04_generate_iam_dataset.py").read_text(encoding="utf-8")
    required = [
        "Start from a plausible policy, then inject 1-3 vulnerabilities. label = 1.",
        "n_vulns = random.choices([1, 2, 3], weights=[0.5, 0.35, 0.15])[0]",
        "if label == 0:",
        'f["mfa_enabled"] = int(ctx["MFAEnabled"])',
        'applied.append("no_mfa_on_privileged")',
        'applied.append("missing_encryption")',
        "deliberately NO server-side-encryption condition",
        'uuid.uuid4()',
        'default=0.5',
        '"Resource": "*"',
    ]
    missing = [snippet for snippet in required if snippet not in source]
    if missing:
        raise RuntimeError(
            "The dataset generator no longer contains the methodology statements "
            "this report describes: " + " | ".join(missing)
        )


def preprocessor_description(model_name: str) -> dict[str, str]:
    model = load_model(model_name)
    numeric = ""
    categorical = ""
    encoder = ""
    scaler = ""
    for name, transformer, columns in model.named_steps["preprocessor"].transformers_:
        column_text = ", ".join(str(column) for column in list(columns))
        transformer_name = type(transformer).__name__
        if name == "numeric":
            numeric = column_text
            scaler = transformer_name
        elif name == "categorical":
            categorical = column_text
            encoder = transformer_name
            handle = transformer.get_params().get("handle_unknown")
            encoder = f"{transformer_name} (handle_unknown={handle})"
    return {
        "numeric_transformer": scaler,
        "numeric_columns": numeric,
        "categorical_transformer": encoder,
        "categorical_columns": categorical,
    }


def load_held_out() -> pd.DataFrame:
    integrity = verify_holdout_integrity()
    if not integrity["ok"]:
        raise RuntimeError(f"Held-out split check failed: {integrity}")
    test = held_out_test().reset_index(drop=True)
    train = training_partition()
    if set(test["profile_id"]).intersection(set(train["profile_id"])):
        raise RuntimeError("Training and held-out profile IDs overlap.")
    if len(test) != HELDOUT_SIZE or int(test["label"].sum()) != HELDOUT_POSITIVES:
        raise RuntimeError("Held-out size or class count does not match the notebook contract.")
    if not (test["partition"] == "held_out_test").all():
        raise RuntimeError("Evaluation frame is not marked held_out_test.")
    if holdout_id_digest(test) != HELDOUT_PROFILE_ID_SHA256:
        raise RuntimeError("Held-out profile-ID digest does not match the stored contract.")
    columns = feature_columns()
    leaked = [column for column in ("label", "vulnerabilities", "profile_id") if column in columns]
    if leaked:
        raise RuntimeError("Feature schema contains a non-feature column: " + ", ".join(leaked))
    model_feature_frame(test)
    return test


def score_models(test: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    scored = test.copy()
    scored["risk_score"] = calculate_iam_risk(scored)
    notebook_bands = pd.cut(
        scored["risk_score"],
        bins=[-1, 19, 39, 69, 100],
        labels=LEVEL_ORDER,
    ).astype(str)
    scored["risk_level"] = risk_levels(scored["risk_score"])
    if not scored["risk_level"].astype(str).equals(notebook_bands):
        raise RuntimeError("Risk bands do not match the notebook cut points.")

    performance_rows = []
    confusion_rows = []
    hyper_rows = []
    score_notes = {}

    for name in MODEL_NAMES:
        batch = predict_features(name, scored, DEFAULT_THRESHOLD)
        official = benchmark_model(name, DEFAULT_THRESHOLD)
        if not official["benchmark"] or official["dataset"] != "held_out_test":
            raise RuntimeError(f"{name} was not scored as a held-out benchmark.")
        if not np.array_equal(batch.labels, np.asarray(official["predictions"])):
            raise RuntimeError(f"{name} predictions do not match benchmark_model.")
        y_true = scored["label"].to_numpy().astype(int)
        y_pred = np.asarray(batch.labels).astype(int)
        scores = np.asarray(batch.scores, dtype=float)
        slug = SLUG[name]
        scored[f"pred_{slug}"] = y_pred
        scored[f"score_{slug}"] = scores

        positive_f1 = float(f1_score(y_true, y_pred, pos_label=1, zero_division=0))
        negative_f1 = float(f1_score(y_true, y_pred, pos_label=0, zero_division=0))
        macro = float(f1_score(y_true, y_pred, average="macro", zero_division=0))
        weighted = float(f1_score(y_true, y_pred, average="weighted", zero_division=0))
        roc = float(roc_auc_score(y_true, scores))
        tp = int(official["true_positive"])
        tn = int(official["true_negative"])
        fp = int(official["false_positive"])
        fn = int(official["false_negative"])
        if tp + tn + fp + fn != len(scored):
            raise RuntimeError(f"{name} confusion counts do not cover the test set.")
        if abs(official["accuracy"] - (tp + tn) / len(scored)) > 1e-9:
            raise RuntimeError(f"{name} accuracy does not match the confusion counts.")
        precision_denom = tp + fp
        expected_precision = 0.0 if precision_denom == 0 else tp / precision_denom
        expected_recall = tp / (tp + fn)
        if abs(official["precision"] - expected_precision) > 1e-9:
            raise RuntimeError(f"{name} precision does not match the confusion counts.")
        if abs(official["recall"] - expected_recall) > 1e-9:
            raise RuntimeError(f"{name} recall does not match the confusion counts.")
        if precision_denom == 0 or (expected_precision + expected_recall) == 0:
            expected_f1 = 0.0
        else:
            expected_f1 = 2 * expected_precision * expected_recall / (expected_precision + expected_recall)
        if abs(positive_f1 - expected_f1) > 1e-9 or abs(positive_f1 - official["f1"]) > 1e-9:
            raise RuntimeError(f"{name} F1 does not match the positive-class definition.")
        if abs(macro - (positive_f1 + negative_f1) / 2) > 1e-9:
            raise RuntimeError(f"{name} macro F1 is not the unweighted mean of the two class F1 scores.")
        expected_weighted = (negative_f1 * (tn + fp) + positive_f1 * (tp + fn)) / len(scored)
        if abs(weighted - expected_weighted) > 1e-9:
            raise RuntimeError(f"{name} weighted F1 does not match the class supports.")

        classifier = load_model(name).named_steps["classifier"]
        params = {key: jsonable(value) for key, value in classifier.get_params().items()}
        performance_rows.append(
            {
                "model": name,
                "accuracy": float(official["accuracy"]),
                "precision": float(official["precision"]),
                "recall": float(official["recall"]),
                "f1_score": positive_f1,
                "macro_f1": macro,
                "weighted_f1": weighted,
                "roc_auc": roc,
                "true_positives": tp,
                "true_negatives": tn,
                "false_positives": fp,
                "false_negatives": fn,
                "positive_class": 1,
                "positive_class_name": "misconfigured",
                "decision_threshold": DEFAULT_THRESHOLD,
                "decision_rule": "saved pipeline predict(); equivalent to probability >= 0.50",
                "n_test": int(len(scored)),
                "n_positive": int((y_true == 1).sum()),
                "n_negative": int((y_true == 0).sum()),
                "estimator": type(classifier).__name__,
                "hyperparameters": parameter_text(params),
                "scikit_learn_version": sklearn.__version__,
                "roc_auc_basis": "predict_proba for class 1; scores are not calibrated incident probabilities",
                "holdout_sha256": HELDOUT_PROFILE_ID_SHA256,
            }
        )
        for actual, predicted, count in (
            (0, 0, tn),
            (0, 1, fp),
            (1, 0, fn),
            (1, 1, tp),
        ):
            confusion_rows.append(
                {
                    "model": name,
                    "actual_label": actual,
                    "predicted_label": predicted,
                    "actual_class": "Misconfigured" if actual == 1 else "Compliant",
                    "predicted_class": "Misconfigured" if predicted == 1 else "Compliant",
                    "count": count,
                }
            )
        for key in sorted(params):
            hyper_rows.append(
                {
                    "model": name,
                    "estimator": type(classifier).__name__,
                    "parameter": key,
                    "value": "None" if params[key] is None else str(params[key]),
                    "scikit_learn_version": sklearn.__version__,
                }
            )
        unique_scores = sorted(set(np.round(scores, 10)))
        score_notes[name] = {
            "count": len(unique_scores),
            "minimum": float(np.min(scores)),
            "maximum": float(np.max(scores)),
            "hard_labels": set(np.unique(np.round(scores, 10))).issubset({0.0, 1.0}),
        }

    performance = in_model_order(pd.DataFrame(performance_rows))
    confusion = in_model_order(pd.DataFrame(confusion_rows))
    hyperparameters = in_model_order(pd.DataFrame(hyper_rows))
    return scored, performance, confusion, hyperparameters, score_notes


def recover_cross_validation(test: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame | None, dict]:
    official = load_cv_comparison().copy()
    expected = {"Model", "CV Accuracy", "CV Precision", "CV Recall", "CV F1", "CV F1 Std"}
    if not expected.issubset(official.columns):
        raise RuntimeError("The saved cross-validation file is missing required columns.")
    if set(official["Model"]) != set(MODEL_NAMES):
        raise RuntimeError("The saved cross-validation file does not list the four saved models.")

    train = training_partition().reset_index(drop=True)
    if set(train["profile_id"]).intersection(set(test["profile_id"])):
        raise RuntimeError("Cross-validation frame overlaps the held-out test set.")
    if len(train) != TRAIN_SIZE or int(train["label"].sum()) != TRAIN_POSITIVES:
        raise RuntimeError("Cross-validation is not running on the 800-row training partition.")
    if not (train["partition"] == "training").all():
        raise RuntimeError("Cross-validation frame is not marked training.")

    features = model_feature_frame(train)
    target = train["label"].to_numpy()
    splitter = StratifiedKFold(n_splits=5, shuffle=True, random_state=42)
    scoring = {"accuracy": "accuracy", "precision": "precision", "recall": "recall", "f1": "f1"}
    fold_rows = []
    recomputed = {}
    before = protected_signatures(ROOT)
    for name in MODEL_NAMES:
        scores = cross_validate(
            clone(load_model(name)),
            features,
            target,
            cv=splitter,
            scoring=scoring,
            n_jobs=1,
        )
        recomputed[name] = {
            "accuracy": float(np.mean(scores["test_accuracy"])),
            "precision": float(np.mean(scores["test_precision"])),
            "recall": float(np.mean(scores["test_recall"])),
            "f1": float(np.mean(scores["test_f1"])),
            "f1_std_ddof0": float(np.std(scores["test_f1"], ddof=0)),
            "f1_std_ddof1": float(np.std(scores["test_f1"], ddof=1)),
        }
        for fold_index, (accuracy, precision, recall, f1_value) in enumerate(
            zip(
                scores["test_accuracy"],
                scores["test_precision"],
                scores["test_recall"],
                scores["test_f1"],
            ),
            start=1,
        ):
            fold_rows.append(
                {
                    "model": name,
                    "fold": fold_index,
                    "accuracy": float(accuracy),
                    "precision": float(precision),
                    "recall": float(recall),
                    "f1": float(f1_value),
                    "origin": (
                        "recomputed_with_clone_of_saved_pipeline_on_training_partition;"
                        " not stored in the original notebook export"
                    ),
                }
            )
    after = protected_signatures(ROOT)
    if before != after:
        changed = sorted(set(before) ^ set(after) | {key for key in before if before[key] != after.get(key)})
        raise RuntimeError("Cross-validation changed protected files: " + ", ".join(changed[:12]))

    gaps = []
    std_matches = []
    rows = []
    for _, official_row in official.iterrows():
        name = official_row["Model"]
        fresh = recomputed[name]
        comparisons = {
            "mean_accuracy": abs(float(official_row["CV Accuracy"]) - fresh["accuracy"]),
            "mean_precision": abs(float(official_row["CV Precision"]) - fresh["precision"]),
            "mean_recall": abs(float(official_row["CV Recall"]) - fresh["recall"]),
            "mean_f1": abs(float(official_row["CV F1"]) - fresh["f1"]),
            "f1_standard_deviation": abs(float(official_row["CV F1 Std"]) - fresh["f1_std_ddof0"]),
        }
        gap = max(comparisons.values())
        gaps.append(gap)
        std_gap_sample = abs(float(official_row["CV F1 Std"]) - fresh["f1_std_ddof1"])
        std_matches.append(comparisons["f1_standard_deviation"] <= CV_TOLERANCE)
        rows.append(
            {
                "model": name,
                "mean_accuracy": float(official_row["CV Accuracy"]),
                "mean_precision": float(official_row["CV Precision"]),
                "mean_recall": float(official_row["CV Recall"]),
                "mean_f1": float(official_row["CV F1"]),
                "f1_standard_deviation": float(official_row["CV F1 Std"]),
                "n_splits": 5,
                "shuffle": True,
                "random_state": 42,
                "training_rows": TRAIN_SIZE,
                "training_positives": TRAIN_POSITIVES,
                "std_definition": "numpy population standard deviation across the five fold F1 scores (divisor 5)",
                "values_origin": "results/four_model_cv_comparison.csv",
                "recomputed_mean_f1": fresh["f1"],
                "recomputed_f1_standard_deviation_ddof0": fresh["f1_std_ddof0"],
                "recomputed_f1_standard_deviation_ddof1": fresh["f1_std_ddof1"],
                "max_absolute_gap_versus_recompute_ddof0": gap,
                "sample_std_absolute_gap_ddof1": std_gap_sample,
                "saved_model_files_overwritten": False,
            }
        )
    comparison = in_model_order(pd.DataFrame(rows))
    max_gap = float(max(gaps))
    ddof0_matches = bool(all(std_matches) and max_gap <= CV_TOLERANCE)
    folds = in_model_order(pd.DataFrame(fold_rows)) if ddof0_matches else None
    info = {
        "max_gap": max_gap,
        "ddof0_matches": ddof0_matches,
        "std_definition_matches_population": ddof0_matches,
    }
    return comparison, folds, info


def tag_frame(scored: pd.DataFrame) -> pd.DataFrame:
    frame = scored.copy()
    frame["tags"] = frame["vulnerabilities"].map(lambda value: parse_vulnerabilities(value))
    return frame


def error_tables(scored: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    frame = tag_frame(scored)
    positive = frame[frame["label"] == 1].copy()
    negative = frame[frame["label"] == 0].copy()

    def wide(source: pd.DataFrame, error_when_prediction_is: int, prefix: str) -> pd.DataFrame:
        table = source.copy()
        missed_lists = []
        counts = []
        for _, row in table.iterrows():
            names = []
            for name in MODEL_NAMES:
                prediction = int(row[f"pred_{SLUG[name]}"])
                flag = int(prediction == error_when_prediction_is)
                table.loc[row.name, f"{prefix}_{SLUG[name]}"] = flag
                if flag:
                    names.append(name)
            missed_lists.append("; ".join(names))
            counts.append(len(names))
        table[f"n_models_{prefix}"] = counts
        table[f"models_{prefix}"] = missed_lists
        tags = table["tags"]
        table["has_missing_encryption"] = tags.map(lambda items: int("missing_encryption" in items))
        table["has_wildcard_resource"] = tags.map(lambda items: int("wildcard_resource" in items))
        table["has_no_mfa_on_privileged"] = tags.map(lambda items: int("no_mfa_on_privileged" in items))
        table["has_no_condition_constraints"] = tags.map(
            lambda items: int("no_condition_constraints" in items)
        )
        table["other_vulnerability_tags"] = tags.map(
            lambda items: "|".join(sorted(tag for tag in items if tag not in FOCUS_TAGS))
        )
        return table

    positives = wide(positive, 0, "missed")
    false_negative = pd.DataFrame(
        {
            "profile_id": positives["profile_id"],
            "ground_truth_label": positives["label"].astype(int),
            "vulnerabilities": positives["vulnerabilities"].fillna(""),
            "entity_type": positives["entity_type"],
            "environment": positives["environment"],
            "risk_score": positives["risk_score"],
            "risk_level": positives["risk_level"],
            "pred_logistic_regression": positives["pred_logistic_regression"].astype(int),
            "pred_decision_tree": positives["pred_decision_tree"].astype(int),
            "pred_random_forest": positives["pred_random_forest"].astype(int),
            "pred_gradient_boosting": positives["pred_gradient_boosting"].astype(int),
            "missed_by_logistic_regression": positives["missed_logistic_regression"].astype(int),
            "missed_by_decision_tree": positives["missed_decision_tree"].astype(int),
            "missed_by_random_forest": positives["missed_random_forest"].astype(int),
            "missed_by_gradient_boosting": positives["missed_gradient_boosting"].astype(int),
            "n_models_missed": positives["n_models_missed"].astype(int),
            "missed_by_models": positives["models_missed"],
            "has_missing_encryption": positives["has_missing_encryption"].astype(int),
            "has_wildcard_resource": positives["has_wildcard_resource"].astype(int),
            "has_no_mfa_on_privileged": positives["has_no_mfa_on_privileged"].astype(int),
            "has_no_condition_constraints": positives["has_no_condition_constraints"].astype(int),
            "other_vulnerability_tags": positives["other_vulnerability_tags"],
            "annotation_role": "retrospective evaluation only; not a model input",
        }
    ).sort_values(["n_models_missed", "profile_id"], ascending=[False, True])

    negatives = wide(negative, 1, "false_alarm")
    alarms = negatives[negatives["n_models_false_alarm"] > 0]
    false_positive = pd.DataFrame(
        {
            "profile_id": alarms["profile_id"],
            "ground_truth_label": alarms["label"].astype(int),
            "vulnerabilities": alarms["vulnerabilities"].fillna(""),
            "entity_type": alarms["entity_type"],
            "environment": alarms["environment"],
            "risk_score": alarms["risk_score"],
            "risk_level": alarms["risk_level"],
            "pred_logistic_regression": alarms["pred_logistic_regression"].astype(int),
            "pred_decision_tree": alarms["pred_decision_tree"].astype(int),
            "pred_random_forest": alarms["pred_random_forest"].astype(int),
            "pred_gradient_boosting": alarms["pred_gradient_boosting"].astype(int),
            "false_alarm_logistic_regression": alarms["false_alarm_logistic_regression"].astype(int),
            "false_alarm_decision_tree": alarms["false_alarm_decision_tree"].astype(int),
            "false_alarm_random_forest": alarms["false_alarm_random_forest"].astype(int),
            "false_alarm_gradient_boosting": alarms["false_alarm_gradient_boosting"].astype(int),
            "n_models_false_alarm": alarms["n_models_false_alarm"].astype(int),
            "false_alarm_models": alarms["models_false_alarm"],
            "has_missing_encryption": alarms["has_missing_encryption"].astype(int),
            "has_wildcard_resource": alarms["has_wildcard_resource"].astype(int),
            "has_no_mfa_on_privileged": alarms["has_no_mfa_on_privileged"].astype(int),
            "has_no_condition_constraints": alarms["has_no_condition_constraints"].astype(int),
            "other_vulnerability_tags": alarms["other_vulnerability_tags"],
            "annotation_role": "retrospective evaluation only; not a model input",
        }
    ).sort_values(["n_models_false_alarm", "profile_id"], ascending=[False, True])

    observed = sorted({tag for tags in frame.loc[frame["label"] == 1, "tags"] for tag in tags})
    ordered_tags = [tag for tag in FOCUS_TAGS if tag in observed or True]
    for tag in observed:
        if tag not in ordered_tags:
            ordered_tags.append(tag)
    if any(len(tags) == 0 for tags in frame.loc[frame["label"] == 1, "tags"]):
        ordered_tags.append("(no annotation)")

    miss_rows = []
    positive_tags = frame.loc[frame["label"] == 1, ["profile_id", "tags"] + [f"pred_{SLUG[name]}" for name in MODEL_NAMES]]
    for name in MODEL_NAMES:
        prediction_column = f"pred_{SLUG[name]}"
        for tag in ordered_tags:
            if tag == "(no annotation)":
                subset = positive_tags[positive_tags["tags"].map(lambda items: len(items) == 0)]
            else:
                subset = positive_tags[positive_tags["tags"].map(lambda items, tag=tag: tag in items)]
            support = int(len(subset))
            missed = int((subset[prediction_column] == 0).sum()) if support else 0
            miss_rows.append(
                {
                    "model": name,
                    "vulnerability": tag,
                    "vulnerability_display": display_tag(tag),
                    "focus_group": focus_group(tag) if tag not in {"(no annotation)"} else "Other",
                    "count_basis": "tag_on_misconfigured_held_out_profiles",
                    "n_misconfigured_profiles_with_tag": support,
                    "n_missed": missed if support else pd.NA,
                    "n_detected": (support - missed) if support else pd.NA,
                    "miss_rate": (missed / support) if support else pd.NA,
                    "annotation_role": "retrospective evaluation only; not a model input",
                }
            )
        other_subset = positive_tags[
            positive_tags["tags"].map(lambda items: any(tag not in FOCUS_TAGS for tag in items))
        ]
        support = int(len(other_subset))
        missed = int((other_subset[prediction_column] == 0).sum()) if support else 0
        miss_rows.append(
            {
                "model": name,
                "vulnerability": "(any other tag)",
                "vulnerability_display": display_tag("(any other tag)"),
                "focus_group": "Other (profile-level union)",
                "count_basis": "profile_has_at_least_one_tag_outside_the_four_named_categories",
                "n_misconfigured_profiles_with_tag": support,
                "n_missed": missed if support else pd.NA,
                "n_detected": (support - missed) if support else pd.NA,
                "miss_rate": (missed / support) if support else pd.NA,
                "annotation_role": (
                    "A profile with several tags is counted once in this union and once in each tag row. "
                    "Annotations are not model inputs."
                ),
            }
        )
    misses = in_model_order(pd.DataFrame(miss_rows))
    return false_negative.reset_index(drop=True), false_positive.reset_index(drop=True), misses


def disagreement_table(scored: pd.DataFrame) -> pd.DataFrame:
    prediction_columns = [f"pred_{SLUG[name]}" for name in MODEL_NAMES]
    rows = []
    for _, row in scored.iterrows():
        predictions = [int(row[column]) for column in prediction_columns]
        agree = len(set(predictions)) == 1
        if agree:
            continue
        rows.append(
            {
                "profile_id": row["profile_id"],
                "ground_truth_label": int(row["label"]),
                "ground_truth_text": "Misconfigured" if int(row["label"]) == 1 else "Compliant",
                "pred_logistic_regression": predictions[0],
                "pred_decision_tree": predictions[1],
                "pred_random_forest": predictions[2],
                "pred_gradient_boosting": predictions[3],
                "n_models_predicting_misconfigured": int(sum(predictions)),
                "predictions_agree": False,
                "vulnerabilities": "" if pd.isna(row["vulnerabilities"]) else str(row["vulnerabilities"]),
                "entity_type": row["entity_type"],
                "environment": row["environment"],
                "risk_score": row["risk_score"],
                "risk_level": row["risk_level"],
                "disagreement_meaning": (
                    "Count of differing hard predictions. Not a calibrated uncertainty score."
                ),
            }
        )
    columns = [
        "profile_id",
        "ground_truth_label",
        "ground_truth_text",
        "pred_logistic_regression",
        "pred_decision_tree",
        "pred_random_forest",
        "pred_gradient_boosting",
        "n_models_predicting_misconfigured",
        "predictions_agree",
        "vulnerabilities",
        "entity_type",
        "environment",
        "risk_score",
        "risk_level",
        "disagreement_meaning",
    ]
    if not rows:
        return pd.DataFrame(columns=columns)
    return pd.DataFrame(rows).sort_values(
        ["n_models_predicting_misconfigured", "profile_id"],
        ascending=[False, True],
    ).reset_index(drop=True)


def risk_tables(scored: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    n_positive = int((scored["label"] == 1).sum())
    band_rows = []
    for name in MODEL_NAMES:
        prediction = scored[f"pred_{SLUG[name]}"].to_numpy().astype(int)
        for level in LEVEL_ORDER:
            mask = scored["risk_level"].to_numpy() == level
            labels = scored.loc[mask, "label"].to_numpy().astype(int)
            preds = prediction[mask]
            scores = scored.loc[mask, "risk_score"]
            band_rows.append(
                {
                    "model": name,
                    "risk_level": level,
                    "n_profiles": int(mask.sum()),
                    "true_positives": int(((labels == 1) & (preds == 1)).sum()),
                    "false_positives": int(((labels == 0) & (preds == 1)).sum()),
                    "false_negatives": int(((labels == 1) & (preds == 0)).sum()),
                    "true_negatives": int(((labels == 0) & (preds == 0)).sum()),
                    "heuristic_score_min": float(scores.min()) if len(scores) else pd.NA,
                    "heuristic_score_max": float(scores.max()) if len(scores) else pd.NA,
                    "heuristic_definition": (
                        "Notebook weights, capped at 100. Bands are illustrative and are not an "
                        "independently validated real-world severity scale."
                    ),
                }
            )
    for level in LEVEL_ORDER:
        counts = [row["n_profiles"] for row in band_rows if row["risk_level"] == level]
        if len(set(counts)) != 1:
            raise RuntimeError("Heuristic band counts differ across models.")

    metric_rows = []

    def add_metric(method, model, population, population_size, ordered, k, notes, tie_break):
        defined = population_size >= k
        hits = int((ordered.head(k)["label"] == 1).sum()) if defined else pd.NA
        metric_rows.append(
            {
                "ranking_method": method,
                "model": model,
                "k": k,
                "ranking_population": population,
                "population_size": int(population_size),
                "positive_denominator": n_positive,
                "k_evaluated": int(k if defined else population_size),
                "positives_in_top_k": hits,
                "precision_denominator": k,
                "precision_at_k": (float(hits) / k) if defined else pd.NA,
                "recall_denominator": n_positive,
                "recall_at_k": (float(hits) / n_positive) if defined else pd.NA,
                "precision_defined": bool(defined),
                "tie_break": tie_break,
                "notes": notes,
            }
        )

    heuristic_order = scored.sort_values(
        ["risk_score", "profile_id"],
        ascending=[False, True],
        kind="mergesort",
    )
    for k in (10, 20, 50):
        add_metric(
            "heuristic_risk_score",
            "Heuristic risk score (not a classifier)",
            "All 200 held-out profiles, ordered by the heuristic risk score",
            len(scored),
            heuristic_order,
            k,
            "The classifier prediction is not used. Precision denominator is K. Recall denominator is the 60 held-out misconfigured profiles.",
            "risk_score descending, profile_id ascending",
        )

    for name in MODEL_NAMES:
        slug = SLUG[name]
        score_order = scored.sort_values(
            [f"score_{slug}", "profile_id"],
            ascending=[False, True],
            kind="mergesort",
        )
        hard = set(np.unique(np.round(scored[f"score_{slug}"], 10))).issubset({0.0, 1.0})
        probability_note = (
            "Ranking uses the model probability only. The heuristic score is not used. "
            "Precision denominator is K. Recall denominator is the 60 held-out misconfigured profiles."
        )
        if hard:
            probability_note += (
                " Held-out scores are only 0 and 1, so profile_id decides the order inside each score."
            )
        queue = scored[scored[f"pred_{slug}"] == 1]
        queue_order = queue.sort_values(
            ["risk_score", "profile_id"],
            ascending=[False, True],
            kind="mergesort",
        )
        for k in (10, 20, 50):
            add_metric(
                "model_misconfiguration_probability",
                name,
                "All 200 held-out profiles, ordered by P(misconfigured)",
                len(scored),
                score_order,
                k,
                probability_note,
                "misconfiguration probability descending, profile_id ascending",
            )
            queue_note = (
                "Population is the set of profiles this model predicted as misconfigured. "
                "Order is the heuristic risk score. Precision denominator is K. "
                "Recall denominator is the 60 held-out misconfigured profiles, not the model's true-positive count."
            )
            if len(queue) < k:
                queue_note += (
                    f" The queue contains {len(queue)} profiles, which is shorter than K={k}, "
                    "so Precision@K and Recall@K are not defined."
                )
            add_metric(
                "predicted_positives_ranked_by_heuristic",
                name,
                "Held-out profiles predicted misconfigured, ordered by the heuristic risk score",
                len(queue),
                queue_order,
                k,
                queue_note,
                "risk_score descending, profile_id ascending; model probability is not a sort key",
            )
    return pd.DataFrame(band_rows), pd.DataFrame(metric_rows)


def prediction_export(scored: pd.DataFrame) -> pd.DataFrame:
    columns = [
        "profile_id",
        "label",
        "vulnerabilities",
        "entity_type",
        "environment",
        "risk_score",
        "risk_level",
    ]
    for name in MODEL_NAMES:
        slug = SLUG[name]
        columns.extend([f"pred_{slug}", f"score_{slug}"])
    export = scored[columns].sort_values("profile_id").reset_index(drop=True)
    export["vulnerabilities"] = export["vulnerabilities"].fillna("")
    export["label"] = export["label"].astype(int)
    for name in MODEL_NAMES:
        export[f"pred_{SLUG[name]}"] = export[f"pred_{SLUG[name]}"].astype(int)
    return export


def configure_matplotlib():
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update(
        {
            "font.family": "DejaVu Sans",
            "font.size": 11,
            "axes.titlesize": 13,
            "axes.titleweight": "bold",
            "axes.labelsize": 11,
            "figure.facecolor": "white",
            "axes.facecolor": "white",
            "savefig.facecolor": "white",
            "axes.spines.top": False,
            "axes.spines.right": False,
        }
    )
    return plt


def save_figure(plt, figure, name: str) -> None:
    FIGURE_DIR.mkdir(parents=True, exist_ok=True)
    figure.savefig(FIGURE_DIR / name, dpi=300, bbox_inches="tight", pad_inches=0.25)
    plt.close(figure)


def short_labels(names) -> list[str]:
    return [str(name).replace(" ", "\n") for name in names]


def draw_charts() -> None:
    plt = configure_matplotlib()
    performance = in_model_order(pd.read_csv(OUT_DIR / "model_performance_comparison.csv"))
    confusion = pd.read_csv(OUT_DIR / "confusion_matrices.csv")
    cv = in_model_order(pd.read_csv(OUT_DIR / "cross_validation_comparison.csv"))
    predictions = pd.read_csv(OUT_DIR / "model_predictions.csv")
    misses = pd.read_csv(OUT_DIR / "vulnerability_miss_rates.csv")
    risk = pd.read_csv(OUT_DIR / "risk_prioritisation_results.csv")
    names = performance["model"].tolist()
    colours = [MODEL_COLOURS[name] for name in names]

    figure, axis = plt.subplots(figsize=(8.6, 5.2))
    bars = axis.bar(short_labels(names), performance["accuracy"], color=colours, width=0.72)
    for bar, value in zip(bars, performance["accuracy"]):
        axis.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 0.02,
            f"{value:.3f}",
            ha="center",
            va="bottom",
            fontsize=10,
        )
    axis.set_ylim(0, 1.12)
    axis.set_ylabel("Accuracy")
    axis.set_title("Held-out accuracy of the four classifiers\nMisconfigured is the positive class. n = 200.")
    save_figure(plt, figure, "fig01_accuracy_comparison.png")

    figure, axis = plt.subplots(figsize=(9.2, 5.4))
    metric_colours = {"Precision": "#0072B2", "Recall": "#D55E00", "F1-score": "#009E73"}
    x = np.arange(len(names))
    width = 0.24
    for index, (column, label) in enumerate(
        (("precision", "Precision"), ("recall", "Recall"), ("f1_score", "F1-score"))
    ):
        offset = (index - 1) * width
        bars = axis.bar(
            x + offset,
            performance[column],
            width=width,
            label=label,
            color=metric_colours[label],
        )
        for bar, value in zip(bars, performance[column]):
            axis.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.015,
                f"{value:.3f}",
                ha="center",
                va="bottom",
                fontsize=8,
            )
    axis.set_xticks(x, short_labels(names))
    axis.set_ylim(0, 1.18)
    axis.set_ylabel("Score")
    axis.set_title(
        "Held-out precision, recall and F1-score\nPositive class: misconfigured. n = 200, of which 60 are misconfigured."
    )
    axis.legend(frameon=False, ncol=3, loc="upper center", bbox_to_anchor=(0.5, 1.0))
    figure.tight_layout()
    save_figure(plt, figure, "fig02_precision_recall_f1.png")

    figure, axes = plt.subplots(2, 2, figsize=(10.6, 8.8), constrained_layout=True)
    vmax = float(confusion["count"].max())
    image = None
    for axis, name in zip(axes.ravel(), MODEL_NAMES):
        subset = confusion[confusion["model"] == name]
        matrix = np.zeros((2, 2), dtype=int)
        for _, row in subset.iterrows():
            matrix[int(row["actual_label"]), int(row["predicted_label"])] = int(row["count"])
        image = axis.imshow(matrix, cmap="Blues", vmin=0, vmax=vmax)
        axis.set_xticks([0, 1], ["Compliant", "Misconfigured"])
        axis.set_yticks([0, 1], ["Compliant", "Misconfigured"])
        axis.set_xlabel("Predicted")
        if axis in axes[:, 0]:
            axis.set_ylabel("Actual")
        else:
            axis.tick_params(axis="y", labelleft=False)
        axis.set_title(name)
        for spine in axis.spines.values():
            spine.set_visible(True)
            spine.set_color("#d0d5dd")
        for row_index in range(2):
            for column_index in range(2):
                value = matrix[row_index, column_index]
                colour = "white" if value > vmax * 0.62 else "#172033"
                axis.text(column_index, row_index, str(value), ha="center", va="center", color=colour, fontsize=13)
    figure.colorbar(image, ax=axes, fraction=0.046, pad=0.04)
    figure.suptitle(
        "Held-out confusion matrices (positive class = misconfigured, n = 200)",
        fontsize=14,
        fontweight="bold",
    )
    save_figure(plt, figure, "fig03_confusion_matrices.png")

    figure, axis = plt.subplots(figsize=(8.8, 5.4))
    bars = axis.bar(short_labels(names), cv["mean_f1"], color=colours, width=0.72)
    axis.errorbar(
        np.arange(len(names)),
        cv["mean_f1"],
        yerr=cv["f1_standard_deviation"],
        fmt="none",
        ecolor="#222222",
        elinewidth=1.2,
        capsize=5,
        capthick=1.2,
    )
    for index, row in cv.reset_index(drop=True).iterrows():
        axis.text(
            index,
            row["mean_f1"] + row["f1_standard_deviation"] + 0.025,
            f"{row['mean_f1']:.3f} ± {row['f1_standard_deviation']:.3f}",
            ha="center",
            va="bottom",
            fontsize=9,
        )
    axis.set_ylim(0, 1.18)
    axis.set_ylabel("Mean cross-validation F1")
    axis.set_title(
        "Training-set cross-validation F1 with fold standard deviation\n"
        "Five stratified folds, 800 training profiles. Error bars use the population standard deviation."
    )
    save_figure(plt, figure, "fig04_cv_f1_comparison.png")

    figure, axis = plt.subplots(figsize=(8.8, 5.3))
    x = np.arange(len(names))
    width = 0.36
    false_positives = axis.bar(
        x - width / 2,
        performance["false_positives"],
        width=width,
        label="False positives",
        color="#D55E00",
    )
    false_negatives = axis.bar(
        x + width / 2,
        performance["false_negatives"],
        width=width,
        label="False negatives",
        color="#332288",
    )
    for bars in (false_positives, false_negatives):
        for bar in bars:
            axis.text(
                bar.get_x() + bar.get_width() / 2,
                bar.get_height() + 0.25,
                str(int(bar.get_height())),
                ha="center",
                va="bottom",
                fontsize=10,
            )
    axis.set_xticks(x, short_labels(names))
    axis.set_ylabel("Held-out profiles")
    axis.set_ylim(0, max(performance["false_positives"].max(), performance["false_negatives"].max()) + 3)
    axis.set_title("False positives and false negatives on the held-out test set\nn = 200 (140 compliant, 60 misconfigured).")
    axis.legend(frameon=False)
    save_figure(plt, figure, "fig05_false_positive_false_negative.png")

    figure, axis = plt.subplots(figsize=(8.2, 5.2))
    one_model = risk[risk["model"] == MODEL_NAMES[0]].set_index("risk_level").loc[LEVEL_ORDER]
    bars = axis.bar(
        LEVEL_ORDER,
        one_model["n_profiles"],
        color=[LEVEL_COLOURS[level] for level in LEVEL_ORDER],
        width=0.72,
    )
    for bar, value in zip(bars, one_model["n_profiles"]):
        axis.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 1.2,
            str(int(value)),
            ha="center",
            va="bottom",
            fontsize=11,
        )
    axis.set_ylabel("Held-out profiles")
    axis.set_ylim(0, one_model["n_profiles"].max() + 18)
    axis.set_title(
        "Heuristic risk-band distribution on the held-out test set\n"
        "Illustrative notebook score. Not an independently validated severity scale. n = 200."
    )
    save_figure(plt, figure, "fig06_risk_severity_distribution.png")

    tag_rows = misses[misses["count_basis"] == "tag_on_misconfigured_held_out_profiles"].copy()
    support = (
        tag_rows.groupby("vulnerability", as_index=False)["n_misconfigured_profiles_with_tag"].first()
    )
    support = support[support["n_misconfigured_profiles_with_tag"] > 0]
    tag_order = [tag for tag in FOCUS_TAGS if tag in set(support["vulnerability"])]
    tag_order.extend(sorted(tag for tag in support["vulnerability"] if tag not in tag_order and tag != "(no annotation)"))
    if "(no annotation)" in set(support["vulnerability"]):
        tag_order.append("(no annotation)")
    figure, axis = plt.subplots(figsize=(10.4, 7.6))
    y = np.arange(len(tag_order))
    height = 0.18
    for index, name in enumerate(MODEL_NAMES):
        rates = []
        for tag in tag_order:
            value = tag_rows[(tag_rows["model"] == name) & (tag_rows["vulnerability"] == tag)]["miss_rate"].iloc[0]
            rates.append(float(value))
        axis.barh(
            y + (index - 1.5) * height,
            rates,
            height=height,
            label=name,
            color=MODEL_COLOURS[name],
        )
    tick_labels = []
    for tag in tag_order:
        n_profiles = int(support.loc[support["vulnerability"] == tag, "n_misconfigured_profiles_with_tag"].iloc[0])
        tick_labels.append(f"{display_tag(tag)} (n={n_profiles})")
    axis.set_yticks(y, tick_labels)
    axis.invert_yaxis()
    axis.set_xlim(0, 1.05)
    axis.set_xlabel("Miss rate")
    axis.set_title(
        "Vulnerability-specific missed detections\n"
        "Share of held-out misconfigured profiles with each annotation that the model called compliant.\n"
        "Annotations are retrospective labels and were not model inputs."
    )
    axis.legend(frameon=False, loc="upper center", bbox_to_anchor=(0.55, -0.12), ncol=4)
    figure.tight_layout()
    save_figure(plt, figure, "fig07_vulnerability_miss_rates.png")

    vote_counts = []
    prediction_columns = [f"pred_{SLUG[name]}" for name in MODEL_NAMES]
    votes = predictions[prediction_columns].sum(axis=1).astype(int)
    for count in range(5):
        vote_counts.append(int((votes == count).sum()))
    if sum(vote_counts) != len(predictions):
        raise RuntimeError("Disagreement chart counts do not cover the test set.")
    figure, axis = plt.subplots(figsize=(8.4, 5.2))
    bar_colours = ["#4C78A8" if count in (0, 4) else "#F58518" for count in range(5)]
    bars = axis.bar([str(count) for count in range(5)], vote_counts, color=bar_colours, width=0.72)
    for bar, value in zip(bars, vote_counts):
        axis.text(
            bar.get_x() + bar.get_width() / 2,
            bar.get_height() + 1.5,
            str(value),
            ha="center",
            va="bottom",
            fontsize=11,
        )
    axis.set_xlabel("Number of models predicting misconfigured")
    axis.set_ylabel("Held-out profiles")
    axis.set_ylim(0, max(vote_counts) + 20)
    axis.set_title(
        "Hard-label disagreement across the four classifiers\n"
        "Blue bars (0 and 4) are unanimous. Orange bars are disagreements. Not a calibrated uncertainty score. n = 200."
    )
    save_figure(plt, figure, "fig08_model_disagreement_distribution.png")


def as_bool(value) -> bool:
    if isinstance(value, (bool, np.bool_)):
        return bool(value)
    text = str(value).strip().lower()
    if text in {"true", "1", "yes"}:
        return True
    if text in {"false", "0", "no"}:
        return False
    raise ValueError(f"Cannot read a boolean from {value!r}.")


def fmt(value, digits: str = ".6f") -> str:
    try:
        if value is None or pd.isna(value):
            return "not defined"
    except (TypeError, ValueError):
        return str(value)
    return format(float(value), digits)


def md_table(frame: pd.DataFrame, columns: list[str], formats: dict | None = None) -> str:
    formats = formats or {}
    header = "| " + " | ".join(columns) + " |"
    separator = "| " + " | ".join("---" for _ in columns) + " |"
    body = []
    for _, row in frame.iterrows():
        cells = []
        for column in columns:
            value = row[column]
            if column in formats:
                cells.append(fmt(value, formats[column]))
            else:
                text = "" if pd.isna(value) else str(value)
                cells.append(text.replace("|", ", ").replace("\n", " "))
        body.append("| " + " | ".join(cells) + " |")
    return "\n".join([header, separator, *body])


def meta_map(frame: pd.DataFrame) -> dict[str, str]:
    return {str(row["key"]): str(row["value"]) for _, row in frame.iterrows()}


def count_table(series: pd.Series, label: str) -> pd.DataFrame:
    counts = series.fillna("(blank)").astype(str).value_counts()
    return pd.DataFrame({label: counts.index, "profiles": counts.values})


def build_report() -> str:
    performance = in_model_order(pd.read_csv(OUT_DIR / "model_performance_comparison.csv"))
    cv = in_model_order(pd.read_csv(OUT_DIR / "cross_validation_comparison.csv"))
    predictions = pd.read_csv(OUT_DIR / "model_predictions.csv")
    false_negatives = pd.read_csv(OUT_DIR / "false_negative_analysis.csv")
    false_positives = pd.read_csv(OUT_DIR / "false_positive_analysis.csv")
    misses = pd.read_csv(OUT_DIR / "vulnerability_miss_rates.csv")
    disagreement = pd.read_csv(OUT_DIR / "model_disagreement_analysis.csv")
    risk = pd.read_csv(OUT_DIR / "risk_prioritisation_results.csv")
    ranking = pd.read_csv(OUT_DIR / "risk_prioritisation_metrics.csv")
    hyperparameters = pd.read_csv(OUT_DIR / "model_hyperparameters.csv", keep_default_na=False)
    meta = meta_map(pd.read_csv(OUT_DIR / "run_metadata.csv"))
    hashes = pd.read_csv(OUT_DIR / "protected_file_hashes.csv")
    folds_path = OUT_DIR / "cross_validation_fold_scores.csv"
    folds = pd.read_csv(folds_path) if folds_path.exists() else None

    cv_ranked = cv.sort_values(["mean_f1", "f1_standard_deviation"], ascending=[False, True]).reset_index(drop=True)
    test_ranked = performance.sort_values("f1_score", ascending=False).reset_index(drop=True)
    cv_leader = cv_ranked.iloc[0]
    cv_second = cv_ranked.iloc[1]
    test_leader = test_ranked.iloc[0]
    gap = float(cv_leader["mean_f1"] - cv_second["mean_f1"])
    recall_leader = performance.sort_values(["recall", "f1_score"], ascending=False).iloc[0]
    precision_leader = performance.sort_values(["precision", "f1_score"], ascending=False).iloc[0]
    cv_recall_leader = cv.sort_values(["mean_recall", "mean_f1"], ascending=False).iloc[0]
    cv_precision_leader = cv.sort_values(["mean_precision", "mean_f1"], ascending=False).iloc[0]
    n_test = int(performance["n_test"].iloc[0])
    n_positive = int(performance["n_positive"].iloc[0])
    n_negative = int(performance["n_negative"].iloc[0])
    majority = n_negative / n_test
    vote_columns = [f"pred_{SLUG[name]}" for name in MODEL_NAMES]
    votes = predictions[vote_columns].sum(axis=1).astype(int)
    unanimous = int(((votes == 0) | (votes == 4)).sum())
    disagree_n = int(len(disagreement))
    if unanimous + disagree_n != n_test:
        raise RuntimeError("Agreement counts do not cover the held-out set.")

    hash_rows = hashes[hashes["relative_path"].isin([
        "02_iam_dataset.csv",
        "01_IAM_Data_Exploration.ipynb",
        "results/four_model_cv_comparison.csv",
        "models/logistic_regression.joblib",
        "models/decision_tree.joblib",
        "models/random_forest.joblib",
        "models/gradient_boosting.joblib",
    ])].copy()

    perf_view = performance.rename(
        columns={
            "model": "Model",
            "accuracy": "Accuracy",
            "precision": "Precision",
            "recall": "Recall",
            "f1_score": "F1-score",
            "macro_f1": "Macro F1",
            "weighted_f1": "Weighted F1",
            "roc_auc": "ROC-AUC",
            "true_positives": "TP",
            "true_negatives": "TN",
            "false_positives": "FP",
            "false_negatives": "FN",
        }
    )
    cv_view = cv.rename(
        columns={
            "model": "Model",
            "mean_accuracy": "Mean accuracy",
            "mean_precision": "Mean precision",
            "mean_recall": "Mean recall",
            "mean_f1": "Mean F1",
            "f1_standard_deviation": "F1 standard deviation",
            "max_absolute_gap_versus_recompute_ddof0": "Absolute gap vs recompute",
        }
    )
    rate_formats = {
        "Accuracy": ".6f",
        "Precision": ".6f",
        "Recall": ".6f",
        "F1-score": ".6f",
        "Macro F1": ".6f",
        "Weighted F1": ".6f",
        "ROC-AUC": ".6f",
        "Mean accuracy": ".6f",
        "Mean precision": ".6f",
        "Mean recall": ".6f",
        "Mean F1": ".6f",
        "F1 standard deviation": ".6f",
        "Absolute gap vs recompute": ".3e",
    }

    param_view_rows = []
    for name in MODEL_NAMES:
        subset = hyperparameters[hyperparameters["model"] == name]
        estimator = subset["estimator"].iloc[0]
        for parameter in REPORT_PARAMETERS:
            match = subset[subset["parameter"] == parameter]
            if match.empty:
                continue
            param_view_rows.append(
                {"Model": name, "Estimator": estimator, "Parameter": parameter, "Saved value": match["value"].iloc[0]}
            )
    param_view = pd.DataFrame(param_view_rows)

    error_view = performance[["model", "true_positives", "false_negatives", "false_positives", "true_negatives"]].rename(
        columns={
            "model": "Model",
            "true_positives": "Correctly detected misconfigurations (TP)",
            "false_negatives": "Missed misconfigurations (FN)",
            "false_positives": "False alarms (FP)",
            "true_negatives": "Correctly classified compliant profiles (TN)",
        }
    )
    overlap = (
        false_negatives["n_models_missed"]
        .value_counts()
        .reindex(range(5), fill_value=0)
        .rename_axis("Models missing the profile")
        .reset_index(name="Misconfigured profiles")
    )
    tag_rows = misses[misses["count_basis"] == "tag_on_misconfigured_held_out_profiles"].copy()
    support = tag_rows.groupby("vulnerability", as_index=False)["n_misconfigured_profiles_with_tag"].first()
    tag_order = [tag for tag in FOCUS_TAGS]
    tag_order.extend(sorted(tag for tag in support["vulnerability"] if tag not in tag_order))
    miss_cells = []
    for tag in tag_order:
        row = {"Vulnerability annotation": display_tag(tag)}
        n_profiles = int(support.loc[support["vulnerability"] == tag, "n_misconfigured_profiles_with_tag"].iloc[0])
        row["Held-out misconfigured profiles"] = n_profiles
        for name in MODEL_NAMES:
            match = tag_rows[(tag_rows["model"] == name) & (tag_rows["vulnerability"] == tag)].iloc[0]
            if n_profiles == 0 or pd.isna(match["miss_rate"]):
                row[name] = "not defined"
            else:
                row[name] = f"{int(match['n_missed'])}/{n_profiles} ({float(match['miss_rate']):.3f})"
        miss_cells.append(row)
    miss_view = pd.DataFrame(miss_cells)

    union = misses[misses["vulnerability"] == "(any other tag)"].copy()
    union_view_rows = []
    for name in MODEL_NAMES:
        match = union[union["model"] == name].iloc[0]
        union_view_rows.append(
            {
                "Model": name,
                "Profiles with any other tag": int(match["n_misconfigured_profiles_with_tag"]),
                "Missed": int(match["n_missed"]) if not pd.isna(match["n_missed"]) else "not defined",
                "Miss rate": fmt(match["miss_rate"], ".3f"),
            }
        )
    union_view = pd.DataFrame(union_view_rows)

    band_base = risk[risk["model"] == MODEL_NAMES[0]].set_index("risk_level").loc[LEVEL_ORDER].reset_index()
    band_view = band_base.rename(
        columns={
            "risk_level": "Heuristic band",
            "n_profiles": "Profiles",
            "heuristic_score_min": "Minimum score",
            "heuristic_score_max": "Maximum score",
        }
    )
    contingency_rows = []
    for _, row in risk.iterrows():
        contingency_rows.append(
            {
                "Model": row["model"],
                "Heuristic band": row["risk_level"],
                "Profiles": int(row["n_profiles"]),
                "TP": int(row["true_positives"]),
                "FP": int(row["false_positives"]),
                "FN": int(row["false_negatives"]),
                "TN": int(row["true_negatives"]),
            }
        )
    contingency = pd.DataFrame(contingency_rows)

    def ranking_view(method: str) -> pd.DataFrame:
        subset = ranking[ranking["ranking_method"] == method].copy()
        rows = []
        for _, row in subset.iterrows():
            rows.append(
                {
                    "Ranking": row["model"],
                    "K": int(row["k"]),
                    "Population size": int(row["population_size"]),
                    "Positives in top K": "not defined" if not as_bool(row["precision_defined"]) else int(row["positives_in_top_k"]),
                    "Precision@K": fmt(row["precision_at_k"], ".4f"),
                    "Recall@K": fmt(row["recall_at_k"], ".4f"),
                }
            )
        return pd.DataFrame(rows)

    curated_hash = hash_rows.rename(columns={"relative_path": "File", "sha256": "SHA-256", "bytes": "Bytes"})
    lines = []
    lines.append("# Experimental evaluation report")
    lines.append("")
    lines.append("**Dissertation title:** Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments")
    lines.append("")
    lines.append("**Programme:** MSc Cyber Security, Coventry University")
    lines.append("")
    lines.append(f"**Evaluation run:** {meta['run_utc']}")
    lines.append("")
    lines.append("**Software:** Python " + meta["python_version"] + ", scikit-learn " + meta["scikit_learn_version"] + ", pandas " + meta["pandas_version"] + ", NumPy " + meta["numpy_version"] + ", matplotlib " + meta["matplotlib_version"])
    lines.append("")
    lines.append("This report was written by `research_results/final_evaluation/run_final_evaluation.py` from the CSV files in the same directory. The figures are the PNG files in `figures/`. The numbers are the scores of the four saved pipelines on the reconstructed held-out split, together with the training-set cross-validation summary already stored by the notebook. No performance value in this report was typed in by hand.")
    lines.append("")
    lines.append("## 1. Introduction")
    lines.append("")
    lines.append("The research comparison in this dissertation is between four supervised classifiers of IAM configuration profiles: logistic regression, a decision tree, a random forest, and gradient boosting. Each profile carries a synthetic binary label. The positive class is misconfigured (label = 1). The negative class is compliant (label = 0). A separate heuristic assigns an illustrative risk score and a band (Low, Medium, High, or Critical). That score ranks review urgency. It does not decide the classifier's label.")
    lines.append("")
    lines.append("The purpose of this evaluation is to record, in one reproducible export, the held-out performance of the four saved pipelines, the training-set cross-validation summary, the profiles the models miss or flag in error, the vulnerability annotations attached to those misses, the profiles on which the four hard predictions differ, and the behaviour of the existing risk score beside those predictions. The Streamlit dashboard is a presentation layer and is outside this export.")
    lines.append("")
    lines.append("The labels and the vulnerability annotations were produced by the dataset generator. They support retrospective analysis. They are not features of the fitted pipelines. Nothing in this report treats a held-out metric as a detection rate for a live AWS account, and nothing in it treats disagreement among the four hard labels as a calibrated uncertainty score.")
    lines.append("")
    lines.append("## 2. Experimental setup")
    lines.append("")
    lines.append("The notebook separated `02_iam_dataset.csv` with `train_test_split(test_size=0.20, random_state=42, stratify=label)` before any detector was scored. This script reconstructs that split through the same call. The integrity check reports " + meta["train_rows"] + " training profiles (" + meta["train_positives"] + " misconfigured) and " + meta["test_rows"] + " held-out profiles (" + meta["test_positives"] + " misconfigured), with " + meta["overlap"] + " shared profile IDs. The SHA-256 of the sorted held-out profile IDs is `" + meta["holdout_sha256"] + "`, which matches the digest stored for this split.")
    lines.append("")
    lines.append("Every published classifier metric in section 6 uses these 200 held-out profiles only. The decision rule is the saved pipeline's `predict()` method, which applies the default probability threshold of 0.50. The script does not search thresholds on the test set. Precision, recall, and the positive-class F1-score use label 1 as the positive class. Macro F1 is the unweighted mean of the F1-scores of the two classes. Weighted F1 weights each class F1 by its support (140 compliant and 60 misconfigured). ROC-AUC uses `predict_proba` for class 1.")
    lines.append("")
    lines.append("The notebook also defined a rule-based detector on four binary flags. That detector is not one of the four saved pipelines, and it is omitted from these comparison tables so the export stays on the four learning algorithms.")
    lines.append("")
    lines.append("Figures use one colour per model when the chart compares models on a single measure: logistic regression `#0072B2`, decision tree `#E69F00`, random forest `#009E73`, and gradient boosting `#CC79A7`. Where a chart compares two or three measures, colour encodes the measure and the axis encodes the model. Heuristic bands use a separate palette because they are not model outputs.")
    lines.append("")
    lines.append("The script hashed every project file outside `research_results/`, `__pycache__/`, and `.pytest_cache/` before the evaluation and again after the outputs were written. The two inventories matched. The table below records the hashes of the principal research files at the start of the run.")
    lines.append("")
    lines.append(md_table(curated_hash, ["File", "SHA-256", "Bytes"]))
    lines.append("")
    lines.append("Reproduction command, from the project root:")
    lines.append("")
    lines.append("```text")
    lines.append("python research_results/final_evaluation/run_final_evaluation.py")
    lines.append("```")
    lines.append("")
    lines.append("## 3. Dataset and preprocessing")
    lines.append("")
    lines.append("`03_dataset_summary.json` records " + meta["summary_total"] + " profiles, of which " + meta["summary_compliant"] + " are compliant and " + meta["summary_misconfigured"] + " are misconfigured. The summary file does not record the random seed used to build the shipped table. The generator's command-line default compliant ratio is 0.5, while the shipped balance is 700 compliant profiles out of 1,000, so this file was not produced by an unmodified default ratio. This evaluation does not regenerate the dataset and does not replace any row.")
    lines.append("")
    lines.append("`04_generate_iam_dataset.py` assigns the binary label before it builds the policy. A compliant draw calls `make_compliant`. A misconfigured draw starts from a compliant policy and then injects one, two, or three vulnerability tags, with selection weights 0.5, 0.35, and 0.15. Some injections append extra tags as well as the tag that was drawn. Full administrator access, for example, also records `wildcard_action` and `wildcard_resource`. Tag counts are therefore overlapping descriptions, not a partition of the 300 misconfigured profiles. Profile identifiers are `uuid.uuid4()` values, which are not drawn from Python's `random` stream, so a seed does not by itself make a regenerated file byte-identical.")
    lines.append("")
    lines.append("The saved pipelines contain the preprocessor fitted in the notebook. Numeric columns, including the binary indicators, are passed through " + meta["numeric_transformer"] + ". Categorical columns are passed through " + meta["categorical_transformer"] + ". The numeric columns are: " + meta["numeric_columns"] + ". The categorical columns are: " + meta["categorical_columns"] + ". The model matrix excludes `profile_id`, `entity_name`, `vulnerabilities`, and `label`. This script passes the original columns and does not encode them a second time.")
    lines.append("")
    lines.append("Vulnerability strings remain available for the error analysis in sections 8 and 9. A miss rate for a tag is the share of held-out misconfigured profiles that carry that tag and that the model predicted as compliant. A profile with several tags contributes to each of those tags. That calculation happens after prediction.")
    lines.append("")
    lines.append("## 4. Model configurations")
    lines.append("")
    lines.append("The notebook printed scikit-learn " + meta["notebook_recorded_sklearn"] + " in the cell that saved the four pipelines. This run imported scikit-learn " + meta["scikit_learn_version"] + ". " + meta["sklearn_version_statement"])
    lines.append("")
    lines.append("Hyperparameters below are `get_params()` on the classifier step of each saved pipeline. The complete parameter dictionaries are in `model_hyperparameters.csv`. `max_depth=None` is the saved value and means the tree estimator was stored without a depth cap. No pipeline was refitted for this table.")
    lines.append("")
    lines.append(md_table(param_view, ["Model", "Estimator", "Parameter", "Saved value"]))
    lines.append("")
    lines.append("Every value in the table is read from the saved estimator. A parameter that an estimator does not implement is omitted for that model. A stored value of None is the value on the object, which leaves scikit-learn's default in place for that parameter. These are the configurations that produced the exported predictions. No pipeline was refitted to fill a missing setting.")
    deprecated = param_view[param_view["Saved value"] == "deprecated"]
    if len(deprecated):
        listed = "; ".join(f"{row['Model']} `{row['Parameter']}`" for _, row in deprecated.iterrows())
        lines.append("")
        lines.append(
            "The saved value `deprecated` appears for "
            + listed
            + ". Scikit-learn 1.9 returns that sentinel from `get_params()` for arguments the installed library no longer treats as an active setting. It is not a penalty or a splitting rule that was chosen by name. The solver, `C`, tree count, learning rate, and `random_state` in the same table are the values stored on the objects."
        )
    lines.append("")
    lines.append("## 5. Cross-validation results")
    lines.append("")
    lines.append("The notebook's four-model comparison used `StratifiedKFold(n_splits=5, shuffle=True, random_state=42)` on the training partition only, with accuracy, precision, recall, and F1 as the scorers. Precision, recall, and F1 in that scoring map are the binary scores for the positive class. The notebook wrote the mean of each score and the standard deviation of the five F1 scores to `results/four_model_cv_comparison.csv`. It did not write the five fold scores.")
    lines.append("")
    gap_display = "0" if float(meta["cv_max_abs_gap"]) == 0 else fmt(meta["cv_max_abs_gap"], ".3e")
    lines.append("The means and the F1 standard deviation in the table below are copied from that file. They were checked by repeating the same five-fold procedure on clones of the saved pipelines, using the 800 training profiles and `n_jobs=1`. Clones are temporary. The check compared each saved mean with the recomputed mean, and it compared the saved F1 standard deviation with NumPy's population standard deviation of the five fold F1 scores (divisor 5), which is what `ndarray.std()` returns and what the notebook cell called. The maximum absolute gap was " + gap_display + ". " + meta["cv_fold_statement"])
    lines.append("")
    lines.append(md_table(
        cv_view,
        ["Model", "Mean accuracy", "Mean precision", "Mean recall", "Mean F1", "F1 standard deviation", "Absolute gap vs recompute"],
        rate_formats,
    ))
    lines.append("")
    lines.append(f"Ordered by mean F1, {cv_leader['model']} is first at {float(cv_leader['mean_f1']):.6f} and {cv_second['model']} is second at {float(cv_second['mean_f1']):.6f}. The difference is {gap:.6f}. The leading model's F1 standard deviation is {float(cv_leader['f1_standard_deviation']):.6f}.")
    lines.append("")
    if folds is not None:
        lines.append("Because the recomputation matched the saved summary, the five fold scores from that check are stored in `cross_validation_fold_scores.csv`. Their origin column states that they were recomputed and were not in the original export. The fold index follows `StratifiedKFold` order. The saved model files were not opened for writing; their hashes after the fold loop matched the hashes taken before it.")
    else:
        lines.append("The recomputation did not match the saved summary within the acceptance tolerance, so this script does not export fold scores. Inventing fold values, or substituting the recomputed means for the notebook file, would break the link to the original export. The means in the table remain the saved file.")
    lines.append("")
    lines.append("Figure `figures/fig04_cv_f1_comparison.png` shows the saved mean F1 values with the saved F1 standard deviation as the error bar. The vertical axis starts at zero.")
    lines.append("")
    lines.append("## 6. Held-out test performance")
    lines.append("")
    lines.append(f"The held-out set contains {n_test} profiles, {n_positive} misconfigured and {n_negative} compliant. A classifier that always predicted compliant would score an accuracy of {majority:.6f}. Accuracy on this split should be read against that base rate. One additional correct profile changes accuracy by {1 / n_test:.6f}. One additional true positive changes recall by {1 / n_positive:.6f}.")
    lines.append("")
    lines.append(md_table(
        perf_view,
        ["Model", "Accuracy", "Precision", "Recall", "F1-score", "Macro F1", "Weighted F1", "ROC-AUC", "TP", "TN", "FP", "FN"],
        rate_formats,
    ))
    lines.append("")
    lines.append(f"On positive-class F1, {test_leader['model']} ranks first at {float(test_leader['f1_score']):.6f}. On recall, {recall_leader['model']} ranks first at {float(recall_leader['recall']):.6f} ({int(recall_leader['false_negatives'])} false negatives). On precision, {precision_leader['model']} ranks first at {float(precision_leader['precision']):.6f} ({int(precision_leader['false_positives'])} false positives). These ranks describe this 200-row split. Section 12 explains why they are not used to replace the training-set selection rule.")
    lines.append("")
    lines.append("ROC-AUC is reported because every saved pipeline implements `predict_proba`. The score is the model's own estimate of P(misconfigured). The project has no calibration curve, Platt scaling, or isotonic regression for these scores, so the AUC is a ranking summary and not evidence that a score of 0.80 is an 80 percent chance of a real misconfiguration.")
    hard_names = [name for name in MODEL_NAMES if meta.get(f"hard_scores__{SLUG[name]}") == "yes"]
    if len(hard_names) == 1:
        lines.append("")
        lines.append(
            f"On this held-out set, {hard_names[0]} produced scores of only 0 and 1. "
            "Its ROC-AUC therefore summarises a hard classification, and any top-K list sorted by that score breaks ties by profile ID."
        )
    elif hard_names:
        lines.append("")
        lines.append(
            "On this held-out set, "
            + ", ".join(hard_names)
            + " produced scores of only 0 and 1. Their ROC-AUC values summarise hard classifications, and any top-K list sorted by those scores breaks ties by profile ID."
        )
    lines.append("")
    lines.append("Figure `figures/fig01_accuracy_comparison.png` shows accuracy. Figure `figures/fig02_precision_recall_f1.png` shows precision, recall, and positive-class F1.")
    lines.append("")
    lines.append("## 7. Confusion matrix analysis")
    lines.append("")
    lines.append("Each confusion matrix uses the row as the generator label and the column as the prediction. The cell order in `confusion_matrices.csv` is true negative (actual 0, predicted 0), false positive (actual 0, predicted 1), false negative (actual 1, predicted 0), and true positive (actual 1, predicted 1). The four matrices are drawn with a shared colour scale in `figures/fig03_confusion_matrices.png`.")
    lines.append("")
    lines.append(md_table(error_view, list(error_view.columns)))
    lines.append("")
    for _, row in performance.iterrows():
        lines.append(
            f"{row['model']} correctly detected {int(row['true_positives'])} of {n_positive} misconfigured profiles and missed {int(row['false_negatives'])}. "
            f"It raised {int(row['false_positives'])} false alarms and correctly left {int(row['true_negatives'])} of {n_negative} compliant profiles unflagged."
        )
        lines.append("")
    perfect_precision = performance[np.isclose(performance["precision"].astype(float), 1.0)]
    largest_fn = performance.sort_values(["false_negatives", "model"], ascending=[False, True]).iloc[0]
    largest_fp = performance.sort_values(["false_positives", "model"], ascending=[False, True]).iloc[0]
    highest_recall = performance.sort_values(["recall", "model"], ascending=[False, True]).iloc[0]
    confusion_prose = (
        "The compliant class is the majority, so a low false-positive count and a high accuracy can coexist with a material number of misses. "
    )
    if len(perfect_precision):
        confusion_prose += (
            ", ".join(perfect_precision["model"].tolist())
            + " recorded precision of 1 on this split, so every profile flagged by that model was labelled misconfigured. "
        )
    confusion_prose += (
        f"The largest false-negative count is {int(largest_fn['false_negatives'])} for {largest_fn['model']}. "
        f"The highest recall is {float(highest_recall['recall']):.6f} for {highest_recall['model']}, "
        f"with {int(highest_recall['false_positives'])} false positives. "
        f"The largest false-positive count is {int(largest_fp['false_positives'])} for {largest_fp['model']}. "
        "These pairings describe this table. They are not a claim that one error pattern is acceptable in every deployment."
    )
    lines.append(confusion_prose)
    lines.append("")
    lines.append("## 8. False-positive and false-negative analysis")
    lines.append("")
    lines.append("`false_negative_analysis.csv` lists all 60 held-out misconfigured profiles, the four predictions, and a flag for each model that predicted compliant. That wide layout is what makes a missed profile comparable across the four algorithms. `false_positive_analysis.csv` lists held-out compliant profiles that at least one model flagged, again with all four predictions. Correctly classified compliant profiles that no model flagged are the true negatives in section 7; they are omitted from the false-positive file because they are not false alarms.")
    lines.append("")
    lines.append("A false negative is a synthetic misconfiguration that this detector would not place in a review queue. In an operational reading, the configuration would remain unexamined by the detector. That is why a security evaluation keeps recall beside precision: the two errors load different costs. This study does not measure those costs in incidents or analyst hours. The labels are generator labels, so the false-negative count is a count of missed synthetic cases.")
    lines.append("")
    lines.append("The next table counts, for the 60 misconfigured profiles, how many of the four models missed each profile. Zero means every model detected it.")
    lines.append("")
    lines.append(md_table(overlap, ["Models missing the profile", "Misconfigured profiles"]))
    lines.append("")
    missed_by_all = false_negatives[false_negatives["n_models_missed"] == 4]
    detected_by_all = false_negatives[false_negatives["n_models_missed"] == 0]
    lines.append(
        f"{len(detected_by_all)} misconfigured profiles were detected by all four models, and {len(missed_by_all)} were missed by all four. "
        f"The false-positive file contains {len(false_positives)} compliant profiles flagged by at least one model."
    )
    lines.append("")
    if len(missed_by_all):
        shown = ", ".join(f"`{value}`" for value in missed_by_all["profile_id"].head(8))
        lines.append(f"Profile IDs missed by all four models (up to eight shown; the CSV lists every one): {shown}.")
        lines.append("")
    if len(false_positives):
        alarm_overlap = (
            false_positives["n_models_false_alarm"]
            .value_counts()
            .sort_index()
            .rename_axis("Models raising a false alarm")
            .reset_index(name="Compliant profiles")
        )
        lines.append(md_table(alarm_overlap, ["Models raising a false alarm", "Compliant profiles"]))
        lines.append("")
    lines.append("Figure `figures/fig05_false_positive_false_negative.png` compares the false-positive and false-negative counts.")
    lines.append("")
    lines.append("## 9. Vulnerability-specific analysis")
    lines.append("")
    lines.append("The generator stores a pipe-separated annotation string on each misconfigured profile. The fitted pipelines never receive that string. The rates below are therefore a retrospective slice of the false negatives, grouped by an annotation the model did not see. They are not feature importances, and they are not proof that the model failed a particular AWS control in production.")
    lines.append("")
    lines.append("The four categories requested for the dissertation map onto the generator tags `missing_encryption`, `wildcard_resource`, `no_mfa_on_privileged`, and `no_condition_constraints`. Every other tag present on a held-out misconfigured profile is reported on its own row under the group Other. A cell is `missed/support (miss rate)`. The support is the number of held-out misconfigured profiles carrying the tag, and it does not depend on the model. Where several tags were injected together, the same profile is in more than one row.")
    lines.append("")
    lines.append(md_table(miss_view, ["Vulnerability annotation", "Held-out misconfigured profiles", *MODEL_NAMES]))
    lines.append("")
    lines.append("The following union counts a profile once if it carries at least one tag outside those four named categories. It overlaps the tag rows above, because a profile can carry both a named tag and another tag. It is included so the residual annotations are visible without adding the tag rows together.")
    lines.append("")
    lines.append(md_table(union_view, ["Model", "Profiles with any other tag", "Missed", "Miss rate"]))
    lines.append("")
    if len(union_view) and set(union_view["Missed"].astype(str)) == {"0"}:
        outside = int(union_view["Profiles with any other tag"].iloc[0])
        only_named = n_positive - outside
        lines.append(
            f"The union miss count is 0 for every model. Every false negative therefore sits among the {only_named} misconfigured profiles whose annotations come only from the four named categories. "
            f"The other {outside} misconfigured profiles, each of which carries at least one further tag, were detected by all four models. "
            "A displayed rate of 0.000 is that measured result. It is not a missing value."
        )
        lines.append("")
    lines.append("Figure `figures/fig07_vulnerability_miss_rates.png` plots the per-tag miss rates. Tags with no held-out support are omitted from the figure, and their rate is left undefined in the table rather than entered as zero.")
    lines.append("")
    lines.append("Two coverage limits follow from the generator and should be kept next to these rates. The tag `no_mfa_on_privileged` adds an allow statement without an MFA condition; the numeric feature `mfa_enabled` is copied from the surrounding context and is not set by that tag. The tag `missing_encryption` adds an `s3:PutObject` statement without a server-side encryption condition, and it does not strip encryption conditions from statements already on the policy. A missed profile annotated with one of those tags can therefore still look ordinary on the corresponding binary feature. The annotation describes the generator's injection. It does not guarantee a unique feature pattern.")
    lines.append("")
    lines.append("## 10. Model disagreement analysis")
    lines.append("")
    lines.append("`model_disagreement_analysis.csv` contains the held-out profiles for which the four hard predictions are not identical. `model_predictions.csv` contains all 200 profiles and is the source of the distribution chart. Predictions agree when all four labels are equal, which is a vote count of 0 or of 4. Vote counts of 1, 2, and 3 are disagreements. The vote count is a description of four binary decisions. It was not calibrated, it was not turned into a probability, and it was not used as an input feature.")
    lines.append("")
    lines.append(f"The four models agree on {unanimous} of {n_test} held-out profiles and disagree on {disagree_n}. The vote distribution, from zero models predicting misconfigured through to four, is " + ", ".join(str(int((votes == count).sum())) for count in range(5)) + ".")
    lines.append("")
    if disagree_n:
        label_counts = count_table(disagreement["ground_truth_text"], "Ground truth")
        entity_counts = count_table(disagreement["entity_type"], "Entity type")
        environment_counts = count_table(disagreement["environment"], "Environment")
        level_counts = count_table(disagreement["risk_level"], "Heuristic band")
        lines.append(md_table(label_counts, ["Ground truth", "profiles"]))
        lines.append("")
        lines.append(md_table(entity_counts, ["Entity type", "profiles"]))
        lines.append("")
        lines.append(md_table(environment_counts, ["Environment", "profiles"]))
        lines.append("")
        lines.append(md_table(level_counts, ["Heuristic band", "profiles"]))
        lines.append("")
        tag_lists = disagreement["vulnerabilities"].fillna("").map(parse_vulnerabilities)
        tagged = int(tag_lists.map(len).gt(0).sum())
        lines.append(
            f"Of the {disagree_n} disagreements, {tagged} profiles carry at least one vulnerability annotation and {disagree_n - tagged} carry none. "
            "Empty annotations are expected on many compliant profiles, because the generator stores vulnerability tags for the misconfigured class."
        )
        lines.append("")
        if tagged:
            counts = {}
            for tags in tag_lists:
                for tag in set(tags):
                    counts[tag] = counts.get(tag, 0) + 1
            tag_count_frame = pd.DataFrame(
                [{"Vulnerability annotation": display_tag(tag), "Disagreeing profiles": count} for tag, count in sorted(counts.items(), key=lambda item: (-item[1], item[0]))]
            )
            lines.append("Annotation counts below are profile counts, so a profile with two tags appears in two rows. They describe the disagreements. They do not rank real-world risk.")
            lines.append("")
            lines.append(md_table(tag_count_frame, ["Vulnerability annotation", "Disagreeing profiles"]))
            lines.append("")
    lines.append("Figure `figures/fig08_model_disagreement_distribution.png` shows the vote distribution for all 200 profiles.")
    lines.append("")
    lines.append("## 11. Risk prioritisation results")
    lines.append("")
    lines.append("The heuristic is the notebook function. On a blank profile the probed weights are: full administrator access " + meta["weight_full_admin"] + ", public principal " + meta["weight_public_principal"] + ", PassRole wildcard " + meta["weight_passrole"] + ", any positive privilege-escalation count " + meta["weight_priv_esc"] + ", wildcard resource " + meta["weight_wildcard_resource"] + ", wildcard action " + meta["weight_wildcard_action"] + ", MFA disabled " + meta["weight_mfa_disabled"] + ", and production " + meta["weight_prod"] + ". A privilege-escalation count of 3 scores the same " + meta["weight_priv_esc_three"] + " points as a count of 1, so the weight is applied once. The sum of the separate weights exceeds 100, and the function caps a fully loaded profile at " + meta["weight_cap"] + ". Bands are Low for 0–19, Medium for 20–39, High for 40–69, and Critical for 70–100. On this held-out set the engine's bands match `pandas.cut` with edges at 19, 39, 69, and 100.")
    lines.append("")
    lines.append("These bands are the dissertation's illustrative scale. This evaluation does not treat them as an independently validated AWS severity standard. A high band means the weighted flags on that synthetic profile add up to a high score. A model prediction of misconfigured means the classifier's decision rule fired. The two answers are stored in different columns.")
    lines.append("")
    lines.append(md_table(band_view, ["Heuristic band", "Profiles", "Minimum score", "Maximum score"], {"Minimum score": ".1f", "Maximum score": ".1f"}))
    lines.append("")
    lines.append("Figure `figures/fig06_risk_severity_distribution.png` shows those four counts. The next table crosses each band with each model's held-out decisions. True positives are misconfigured profiles the model flagged. False positives are compliant profiles the model flagged. False negatives are misconfigured profiles the model called compliant. The profile count in a band is the same for every model because the heuristic does not read the prediction.")
    lines.append("")
    lines.append(md_table(contingency, ["Model", "Heuristic band", "Profiles", "TP", "FP", "FN", "TN"]))
    lines.append("")
    lines.append("Precision@K and Recall@K are reported for K = 10, 20, and 50 under three rankings. The population and the denominators are fixed in `risk_prioritisation_metrics.csv`.")
    lines.append("")
    lines.append("1. **Heuristic risk score.** The population is all 200 held-out profiles. The order is the heuristic score descending, with `profile_id` ascending as the tie-break. The classifier is not consulted. Precision@K divides the number of generator-positive profiles in the first K by K. Recall@K divides that same number by 60, the number of misconfigured profiles in the held-out set.")
    lines.append("2. **Model misconfiguration probability.** The population is again all 200 held-out profiles. The order is that model's `predict_proba` for class 1, descending, with `profile_id` ascending as the tie-break. The heuristic is not consulted. The denominators are the same as in the heuristic ranking. This is a property of the model score, not of the risk band.")
    lines.append("3. **Predicted positives ranked by the heuristic.** The population is the subset the model predicted as misconfigured. The order is the heuristic score descending, with `profile_id` ascending as the tie-break. The model probability is not a sort key. Precision@K uses denominator K. Recall@K uses denominator 60, so it answers how much of the held-out misconfigured class sits inside the K highest-scoring flagged profiles. If the flagged queue is shorter than K, both metrics are left undefined and the queue length is reported. They are not replaced by a metric at a smaller K.")
    lines.append("")
    lines.append("### Heuristic ranking")
    lines.append("")
    lines.append(md_table(ranking_view("heuristic_risk_score"), ["Ranking", "K", "Population size", "Positives in top K", "Precision@K", "Recall@K"]))
    lines.append("")
    lines.append("### Model-probability ranking")
    lines.append("")
    lines.append(md_table(ranking_view("model_misconfiguration_probability"), ["Ranking", "K", "Population size", "Positives in top K", "Precision@K", "Recall@K"]))
    lines.append("")
    lines.append("### Flagged profiles ranked by the heuristic")
    lines.append("")
    lines.append(md_table(ranking_view("predicted_positives_ranked_by_heuristic"), ["Ranking", "K", "Population size", "Positives in top K", "Precision@K", "Recall@K"]))
    lines.append("")
    lines.append("## 12. Model-selection justification")
    lines.append("")
    lines.append(f"The selection rule already implemented for balanced performance ranks the four models by mean cross-validation F1 on the training partition and, in a tie, prefers the smaller F1 standard deviation. Under that rule the first model is {cv_leader['model']}. The project's recommendation helper returns the same model and marks the basis as measured cross-validation. This export does not introduce a different rule after seeing the test table.")
    lines.append("")
    lines.append(f"The held-out positive-class F1 ranks {test_leader['model']} first. That fact is a property of one stratified split of 200 profiles. Using it, or using it repeatedly while adjusting the choice, would turn the confirmation partition into a tuning set. The test metrics stay in section 6 as a report of generalisation on this split. They do not overwrite the cross-validation order and they do not change the saved files.")
    lines.append("")
    lines.append(
        f"The cross-validation gap between {cv_leader['model']} and {cv_second['model']} is {gap:.6f}. "
        f"The leading F1 standard deviation is {float(cv_leader['f1_standard_deviation']):.6f}. "
        + (
            "The gap is smaller than that standard deviation. Five folds of one synthetic training partition do not establish that the same order would appear in a new sample. This evaluation does not add a paired significance test that the notebook did not run, and it does not describe the leader as statistically superior."
            if gap < float(cv_leader["f1_standard_deviation"])
            else "The gap is at least as large as the leading standard deviation. Even so, the notebook did not run a paired significance test, and this evaluation does not add one. A larger gap on five folds is not, by itself, a claim of statistical superiority."
        )
    )
    lines.append("")
    lines.append(
        f"Precision and recall pull in different directions on these estimates. On the training-set cross-validation means, {cv_precision_leader['model']} has the highest precision ({float(cv_precision_leader['mean_precision']):.6f}) and {cv_recall_leader['model']} has the highest recall ({float(cv_recall_leader['mean_recall']):.6f}). "
        f"On the held-out split, {precision_leader['model']} has the highest precision ({float(precision_leader['precision']):.6f}, {int(precision_leader['false_positives'])} false positives) and {recall_leader['model']} has the highest recall ({float(recall_leader['recall']):.6f}, {int(recall_leader['false_negatives'])} false negatives). "
        "A deployment that treats a missed misconfiguration as the more serious error has a reason to look at recall. A deployment that treats analyst workload from false alarms as the tighter constraint has a reason to look at precision. Those are different objectives. The balanced-performance rule used here is mean F1, which trades the two off inside a single score and still leaves the small cross-validation gap unresolved."
    )
    lines.append("")
    lines.append("No model in this comparison is universally superior. Each ranking above names the partition and the measure that produced it. A change of measure, or a move from the training folds to this held-out split, changes which algorithm is first.")
    lines.append("")
    lines.append("## 13. Limitations and threats to validity")
    lines.append("")
    lines.append("**Synthetic profiles.** The 1,000 rows were assembled by a generator from service templates, random context fields, and injected statements. They are not a sample of a production AWS organisation. Class balance, 700 compliant and 300 misconfigured, is a property of the generated file. External validity to a live account is unmeasured.")
    lines.append("")
    lines.append("**Generator procedure.** The label is chosen first. The policy is then written to match that label. A misconfigured policy is a compliant policy plus one to three injected tags, with the weights stated in section 3. Several injections also force `Resource *` or a wildcard action, and a compliant policy can itself contain an explicit deny of `s3:*` on `Resource *`. Binary wildcard features are therefore not pure indicators of the positive class. A model can do well by recovering these construction rules.")
    lines.append("")
    lines.append("**Generator-induced patterns.** Tag co-occurrence is structural: full administrator access, PassRole wildcard, privilege escalation, cross-account trust, and NotAction allow all record `wildcard_resource` in the generator. Metrics that slice false negatives by tag inherit that overlap. `uuid.uuid4()` sits outside the seeded `random` stream, so the generator is not fully deterministic even when a seed is supplied. The shipped summary does not record the seed, and this study did not attempt to regenerate the file.")
    lines.append("")
    lines.append(f"**Small held-out sample.** The confirmation set has {n_test} profiles and {n_positive} positive labels, from a single `random_state=42` split. Moving one profile changes accuracy by {1 / n_test:.6f} and recall by {1 / n_positive:.6f}. Model order on this split is a noisy observation. Cross-validation reduces that dependence for selection, and it remains five folds of the same synthetic training partition.")
    lines.append("")
    lines.append("**No independent AWS validation.** The pipelines were not run against a live account export, a customer policy set, or an expert-labelled sample drawn independently of this generator. The study does not call AWS and does not require credentials. A result here is a result on this table.")
    lines.append("")
    lines.append("**Heuristic risk score.** The weights and the four bands are the notebook scale probed in section 11. They encode a teaching judgement about which flags should sort a queue. They were not fitted to incident outcomes, and this evaluation does not validate them against an external severity standard. Precision@K for the heuristic ranking measures recovery of the generator label, which is a circular check when the same generator wrote both the flags and the label.")
    lines.append("")
    lines.append("**Uncalibrated scores.** `predict_proba` is used for ROC-AUC and for the probability ranking. No reliability diagram or calibration model is part of the saved artefacts or of this export. Decision-tree scores that take only the values 0 and 1, where that is what the held-out output shows, are hard labels stored as probabilities. They should not be read as graded confidence.")
    lines.append("")
    lines.append("**Annotations and features.** Section 9 uses annotations the model never saw. Miss rates can stay high for a tag whose intended weakness is only partly reflected in the 21 input columns, as with privileged access lacking an MFA condition versus the separate `mfa_enabled` context flag. Global feature rankings and local explanations are outside this export. The held-out permutation file already in `results/` was not recomputed and is not a substitute for a local explanation.")
    lines.append("")
    lines.append("**Statistical comparison.** The cross-validation standard deviation quantifies fold-to-fold movement. It is not a confidence interval for a deployment, and no hypothesis test was added in this script. Small differences in mean F1 are reported as small differences.")
    lines.append("")
    lines.append("## 14. Conclusion")
    lines.append("")
    lines.append(f"On the training-set cross-validation summary stored with the project, {cv_leader['model']} has the highest mean F1 ({float(cv_leader['mean_f1']):.6f}), ahead of {cv_second['model']} by {gap:.6f}, which sits against a fold standard deviation of {float(cv_leader['f1_standard_deviation']):.6f}. On the 200 held-out profiles, {test_leader['model']} has the highest positive-class F1 ({float(test_leader['f1_score']):.6f}). {precision_leader['model']} has the highest held-out precision, and {recall_leader['model']} has the highest held-out recall. The balanced-performance choice remains the cross-validation leader, with the explicit limit that this evidence does not establish statistical or universal superiority.")
    lines.append("")
    lines.append("The error files show which misconfigured profiles each algorithm misses and which compliant profiles each one flags, including the profiles missed by every model and the profiles on which the four predictions differ. The vulnerability rates describe those misses after the fact. The risk tables keep the heuristic band separate from the classifier decision and define Precision@K and Recall@K with their populations and denominators. Together these outputs are the experimental record for the dissertation's comparison, error analysis, and risk-prioritisation discussion.")
    lines.append("")
    lines.append("## Output files")
    lines.append("")
    lines.append("| File | Role |")
    lines.append("| --- | --- |")
    lines.append("| `model_performance_comparison.csv` | Held-out metrics, confusion counts, hyperparameters, scikit-learn version |")
    lines.append("| `confusion_matrices.csv` | Four confusion matrices in long form |")
    lines.append("| `model_predictions.csv` | Held-out predictions and scores for all four models |")
    lines.append("| `cross_validation_comparison.csv` | Saved training-set cross-validation means and the recompute gap |")
    lines.append("| `cross_validation_fold_scores.csv` | Fold scores, only if the recompute matched the saved means |")
    lines.append("| `false_negative_analysis.csv` | All 60 held-out misconfigurations, with each model's miss flag |")
    lines.append("| `false_positive_analysis.csv` | Compliant profiles flagged by at least one model |")
    lines.append("| `vulnerability_miss_rates.csv` | Retrospective miss rates by annotation |")
    lines.append("| `model_disagreement_analysis.csv` | Profiles where the four hard predictions differ |")
    lines.append("| `risk_prioritisation_results.csv` | Heuristic bands crossed with each model's errors |")
    lines.append("| `risk_prioritisation_metrics.csv` | Precision@K and Recall@K with populations and denominators |")
    lines.append("| `model_hyperparameters.csv` | Full `get_params()` of each saved classifier |")
    lines.append("| `run_metadata.csv` | Split check, versions, probed risk weights |")
    lines.append("| `protected_file_hashes.csv` | SHA-256 inventory of files this script must not change |")
    lines.append("| `figures/fig01_accuracy_comparison.png` | Held-out accuracy |")
    lines.append("| `figures/fig02_precision_recall_f1.png` | Held-out precision, recall, and F1 |")
    lines.append("| `figures/fig03_confusion_matrices.png` | Four confusion matrices |")
    lines.append("| `figures/fig04_cv_f1_comparison.png` | Cross-validation F1 with standard deviation |")
    lines.append("| `figures/fig05_false_positive_false_negative.png` | False positives and false negatives |")
    lines.append("| `figures/fig06_risk_severity_distribution.png` | Heuristic band counts |")
    lines.append("| `figures/fig07_vulnerability_miss_rates.png` | Annotation-specific miss rates |")
    lines.append("| `figures/fig08_model_disagreement_distribution.png` | Vote distribution across the four models |")
    lines.append("")
    return "\n".join(lines) + "\n"


def build_metadata(score_notes: dict, cv_info: dict, signatures: dict[str, str]) -> pd.DataFrame:
    summary = load_summary()
    notebook = (ROOT / "01_IAM_Data_Exploration.ipynb").read_text(encoding="utf-8")
    recorded = "1.9.1" if "Scikit-learn version: 1.9.1" in notebook else "not found"
    version_statement = (
        "The evaluation environment matches that recorded version."
        if recorded == sklearn.__version__
        else "The evaluation environment does not match the version string printed in the notebook. Metrics in this report are the scores produced by the installed version loading the saved files."
    )
    fold_statement = (
        "The saved summary matched the recomputation, including the population standard deviation. "
        "Fold-level scores were not in the original file. They are exported from this matching recomputation and are labelled as such."
        if cv_info["ddof0_matches"]
        else "The recomputation did not match the saved summary, so fold-level scores were not exported."
    )
    integrity = verify_holdout_integrity()
    pre = preprocessor_description(MODEL_NAMES[0])
    weights = {
        "weight_full_admin": probe_risk(has_full_admin=1),
        "weight_public_principal": probe_risk(has_public_principal=1),
        "weight_passrole": probe_risk(has_passrole_wildcard=1),
        "weight_priv_esc": probe_risk(priv_esc_action_count=1),
        "weight_priv_esc_three": probe_risk(priv_esc_action_count=3),
        "weight_wildcard_resource": probe_risk(has_wildcard_resource=1),
        "weight_wildcard_action": probe_risk(has_wildcard_action=1),
        "weight_mfa_disabled": probe_risk(mfa_enabled=0),
        "weight_prod": probe_risk(is_prod=1),
        "weight_cap": probe_risk(
            has_full_admin=1,
            has_public_principal=1,
            has_passrole_wildcard=1,
            priv_esc_action_count=1,
            has_wildcard_resource=1,
            has_wildcard_action=1,
            mfa_enabled=0,
            is_prod=1,
        ),
    }
    for level, score in (
        ("Low", 0),
        ("Low", 19),
        ("Medium", 20),
        ("Medium", 39),
        ("High", 40),
        ("High", 69),
        ("Critical", 70),
        ("Critical", 100),
    ):
        if risk_level(score) != level:
            raise RuntimeError(f"Risk band probe failed for score {score}.")
    items = {
        "run_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "python_version": sys.version.split()[0],
        "scikit_learn_version": sklearn.__version__,
        "pandas_version": pd.__version__,
        "numpy_version": np.__version__,
        "matplotlib_version": __import__("matplotlib").__version__,
        "notebook_recorded_sklearn": recorded,
        "sklearn_version_statement": version_statement,
        "holdout_sha256": integrity["digest"],
        "digest_matches": str(integrity["digest_matches"]),
        "train_rows": str(integrity["train_rows"]),
        "test_rows": str(integrity["test_rows"]),
        "train_positives": str(integrity["train_positives"]),
        "test_positives": str(integrity["test_positives"]),
        "overlap": str(integrity["overlap"]),
        "cv_max_abs_gap": f"{cv_info['max_gap']:.12g}",
        "cv_fold_statement": fold_statement,
        "summary_total": str(summary["total_records"]),
        "summary_compliant": str(summary["compliant"]),
        "summary_misconfigured": str(summary["misconfigured"]),
        "protected_file_count": str(len(signatures)),
        **pre,
        **{key: f"{value:.1f}" for key, value in weights.items()},
    }
    for name, note in score_notes.items():
        slug = SLUG[name]
        items[f"hard_scores__{slug}"] = "yes" if note["hard_labels"] else "no"
        items[f"unique_scores__{slug}"] = str(note["count"])
        items[f"score_min__{slug}"] = f"{note['minimum']:.6f}"
        items[f"score_max__{slug}"] = f"{note['maximum']:.6f}"
    balanced = recommendation("Balanced performance")
    items["balanced_selection_model"] = balanced["model"]
    items["balanced_selection_basis"] = balanced["basis"]
    return pd.DataFrame([{"key": key, "value": value} for key, value in items.items()])


def assert_selection_consistent(metadata: pd.DataFrame, cv: pd.DataFrame) -> None:
    meta = meta_map(metadata)
    ranked = cv.sort_values(["mean_f1", "f1_standard_deviation"], ascending=[False, True])
    if meta["balanced_selection_model"] != ranked.iloc[0]["model"]:
        raise RuntimeError("The balanced-performance rule and the exported cross-validation table disagree.")
    if meta["balanced_selection_basis"] != "measured_cv":
        raise RuntimeError("Balanced performance was not based on cross-validation.")


def assert_outputs() -> None:
    required = [
        "model_performance_comparison.csv",
        "confusion_matrices.csv",
        "model_predictions.csv",
        "cross_validation_comparison.csv",
        "false_negative_analysis.csv",
        "false_positive_analysis.csv",
        "vulnerability_miss_rates.csv",
        "model_disagreement_analysis.csv",
        "risk_prioritisation_results.csv",
        "risk_prioritisation_metrics.csv",
        "model_hyperparameters.csv",
        "run_metadata.csv",
        "protected_file_hashes.csv",
        "EXPERIMENTAL_EVALUATION_REPORT.md",
        "figures/fig01_accuracy_comparison.png",
        "figures/fig02_precision_recall_f1.png",
        "figures/fig03_confusion_matrices.png",
        "figures/fig04_cv_f1_comparison.png",
        "figures/fig05_false_positive_false_negative.png",
        "figures/fig06_risk_severity_distribution.png",
        "figures/fig07_vulnerability_miss_rates.png",
        "figures/fig08_model_disagreement_distribution.png",
    ]
    meta = meta_map(pd.read_csv(OUT_DIR / "run_metadata.csv"))
    if "matched the recomputation" in meta["cv_fold_statement"]:
        required.append("cross_validation_fold_scores.csv")
    missing = [name for name in required if not (OUT_DIR / name).is_file() or (OUT_DIR / name).stat().st_size == 0]
    if missing:
        raise RuntimeError("Missing or empty evaluation outputs: " + ", ".join(missing))


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    FIGURE_DIR.mkdir(parents=True, exist_ok=True)
    before = protected_signatures(ROOT)
    require_generator_snippets()
    test = load_held_out()
    scored, performance, confusion, hyperparameters, score_notes = score_models(test)
    cv, folds, cv_info = recover_cross_validation(scored)
    false_negatives, false_positives, misses = error_tables(scored)
    disagreement = disagreement_table(scored)
    risk_results, risk_metrics = risk_tables(scored)
    predictions = prediction_export(scored)
    metadata = build_metadata(score_notes, cv_info, before)
    assert_selection_consistent(metadata, cv)

    write_csv(performance, "model_performance_comparison.csv")
    write_csv(confusion, "confusion_matrices.csv")
    write_csv(predictions, "model_predictions.csv")
    write_csv(cv, "cross_validation_comparison.csv")
    fold_path = OUT_DIR / "cross_validation_fold_scores.csv"
    if folds is None:
        if fold_path.exists():
            fold_path.unlink()
    else:
        write_csv(folds, "cross_validation_fold_scores.csv")
    write_csv(false_negatives, "false_negative_analysis.csv")
    write_csv(false_positives, "false_positive_analysis.csv")
    write_csv(misses, "vulnerability_miss_rates.csv")
    write_csv(disagreement, "model_disagreement_analysis.csv")
    write_csv(risk_results, "risk_prioritisation_results.csv")
    write_csv(risk_metrics, "risk_prioritisation_metrics.csv")
    write_csv(hyperparameters, "model_hyperparameters.csv")
    write_csv(metadata, "run_metadata.csv")
    hash_frame = pd.DataFrame(
        [{"relative_path": path, "sha256": digest, "bytes": (ROOT / path).stat().st_size} for path, digest in sorted(before.items())]
    )
    write_csv(hash_frame, "protected_file_hashes.csv")
    draw_charts()
    report = build_report()
    (OUT_DIR / "EXPERIMENTAL_EVALUATION_REPORT.md").write_text(report, encoding="utf-8")
    assert_outputs()

    after = protected_signatures(ROOT)
    if before != after:
        changed = sorted(path for path in set(before) | set(after) if before.get(path) != after.get(path))
        raise RuntimeError("Protected research files changed: " + ", ".join(changed[:20]))

    print("Held-out evaluation written to", OUT_DIR)
    print(performance[["model", "accuracy", "precision", "recall", "f1_score", "macro_f1", "weighted_f1", "roc_auc", "true_positives", "false_positives", "false_negatives", "true_negatives"]].to_string(index=False))
    print("Cross-validation max absolute gap:", cv_info["max_gap"])
    print("Fold scores exported:", folds is not None)
    print("Disagreements:", len(disagreement))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
