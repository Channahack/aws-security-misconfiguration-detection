import numpy as np
import pytest

from src.data_loader import held_out_test, training_partition, verify_holdout_integrity
from src.evaluation import (
    benchmark_model,
    classification_metrics,
    evaluate_benchmark_frame,
    recommendation,
    rule_based_detector,
)
from src.schema import HELDOUT_PROFILE_ID_SHA256, MODEL_NAMES


def test_holdout_split_matches_the_notebook_contract():
    report = verify_holdout_integrity()
    assert report["ok"]
    assert report["digest"] == HELDOUT_PROFILE_ID_SHA256
    train = training_partition()
    test = held_out_test()
    assert set(train["profile_id"]).isdisjoint(test["profile_id"])
    assert (test["partition"] == "held_out_test").all()
    assert (train["partition"] == "training").all()


def test_benchmark_uses_two_hundred_held_out_rows_only():
    metrics = {name: benchmark_model(name) for name in MODEL_NAMES}
    assert metrics["Logistic Regression"]["support"] == 200
    assert metrics["Logistic Regression"]["positive_support"] == 60
    assert metrics["Logistic Regression"]["dataset"] == "held_out_test"
    assert metrics["Logistic Regression"]["benchmark"] is True
    assert metrics["Logistic Regression"]["true_negative"] == 140
    assert metrics["Logistic Regression"]["false_positive"] == 0
    assert metrics["Logistic Regression"]["false_negative"] == 11
    assert metrics["Logistic Regression"]["true_positive"] == 49
    assert metrics["Logistic Regression"]["accuracy"] == pytest.approx(0.945)
    assert metrics["Logistic Regression"]["precision"] == pytest.approx(1.0)
    assert metrics["Logistic Regression"]["recall"] == pytest.approx(0.8166666667)
    total = (
        metrics["Random Forest"]["true_positive"]
        + metrics["Random Forest"]["true_negative"]
        + metrics["Random Forest"]["false_positive"]
        + metrics["Random Forest"]["false_negative"]
    )
    assert total == 200
    assert metrics["Random Forest"]["f1"] != pytest.approx(metrics["Decision Tree"]["f1"])
    assert metrics["Gradient Boosting"]["accuracy"] == pytest.approx(0.95)


def test_training_rows_cannot_be_scored_as_a_benchmark():
    with pytest.raises(ValueError, match="held-out"):
        evaluate_benchmark_frame(training_partition(), "Random Forest")


def test_confusion_matrix_counts_match_the_labels():
    test = held_out_test()
    predictions = rule_based_detector(test)
    metrics = classification_metrics(test["label"], predictions)
    assert metrics["support"] == 200
    matrix = metrics["matrix"]
    assert matrix.sum() == 200
    assert metrics["true_negative"] == matrix[0, 0]
    assert metrics["false_positive"] == matrix[0, 1]
    assert metrics["false_negative"] == matrix[1, 0]
    assert metrics["true_positive"] == matrix[1, 1]


def test_threshold_adjusted_result_is_not_marked_as_the_benchmark():
    adjusted = benchmark_model("Random Forest", 0.7)
    assert adjusted["benchmark"] is False
    assert adjusted["threshold_adjusted"] is True
    assert adjusted["support"] == 200


def test_recommendations_keep_measurement_and_interpretation_apart():
    balanced = recommendation("Balanced performance")
    assert balanced["model"] == "Random Forest"
    assert balanced["basis"] == "measured_cv"
    assert "statistical superiority" in balanced["reason"]

    missed = recommendation("Minimise missed misconfigurations")
    assert missed["model"] == "Random Forest"
    assert missed["basis"] == "measured_cv"

    alarms = recommendation("Minimise false alarms")
    assert alarms["model"] == "Logistic Regression"
    assert alarms["basis"] == "measured_cv"

    readable = recommendation("Prefer interpretability")
    assert readable["model"] == "Logistic Regression"
    assert readable["basis"] == "qualitative"
    assert "not a claim" in readable["reason"]


def test_rule_based_detector_is_binary_and_not_a_trained_model():
    predictions = rule_based_detector(held_out_test())
    assert predictions.shape == (200,)
    assert set(np.unique(predictions)).issubset({0, 1})
