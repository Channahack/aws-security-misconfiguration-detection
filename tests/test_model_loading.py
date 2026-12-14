import numpy as np
import pandas as pd

from src.data_loader import feature_columns, held_out_test, model_feature_frame
from src.model_service import load_model, predict_features
from src.schema import MODEL_NAMES


def test_all_saved_pipelines_load_and_expose_probabilities():
    columns = list(feature_columns())
    assert "label" not in columns
    assert "vulnerabilities" not in columns
    assert "profile_id" not in columns
    for name in MODEL_NAMES:
        model = load_model(name)
        assert list(model.named_steps) == ["preprocessor", "classifier"]
        assert hasattr(model, "predict_proba")
        assert list(model.named_steps["classifier"].classes_) == [0, 1]


def test_predictions_match_the_feature_schema_and_differ_by_model():
    test = held_out_test()
    features = model_feature_frame(test)
    assert list(features.columns) == list(feature_columns())
    batches = {name: predict_features(name, test, 0.50) for name in MODEL_NAMES}
    for batch in batches.values():
        assert batch.labels.shape == (200,)
        assert batch.scores.shape == (200,)
        assert set(np.unique(batch.labels)).issubset({0, 1})
        assert batch.threshold_adjusted is False
    assert not np.array_equal(batches["Logistic Regression"].labels, batches["Decision Tree"].labels)
    assert not np.array_equal(batches["Random Forest"].labels, batches["Gradient Boosting"].labels)


def test_default_threshold_matches_pipeline_predict():
    test = held_out_test()
    features = model_feature_frame(test)
    for name in MODEL_NAMES:
        direct = np.asarray(load_model(name).predict(features))
        batch = predict_features(name, test, 0.50)
        assert np.array_equal(direct, batch.labels)


def test_moving_the_threshold_changes_a_probabilistic_model():
    test = held_out_test()
    low = predict_features("Random Forest", test, 0.30)
    high = predict_features("Random Forest", test, 0.70)
    assert low.threshold_adjusted and high.threshold_adjusted
    assert not np.array_equal(low.labels, high.labels)


def test_unknown_model_and_empty_frame_are_rejected():
    test = held_out_test().head(1)
    try:
        predict_features("Not a model", test)
        raised = False
    except ValueError:
        raised = True
    assert raised
    try:
        predict_features("Logistic Regression", test.iloc[0:0])
        raised_empty = False
    except ValueError:
        raised_empty = True
    assert raised_empty
    assert isinstance(test, pd.DataFrame)
