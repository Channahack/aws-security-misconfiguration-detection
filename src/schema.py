"""Feature schema and model registry taken from the dissertation notebook.

The saved pipelines already one-hot encode and scale these columns.
Callers must pass the original columns, in this order, and must not
encode them again.
"""

from __future__ import annotations

MODEL_FILES = {
    "Logistic Regression": "logistic_regression.joblib",
    "Decision Tree": "decision_tree.joblib",
    "Random Forest": "random_forest.joblib",
    "Gradient Boosting": "gradient_boosting.joblib",
}

MODEL_NAMES = list(MODEL_FILES)

DEFAULT_MODEL = "Random Forest"
DEFAULT_THRESHOLD = 0.50

# Columns the notebook excluded before training.
EXCLUDED_COLUMNS = (
    "profile_id",
    "entity_name",
    "vulnerabilities",
    "label",
    "label_text",
    "policy_name",
    "created_at",
    "partition",
    "prediction",
    "prediction_label",
    "misconfiguration_score",
    "risk_score",
    "risk_level",
    "risk_factors",
    "synthetic_label",
)

CATEGORICAL_FEATURES = ("entity_type", "environment")

BINARY_FEATURES = (
    "has_wildcard_action",
    "has_wildcard_resource",
    "has_full_admin",
    "has_public_principal",
    "has_passrole_wildcard",
    "has_mfa_condition",
    "has_ip_condition",
    "has_encryption_condition",
    "uses_notaction",
    "cross_account_trust",
    "mfa_enabled",
    "is_prod",
)

COUNT_FEATURES = (
    "num_statements",
    "num_allow",
    "num_deny",
    "priv_esc_action_count",
    "num_conditions",
    "total_action_count",
    "access_key_age_days",
)

ALLOWED_ENTITY_TYPES = frozenset({"user", "role"})
ALLOWED_ENVIRONMENTS = frozenset({"dev", "prod", "sandbox", "staging"})

HELD_OUT_SCOPE = "Held-out test set"
ALL_PROFILES_SCOPE = "All labelled profiles"

POSITIVE_LABEL = 1
NEGATIVE_LABEL = 0

MAX_UPLOAD_BYTES = 5 * 1024 * 1024

# Reconstructed stratified 80/20 split of 02_iam_dataset.csv.
# test_size=0.20, random_state=42, stratify=label.
HELDOUT_PROFILE_ID_SHA256 = (
    "c3534f3083168bd8bbe0009e090c9db2e5a002569d3ddb9fc9d179f2b033c7e4"
)
HELDOUT_SIZE = 200
HELDOUT_POSITIVES = 60
TRAIN_SIZE = 800
TRAIN_POSITIVES = 240
