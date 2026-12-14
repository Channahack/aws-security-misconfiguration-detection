"""Confirm the organised project still has its research inputs."""

from __future__ import annotations

import csv
import hashlib
import importlib
import sys
from pathlib import Path

import joblib

ROOT = Path(r"E:\desertation'")
sys.path.insert(0, str(ROOT))

REQUIRED = [
    "01_iam_dataset.json",
    "02_iam_dataset.csv",
    "01_IAM_Data_Exploration.ipynb",
    "models/logistic_regression.joblib",
    "models/decision_tree.joblib",
    "models/random_forest.joblib",
    "models/gradient_boosting.joblib",
    "models/feature_columns.joblib",
    "src/risk_engine.py",
    "research_results/final_evaluation/model_performance_comparison.csv",
    "research_results/detection_time_evaluation/DETECTION_TIME_EVALUATION.md",
    "research_results/risk_evaluation/RISK_PRIORITISATION_EVALUATION.md",
    "supervisor_package/dashboard.zip",
    "backups/dashboard_before_detection_time_evaluation.zip",
    "backups/desertation' (2).zip",
    "documentation/package_tools/historical_risk_engine.py",
]
GONE = [
    Path(r"E:\dashboard.zip"),
    Path(r"E:\dashboard_before_soc_redesign.zip"),
    Path(r"E:\dashboard_before_detection_time_evaluation.zip"),
    Path(r"E:\desertation' (2).zip"),
    Path(r"E:\soc_ui_backup_before"),
    Path(r"E:\dashboard_build"),
]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def main() -> None:
    missing = [name for name in REQUIRED if not (ROOT / name).is_file()]
    print("missing_required", missing)
    still_there = [str(path) for path in GONE if path.exists()]
    print("sources_still_present", still_there)
    package = ROOT / "supervisor_package" / "dashboard.zip"
    print("package", package.stat().st_size, sha256(package))
    before = (ROOT / "documentation" / "protected_hashes_before_organisation.csv").read_text(encoding="utf-8")
    after = (ROOT / "documentation" / "protected_hashes_after_organisation.csv").read_text(encoding="utf-8")
    print("protected_tables_match", before == after)
    risk = sha256(ROOT / "src" / "risk_engine.py")
    historical = sha256(ROOT / "documentation" / "package_tools" / "historical_risk_engine.py")
    print("current_risk", risk, (ROOT / "src" / "risk_engine.py").stat().st_size)
    print("historical_risk", historical, (ROOT / "documentation" / "package_tools" / "historical_risk_engine.py").stat().st_size)
    for name in (
        "logistic_regression.joblib",
        "decision_tree.joblib",
        "random_forest.joblib",
        "gradient_boosting.joblib",
        "feature_columns.joblib",
    ):
        joblib.load(ROOT / "models" / name)
        print("loaded", name)
    for module in (
        "app",
        "views.overview",
        "views.model_evaluation",
        "views.model_comparison",
        "views.iam_scanner",
        "views.risk_prioritisation",
        "views.policy_explorer",
        "views.explainable_ai",
        "views.methodology",
    ):
        importlib.import_module(module)
        print("imported", module)
    with (ROOT / "research_results" / "final_evaluation" / "protected_file_hashes.csv").open(encoding="utf-8", newline="") as handle:
        rows = list(csv.DictReader(handle))
    print("manifest_rows", len(rows))


if __name__ == "__main__":
    main()
