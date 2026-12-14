# Project file inventory

Paths are relative to the folder that contains `app.py`.

## Application

| Path | Purpose |
| --- | --- |
| `app.py` | Streamlit entry point. Registers the eight pages and injects `assets/styles.css`. |
| `assets/styles.css` | Presentation rules: sidebar, metric wrapping, chart spacing. |
| `.streamlit/config.toml` | Streamlit theme. Hidden folder; keep it when copying the project. |
| `requirements.txt` | Runtime and test dependencies. Streamlit 1.67.0 and scikit-learn 1.9.1 are pinned. |
| `README.md` | How to install and launch the dashboard, and how to read a result. |
| `REPRODUCIBILITY_GUIDE.md` | Environment, commands and the expected numerical results. |
| `PROJECT_FILE_INVENTORY.md` | This file. |
| `FINAL_APPLICATION_VALIDATION.md` | What was tested, what passed, and what was not verified in the browser. |
| `DEMONSTRATION_SCRIPT.md` | Narration for a live recording. No demonstration video was produced. |
| `UI_UX_UPGRADE_REPORT.md` | Notes from the presentation upgrade. |

## Pages

| Path | Purpose |
| --- | --- |
| `views/overview.py` | Security Overview. |
| `views/model_evaluation.py` | One-model metrics, confusion matrix and threshold behaviour. |
| `views/model_comparison.py` | Four-model held-out comparison and the training-set cross-validation table. |
| `views/iam_scanner.py` | Single-profile scan and CSV upload. |
| `views/risk_prioritisation.py` | Heuristic bands, disagreement counts and filtered findings. |
| `views/policy_explorer.py` | Original synthetic policy JSON, features and generator annotations. |
| `views/explainable_ai.py` | Held-out permutation importance. Not a local explanation and not SHAP. |
| `views/methodology.py` | Split, selection rule, limitations and ethics. |

## Source

| Path | Purpose |
| --- | --- |
| `src/data_loader.py` | Resolves the project root from this file and loads the dataset and held-out split. |
| `src/schema.py` | Feature lists, model names, the 0.50 threshold and the held-out profile-ID digest. |
| `src/model_service.py` | Loads the four pipelines. Uses `predict()` at 0.50 and a score cut otherwise. |
| `src/evaluation.py` | Metrics, the four-model benchmark and the rule-based baseline. |
| `src/risk_engine.py` | Notebook risk weights, cap, bands, factor text and remediation lines. |
| `src/assessment.py` | Joins predictions, scores and heuristic results for a scope. |
| `src/validation.py` | CSV schema checks, including rejection of unsafe uploads. |
| `src/explanations.py` | Plain-English feature notes and permutation importance. |
| `src/findings.py` | Table filters. Filters do not change the benchmark population. |
| `src/charts.py` | Plotly figures and the shared colour map. |
| `src/components.py` | Shared sidebar, KPI cards, findings table and detail panel. |
| `src/ui.py` | Page chrome and banners. |

## Research artefacts

| Path | Purpose |
| --- | --- |
| `01_IAM_Data_Exploration.ipynb` | Original notebook. Not modified by the dashboard. |
| `01_iam_dataset.json` | Nested synthetic policy documents. |
| `02_iam_dataset.csv` | Flattened 1,000-profile table. |
| `04_generate_iam_dataset.py` | Generator used to build the synthetic profiles. |
| `05_DATASET_DOCUMENTATION.pdf` | Dataset note shipped with the Mendeley data, when present. |
| `models/*.joblib` | Four saved pipelines and `feature_columns.joblib`. |
| `results/` | Notebook cross-validation export and the cached permutation table. |
| `research_results/final_evaluation/` | Experimental report, critical-error analysis, metric tables and protected-file hashes. |
| `research_results/risk_evaluation/` | Risk-band, ranking and baseline evaluation, plus the six figures. |
| `research_results/detection_time_evaluation/` | Detection-time benchmark. `run_detection_time_evaluation.py` reloads the saved models and writes the report, system specifications, measurement tables and eight 300 DPI figures. It does not retrain a model. |
| `RESEARCH_INTEGRITY_VERIFICATION.md` | Comparison of the current risk engine with the archived protected copy, and the review of unsupported timing claims. |

The nested copy under `AWS IAM Policy Configuration Profiles Dataset for/` is the original dataset bundle. Keep it. Do not edit either copy of the CSV.

## Tests and screenshots

| Path | Purpose |
| --- | --- |
| `tests/` | Pytest suite for models, metrics, risk scores, uploads and findings filters. |
| `screenshots/final/` | Captures of the running dashboard used in the supervisor package. |

## What is not part of the research result

`.venv/`, `__pycache__/`, `.pytest_cache/`, `.git/` and editor caches are local tools. They are excluded from the supervisor archive.
