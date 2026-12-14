# Reproducibility guide

This guide is for a reader who has the project folder and does not have the original computer. Every path below is relative to the folder that contains `app.py`.

## Software used to produce the recorded results

- Operating system: Windows
- Python: 3.12.10
- Streamlit: 1.67.0
- scikit-learn: 1.9.1

The saved pipelines were pickled with scikit-learn 1.9.1. Load them with that release. A different scikit-learn release can fail to unpickle a pipeline or can change a prediction.

## Create a virtual environment

From the project folder:

```bash
python -m venv .venv
```

Windows:

```bash
.venv\Scripts\activate
python -m pip install -r requirements.txt
```

macOS or Linux:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
```

`requirements.txt` pins Streamlit and scikit-learn and sets minimum versions for pandas, NumPy, Plotly, joblib and pytest. Matplotlib is not required to run the dashboard. It is used to regenerate the risk-evaluation figures and the detection-time figures.

## Launch the dashboard

```bash
python -m streamlit run app.py
```

Open the local URL Streamlit prints, usually `http://localhost:8501`. Leave the scope on **Held-out test set** and the threshold on **0.50** when you want the published benchmark.

## Automated tests

```bash
python -m pytest
```

The expected result on this project is 32 passed, 0 failed and 0 skipped. Do not treat the suite as passed unless pytest itself prints that result.

## Reproduce the experimental evaluation

```bash
python research_results/final_evaluation/run_final_evaluation.py
```

That script rebuilds the held-out comparison from the saved models and the original stratified split. It writes tables under `research_results/final_evaluation/`. It does not retrain the saved pipelines and it does not change the dataset.

## Reproduce the risk-prioritisation evaluation

```bash
python research_results/risk_evaluation/run_risk_evaluation.py
```

That script reads the saved models, the held-out profiles and the existing risk engine. It writes tables and figures under `research_results/risk_evaluation/`. It does not change weights, thresholds or published metrics. Regenerating the figures needs Matplotlib.

## Reproduce the detection-time evaluation

```bash
python research_results/detection_time_evaluation/run_detection_time_evaluation.py
```

The script loads the saved pipelines and times them. It does not retrain a model, edit the notebook, change the dataset, or change a threshold or risk weight. It writes tables, 300 DPI figures and `DETECTION_TIME_EVALUATION.md` under `research_results/detection_time_evaluation/`. Regenerating the figures needs Matplotlib.

The timings are elapsed times on one computer. A second run will move with operating-system scheduling. The packaged report was produced on this machine:

- Processor: AMD Ryzen 9 7900X, 12 physical cores, 24 logical processors, CIM MaxClockSpeed 4701 MHz
- Installed memory: 34,359,738,368 bytes (32.00 GiB) in two modules. The operating system reported 33,461,366,784 bytes visible.
- Operating system: Windows 11 Home, version 10.0.26300
- Python 3.12.10, scikit-learn 1.9.1

Loading figures from that run are warm-cache deserialisation after the files had already been read. They are not a cold start. Median load times were logistic regression 0.597 ms, decision tree 0.683 ms, gradient boosting 5.147 ms, and random forest 23.413 ms.

Median single-profile `predict()` latency, 100 calls across 20 held-out profiles: rule-based detector 0.370 ms, decision tree 1.973 ms, logistic regression 2.037 ms, gradient boosting 2.203 ms, random forest 8.596 ms. Median decision time for all 200 held-out profiles: rule 0.394 ms, logistic regression 2.354 ms, gradient boosting 2.395 ms, decision tree 2.450 ms, random forest 10.589 ms. The highest throughput was the rule at 1,000 rows, about 2.34 million profiles per second. That batch uses the full table for timing only. Accuracy was not calculated on it.

Random Forest remains the selected model because of training-set cross-validation F1. Local inference time is not AWS API latency and does not include raw JSON feature extraction.

## Expected research results

The benchmark population is the original stratified 80/20 split with `random_state=42`:

- 200 held-out profiles
- 140 compliant profiles
- 60 misconfigured profiles
- Held-out profile-ID SHA-256: `c3534f3083168bd8bbe0009e090c9db2e5a002569d3ddb9fc9d179f2b033c7e4`

Positive class is misconfigured. The default decision rule is each saved pipeline's `predict()`, which matches a 0.50 cut on `predict_proba` for class 1. Scores are uncalibrated.

| Model | Accuracy | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Logistic Regression | 0.9450 | 1.0000 | 0.8167 | 0.8991 |
| Decision Tree | 0.9000 | 0.8030 | 0.8833 | 0.8413 |
| Random Forest | 0.9300 | 0.8966 | 0.8667 | 0.8814 |
| Gradient Boosting | 0.9500 | 0.9808 | 0.8500 | 0.9107 |
| Rule-based baseline | 0.8550 | 1.0000 | 0.5167 | 0.6813 |

Random Forest is the selected model because it has the highest training-set cross-validation F1. Gradient Boosting has the highest observed F1 on this held-out split. That held-out observation was not used to choose the model. The cross-validation gap is smaller than the forest's F1 standard deviation, so the comparison does not claim statistical superiority.

Heuristic risk bands on the same 200 profiles:

- Low: 93
- Medium: 81
- High: 22
- Critical: 4

The weights and band edges are the notebook values. The scores are not an independently validated severity scale.

## Troubleshooting

- **A model file will not load.** Confirm `python -c "import sklearn; print(sklearn.__version__)"` prints `1.9.1`, then reinstall with `python -m pip install -r requirements.txt`.
- **Streamlit says the port is in use.** Stop the other process or run `python -m streamlit run app.py --server.port 8502`.
- **The overview is not in benchmark mode.** Set the sidebar threshold to 0.50 and the scope to Held-out test set. Any other threshold is exploratory. "All labelled profiles" includes the 800 training rows and is not the benchmark.
- **A CSV upload is rejected.** The file must be a CSV with the feature columns listed in `models/feature_columns.joblib`. Pickle and joblib uploads are rejected. A file without a label column can be scored, but it will not show accuracy.
- **Figures are missing after a fresh checkout.** The PNG files under `research_results/risk_evaluation/figures/` and `research_results/detection_time_evaluation/figures/` are already in the project. Regenerate them only with the commands above, after installing Matplotlib. Detection-time numbers will differ across computers.
- **Paths.** The application resolves data and models from the location of `src/data_loader.py`. It does not need the original drive letter.
