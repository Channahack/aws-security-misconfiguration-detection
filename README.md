# AWS Cloud Security Intelligence

Machine learning dashboard for the Coventry University MSc Cyber Security dissertation:

**Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments.**

The application loads the four pipelines already trained in `01_IAM_Data_Exploration.ipynb`. It does not replace that methodology, retrain those files during normal use, or present synthetic scores as a live AWS assessment.

Research prototype — results are based on synthetic AWS IAM configurations and do not represent a live AWS security assessment.

## Navigation

Launch the historical research dashboard from the project root:

```text
streamlit run app.py
```

The application does not call AWS. Live approval flags stay false. Pages are grouped as follows.

- Security Overview: Security Intelligence, the saved multi-service facts.
- Multi-Service AWS Security: Service Assessment, Rule Catalogue, Experimental Findings and Risk Heuristics.
- Experimental Evaluation: Combined Evaluation and Detection Time.
- IAM Machine Learning Research: the original eight study pages, with Methodology moved to the next group. IAM Study Overview, Model Evaluation, Model Comparison, IAM Scanner, IAM Risk Prioritisation, Policy Explorer and Explainable AI remain.
- Research Methodology: IAM Methodology and Objective Traceability.

The IAM sidebar controls apply to the machine-learning pages. They do not start a cloud scan. Undefined experimental rates are shown as Undefined or N/A.

## What the audit established

Before the dashboard was written, the project files were checked against the notebook:

- `02_iam_dataset.csv` has 1,000 profiles: 700 compliant and 300 misconfigured.
- The notebook split is stratified 80/20 with `random_state=42`: 800 training profiles (240 misconfigured) and 200 held-out profiles (60 misconfigured). No profile ID is in both partitions.
- Saved feature columns exclude `profile_id`, `entity_name`, `vulnerabilities` and `label`.
- Each saved file is a scikit-learn pipeline with a fitted preprocessor and classifier. The installed scikit-learn is 1.9.1, the same version recorded when the models were saved. The dashboard does not scale or one-hot encode those columns a second time.
- On the held-out partition the four models do not make the same predictions, so changing the model changes the metrics.
- Logistic regression on that partition: accuracy 0.945, precision 1.000, recall 0.817, F1 0.899 (140 true negatives, 0 false positives, 11 false negatives, 49 true positives).
- Random forest leads the saved training-set cross-validation F1 (0.8935). Gradient boosting is close (0.8894), and the gap is smaller than the forest's F1 standard deviation (0.0188). The dashboard does not call that a statistically significant win.
- On this particular held-out split, gradient boosting has the highest F1. That check is shown separately. It was not used to choose the model.
- The decision tree and random forest reach perfect training accuracy. That is why training accuracy is not the selection metric.
- The generator assigns the label before it builds the policy. Several binary features never appear on compliant profiles, so models can learn generator rules.
- `is_prod` repeats `environment == prod`. That is redundant encoding, not target leakage.
- Risk scores use the notebook weights and the cap of 100. They are not model probabilities.

`results/iam_test_dataset.csv` was not present. The held-out partition is reconstructed with the notebook's `train_test_split` arguments every time. Benchmark functions refuse a frame that is not entirely the held-out partition.

## Dataset

The flattened table is `02_iam_dataset.csv`. The nested policy documents are `01_iam_dataset.json`. Both come from the approved Mendeley synthetic AWS IAM Policy Configuration Profiles dataset. `04_generate_iam_dataset.py` shows the generator: it draws the label first, then calls the compliant or misconfigured policy builder. `05_DATASET_DOCUMENTATION.pdf` is the dataset note.

Do not describe these benchmark numbers as verified detection accuracy on real AWS accounts.

### Dataset Attribution

- **Dataset:** AWS IAM Policy Configuration Profiles Dataset for Cloud Misconfiguration Detection
- **Author:** Owes Quruny Shubho
- **Repository:** Mendeley Data
- **Version:** 1
- **Publication date:** 13 July 2026
- **DOI:** https://doi.org/10.17632/3pddspdv4v.1
- **Licence:** Creative Commons Attribution 4.0 International (CC BY 4.0)
- **Licence URL:** https://creativecommons.org/licenses/by/4.0/

The dataset provides synthetic AWS IAM configuration profiles used for machine learning experimentation and security misconfiguration detection. The original dataset is credited to its author. Research-specific preprocessing, feature analysis, model training, evaluation and risk prioritisation are documented separately within this repository.

## Requirements

- Windows 11, or another system with the same Python packages
- Python 3.11 or later (the project was run on the interpreter that already has the packages below)
- Packages in `requirements.txt`

The saved models must be loaded with scikit-learn 1.9.1. A different scikit-learn release can fail to unpickle them or can change a prediction.

## Installation

From the project folder (the folder that contains `app.py`). These commands do not depend on a particular drive letter.

```bash
python -m venv .venv
```

On Windows, activate it with `.venv\Scripts\activate`. On macOS or Linux, use `source .venv/bin/activate`. Then:

```bash
python -m pip install -r requirements.txt
```

If the dissertation environment already contains Streamlit 1.67.0, scikit-learn 1.9.1, pandas, Plotly and joblib, you can skip the install.

## Launch the dashboard

```bash
python -m streamlit run app.py
```

Open the local URL Streamlit prints, usually `http://localhost:8501`.

The sidebar is shared by every page:

- **Detection model** — logistic regression, decision tree, random forest or gradient boosting. Predictions are recalculated from the saved pipeline.
- **Decision threshold** — default `0.50`, which matches each model's `predict()` rule. Any other value is labelled threshold-adjusted. Scores come from `predict_proba` and are not calibrated real-world probabilities.
- **Assessment scope** — the held-out test set is the benchmark. "All labelled profiles" includes the 800 training rows and is marked as not a benchmark.

## Pages

1. **Security Overview** — live counts for the selected model and scope: profiles assessed, predicted compliant, predicted misconfigured, detection percentage, high/critical heuristic findings, accuracy and F1 when labels exist, risk distribution, detection breakdown, and the highest-priority flagged profiles.
2. **Model Evaluation** — select a model, read a plain-English explanation, and see accuracy, precision, recall, F1, true positives, false positives, true negatives and false negatives. The confusion matrix and score histogram follow the sidebar threshold. The held-out 0.50 benchmark stays visible when you leave that setting.
3. **Model Comparison** — all four models on the same held-out profiles, with a selectable metric, confusion matrices, the saved training-set cross-validation table (including F1 standard deviation), an optional latency measurement, and a recommendation whose objective you can change. A button can refit temporary clones on the training partition only. It does not overwrite the saved models and it does not touch the test set.
4. **IAM Scanner** — open any synthetic profile, see its features, prediction, score, risk level and remediation. The page states whether the profile was in training or in the held-out set. A CSV upload is checked against the feature schema. Files without labels do not get accuracy figures. Pickle and joblib uploads are rejected.
5. **Risk Prioritisation** — notebook heuristic only. Filter by severity, model prediction, environment and profile ID, sort the table, inspect the points that produced a score, and export the filtered rows.
6. **Policy Explorer** — original synthetic JSON, extracted features, generator vulnerability tags, the model prediction, and the heuristic factors. Generator tags are labelled as ground truth, not as something the model produced.
7. **Explainable AI** — permutation importance on the held-out set for the selected model, plain-English feature notes, transformed-feature coefficients or impurity importance where the estimator exposes them, and examples of false positives and false negatives. Global importance is not presented as the reason for one prediction. Local attributions such as SHAP are not included.
8. **Methodology** — objectives, dataset, split, models, metrics, risk scoring, audit notes, limitations and ethics.

## How to read a risk score

The score is illustrative. It is not an AWS severity certification.

| Factor | Points |
| --- | ---: |
| Full administrator access | 30 |
| Public principal | 25 |
| PassRole wildcard | 20 |
| Any privilege-escalation action | 20 |
| Wildcard resource | 10 |
| Wildcard action | 10 |
| MFA disabled | 10 |
| Production environment | 5 |

The total is capped at 100. Low is 0–19, Medium 20–39, High 40–69, Critical 70–100. Privilege escalation adds 20 once, however many such actions are present. A high score does not mean the model made the detection, and a model flag does not mean the score is high.

## Tests

```bash
python -m pytest
```

`REPRODUCIBILITY_GUIDE.md` lists the Python version used for the recorded run, the two evaluation commands, and the expected held-out metrics. `PROJECT_FILE_INVENTORY.md` says what each folder is for.

The tests load all four models, check the feature schema, score the held-out partition, check confusion-matrix totals, lock the logistic-regression held-out counts, reject training rows passed to the benchmark helper, check risk weights and bands, and reject missing, invalid and unsafe uploads. They also check that a model switch changes predictions and that a threshold move changes random-forest decisions.

Do not treat a test run as passed unless pytest itself reports passed.

## Supervisor walkthrough

Use this order in a viva. Leave the scope on **Held-out test set** and the threshold on **0.50** until a step says otherwise.

1. Read the research banner on Security Overview. The counts are for the sidebar model, calculated on the 200 held-out profiles.
2. Change the sidebar model from Random Forest to Logistic Regression. The flagged count, accuracy and F1 change. Change it back.
3. Open Model Evaluation. Read the plain-English card for the selected algorithm, including when it is the better choice for missed threats or for false alarms. Show the confusion matrix and the four counts.
4. Move the decision threshold to 0.70. The page labels the new result as threshold-adjusted and still shows the 0.50 held-out benchmark underneath. Return the threshold to 0.50.
5. Open Model Comparison. Switch the chart metric to Recall, then to Precision. Read the paragraph on why the highest accuracy is not automatically the best security detector. Change the recommendation objective from balanced performance to minimising false alarms, then to interpretability. Point out that the balanced choice follows cross-validation, that Random Forest is not claimed to be statistically superior to Gradient Boosting, and that interpretability is labelled as a qualitative judgement.
6. Open the IAM Scanner. Select a held-out profile and a training profile. The training warning is the difference. Show the feature table, the score, the risk points and the remediation.
7. Open Risk Prioritisation. Filter to Critical, sort by severity, open one finding and export the filtered CSV.
8. Open Policy Explorer. Show the policy JSON, the generator tags, and the separate model prediction.
9. Open Explainable AI. The permutation chart is global and was calculated on the held-out set. Say explicitly that it does not explain one individual decision. Show a false negative.
10. Open Methodology if you are asked about the generator, leakage or ethics. The label is assigned before the policy is written. The numbers are a synthetic benchmark.

## Project layout

```
app.py
src/                 data, models, metrics, risk, explanations, validation
views/               one Streamlit page per research view
assets/styles.css
models/              saved pipelines and feature_columns.joblib
results/             notebook cross-validation table and permutation cache
tests/
01_IAM_Data_Exploration.ipynb
02_iam_dataset.csv
01_iam_dataset.json
```

The original notebook and dataset files are not modified by the application.

## Known limitations

- Synthetic policies only. This is not a live AWS review and it does not collect credentials.
- Generator-assigned labels can leak into features that were built to express those labels.
- One 200-row test split can reorder models relative to cross-validation.
- `predict_proba` is uncalibrated.
- There is no local explanation for a single prediction.
- Risk bands are a heuristic from the notebook, not a validated loss model.
- Recomputing cross-validation from the comparison page refits temporary clones in memory. It does not overwrite `models/`.

## Possible later work

- A paired statistical comparison before any claim that one model beats another.
- Probability calibration on training folds, still without tuning on the test set.
- Local explanations that respect the pipeline's original columns.
- A second evaluation set of real policies labelled by a practitioner, kept separate from this synthetic benchmark.
