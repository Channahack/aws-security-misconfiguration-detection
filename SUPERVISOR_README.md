# Supervisor guide

## Dissertation title

Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments.

## Project purpose

The research question is: how effectively can an automated framework detect and prioritise security misconfigurations in AWS cloud environments?

The dashboard is a local reader for the saved study. It does not call AWS. All four approved research objectives remain partially achieved. This package does not turn that classification into a completion claim, and it does not report an AWS-wide detection accuracy.

`README.md` is the approved dashboard introduction and is unchanged.

## Python environment

Use Python 3.12. The saved models were pickled with scikit-learn 1.9.1. Load them with that release.

## Dependency installation

From the extracted folder, the directory that contains `app.py`:

```bash
python -m venv .venv
```

Windows:

```bash
.venv\Scripts\activate
python -m pip install -r requirements.txt
python -m pip install -r requirements-aws-security.txt
```

macOS or Linux:

```bash
source .venv/bin/activate
python -m pip install -r requirements.txt
python -m pip install -r requirements-aws-security.txt
```

`requirements.txt` installs the dashboard:

- streamlit==1.67.0
- scikit-learn==1.9.1
- pandas>=2.2
- numpy>=1.26
- plotly>=5.22
- joblib>=1.4
- pytest>=8.0

`requirements-aws-security.txt` adds boto3==1.44.19. The scanner tests import it. The dashboard does not. Matplotlib is used only if older evaluation figures are regenerated. It is not required to open the dashboard or the saved results.

## Application launch

No AWS credential, profile, or network call is required.

```bash
python -m streamlit run app.py --server.headless true --browser.gatherUsageStats false
```

Open the local URL Streamlit prints.

## Dashboard navigation

The sidebar has five groups and 16 pages.

| Group | Page | Route |
| --- | --- | --- |
| Security Overview | Security Intelligence | `/` |
| Multi-Service AWS Security | Service Assessment | `/service-assessment` |
| Multi-Service AWS Security | Rule Catalogue | `/rule-catalogue` |
| Multi-Service AWS Security | Experimental Findings | `/experimental-findings` |
| Multi-Service AWS Security | Risk Heuristics | `/risk-heuristics` |
| Experimental Evaluation | Combined Evaluation | `/combined-evaluation` |
| Experimental Evaluation | Detection Time | `/detection-time` |
| IAM Machine Learning Research | IAM Study Overview | `/iam-overview` |
| IAM Machine Learning Research | Model Evaluation | `/model-evaluation` |
| IAM Machine Learning Research | Model Comparison | `/model-comparison` |
| IAM Machine Learning Research | IAM Scanner | `/iam-scanner` |
| IAM Machine Learning Research | IAM Risk Prioritisation | `/iam-risk` |
| IAM Machine Learning Research | Policy Explorer | `/policy-explorer` |
| IAM Machine Learning Research | Explainable AI | `/explainable-ai` |
| Research Methodology | IAM Methodology | `/methodology` |
| Research Methodology | Objective Traceability | `/objective-traceability` |

The IAM Machine Learning Research group is the synthetic four-model study. Service Assessment, Rule Catalogue, Experimental Findings, and Risk Heuristics are the rule-based IAM, S3, EC2, VPC, and CloudTrail work. Those two IAM activities are not the same measurement and are not pooled.

## Historical research mode

Every page is in historical research mode. The banner states that no live AWS scan is running. Saved experiments are read from this folder. Live approval flags in the checked-in scope files stay false. Turning on “Measure prediction latency on this computer” times local `predict()` calls on the held-out rows. It does not call AWS.

## Tests

Full project suite, from the original research directory:

```bash
python -m pytest
```

That command passed **276** tests after six saved-result tests were added in `tests/test_distribution_saved_research.py`. The previous count was 270. Those 270 tests still run. This archive does not weaken that suite.

Distribution suite, from this extracted folder:

```bash
python -m pytest -c pytest.distribution.ini
```

That command passed **261** tests, deselected **15**, skipped **0**, and failed **0** on the packaged tree. The 15 deselected tests, and the reason for each one, are in `research_results/final_acceptance/PACKAGE_TEST_SCOPE.md`. Checks that those tests mixed with backup files or unredacted screenshots are repeated, without those artefacts, in `tests/test_distribution_saved_research.py`.

## Research method

Three paths are kept separate.

1. Synthetic IAM machine learning. Four classifiers are trained on flattened features from 1,000 synthetic profiles. Random Forest was selected on training cross-validation F1. Gradient Boosting has the highest held-out F1, 0.911. The notebook risk heuristic scores the same synthetic profiles on a separate scale. This study does not read a live AWS account.

2. Offline rule-based evaluation. Fifteen rules across IAM, S3, EC2, VPC, and CloudTrail are applied to local fixtures. The IAM offline cohort is 19 fixtures, 58 assessments, 30 binary decisions, and 28 exclusions. This is not the machine-learning test set.

3. Controlled live rule evaluation. Saved read-only collections cover seven executions, including three configurations of one S3 bucket. IAM live evidence is a true-negative sample: IAM-001 is NOT_APPLICABLE, IAM-002 and IAM-003 are PASS, and the binary counts are TP 0, TN 2, FP 0, FN 0. Precision, recall, F1, and the false-negative rate are undefined for that sample. Coverage is 66.6667 percent. Accuracy and specificity on the two binary decisions are 1.0. Those IAM rule results are not a model score.

The two risk scales are not merged. IAM offline rule scores include IAM-001 at 53 High, IAM-002 at 63 High, and IAM-003 at 33 Medium. EC2-002 at 30 Medium is present in Combined Evaluation V2.

## Dataset

- `02_iam_dataset.csv` — 1,000 synthetic profiles, 700 labelled compliant and 300 labelled misconfigured
- `01_iam_dataset.json` — the same profiles with policy documents
- `03_dataset_summary.json` — saved counts and the feature list
- `04_generate_iam_dataset.py` and `05_DATASET_DOCUMENTATION.pdf` — how the synthetic profiles were produced
- `models/` — `logistic_regression.joblib`, `decision_tree.joblib`, `random_forest.joblib`, `gradient_boosting.joblib`, and `feature_columns.joblib` (21 columns)

The training split is 800 profiles. The held-out split is 200 profiles, 140 compliant and 60 misconfigured. Account numbers inside the synthetic policies are generated identifiers for that dataset. They are not the dissertation account.

## Evidence directories

| Path | What the archive contains |
| --- | --- |
| `evidence/IAM/` | IAM evidence. Two inventory JSON files and five console screenshots are redacted copies. The originals stay in the research directory. |
| `evidence/CloudTrail/` | The redacted London trails capture and the account-inventory transcript. The unredacted capture is omitted. |
| `research_results/aws_multiservice/evidence/S3/`, `EC2/`, `VPC/` | Redacted console copies. Generated evaluation figures are separate files under each service `figures/` directory. |
| `research_results/aws_multiservice/controlled_experiments/iam_preparation/redacted_evidence/` | Text and JSON redactions prepared with the IAM evidence. |
| `research_results/aws_cleanup/redacted_screenshots/` | Redacted billing and cleanup captures from 10 December 2026. |
| `research_results/aws_cleanup/AWS_CLEANUP_VERIFICATION_20261210.md` | Which cleanup statements are screenshot-supported and which remain operator statements. |
| `research_results/combined_evaluation_v2/` | Saved Combined Evaluation V2 tables, figures, and `OBJECTIVE_TRACEABILITY_V2.csv`. |
| `research_results/final_acceptance/` | This package’s test scope, browser record, and acceptance notes. |

Original cleanup screenshots, unredacted console captures, backup trees, and `supervisor_package/dashboard.zip` are not in this zip.

## Reproducing the saved results without AWS credentials

From this folder:

```bash
python -m pytest -c pytest.distribution.ini
```

The dashboard reads the saved tables directly. Regenerating Combined Evaluation V2 with `run_combined_evaluation_v2.py` calls a hash check that needs the backup manifest and the original IAM evidence, so that regeneration step belongs to the full research directory. The saved tables, PDF, and figures are already in this archive.

Service evaluations are under `research_results/aws_multiservice/controlled_experiments/`. The methodology figure is `research_results/combined_evaluation_v2/figures/fig_v2_methodology.png`.

## Research limitations

- All four objectives remain partially achieved. There is no live positive IAM, VPC, or EC2 misconfiguration in the saved experiments.
- Undefined rates stay undefined. They are not reported as zero.
- Held-out model metrics describe 200 synthetic IAM profiles. They are not an AWS-wide detection accuracy.
- IAM machine-learning metrics and IAM rule metrics answer different questions and are not pooled.
- S3 has no saved offline fixture cohort. An empty offline table is not a successful scan.
- IAM live timing has no separate STS duration.
- Displayed AWS service charges of USD 0.00 are not zero gross usage. Credit estimates moved between the 07:43 and 07:58 captures, and the credits page says estimates update about every 24 hours.
- Bucket deletion, dedicated security-group deletion, access-key deactivation, snapshot inventory, VPC endpoints, account-wide CloudTrail, and clearing of temporary PowerShell credentials remain operator statements where no confirming screenshot was available. The 07:48–07:50 captures still show the research bucket and both security groups.
- An ethics approval document is not included. This package does not record an inspection of one.

## What this archive leaves out

Credentials, `.aws` directories, environment files, virtual environments, caches, historical backup trees, nested zip files, the duplicate synthetic-dataset folder, and unredacted console screenshots. `supervisor_package/dashboard.zip` is an earlier package. It is not inside this zip, and this archive does not replace it. The previous sealed archive `dissertation_final_20261210.zip` is also left unchanged.
