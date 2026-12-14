# Dashboard integration report

The historical multi-service evidence is now presented in the existing Streamlit application. No new detection experiment was run, no model was retrained, and neither risk engine was edited. The supervisor package under `documentation/package_tools` was not changed.

## Backup

Before the application files were edited, 25 files were copied to `backups/dashboard_before_multiservice_20261210T041500Z/`, with `pre_integration_sha256.csv` beside them. The protected research manifests were then checked: 779 matched rows and no failures, and 43 combined-evaluation files matched.

## What was added

`src/research_dashboard.py` reads the combined-evaluation exports and the original comparison files. `src/dashboard_ui.py` supplies the research-mode banner and the metric display. Eight new pages sit beside the original eight IAM pages:

| Group | Page | Path |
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

The original eight page modules are still the IAM study. Methodology remains the IAM methodology page. The new objective page carries the combined-evaluation traceability.

## Integrity after the edit

The later locks now differ on exactly four paths: `README.md`, `app.py`, `assets/styles.css`, and `src/ui.py`. Those manifests were not rewritten. The regression tests allow only that set and still hash every other protected row. The older publication list now also differs on `app.py`, which previously matched it. That extra difference is recorded in `HISTORICAL_HASH_DISCREPANCY_AUDIT.md` and in `DASHBOARD_INTEGRATION_INTEGRITY.csv`.

`approval_flags_are_false()` returned true. `research_calculation_unchanged()` returned true (full-administrator-only score 30). The combined-evaluation hash list still matches (43 files, 0 failures). The Streamlit log for the verification server contains no traceback and no boto3 entry. No historical timing benchmark was rerun.

## Boundaries that remain

The dashboard does not activate the read-only scanner. IAM rule checks have no live accuracy. Undefined metrics stay undefined. The two risk scales stay separate. All four research objectives stay partially achieved. The missing ethics file is described as not inspected.
