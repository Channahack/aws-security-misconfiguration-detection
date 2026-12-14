# Dashboard integration V2

The Streamlit application now reads Combined Evaluation V2 and the completed IAM rule-based evaluation. The sixteen-page navigation, dark navy and cyan presentation, and the eight IAM machine-learning pages are unchanged in structure. The dashboard remains a historical research viewer. It does not call AWS, and it is not presented as a continuously connected production operations centre.

## Architecture

`app.py` still registers the sixteen pages and the sidebar. That file was not edited. `src/research_dashboard.py` is the only data-loading layer for the research tables. It reads saved CSV and JSON files, rejects an empty table so a missing export cannot look like a zero-finding scan, and rejects a missing column or invalid JSON rather than inserting a substitute. `src/dashboard_ui.py` caches those tables under a Combined Evaluation V2 key and reports a missing figure as an error.

Three categories stay separate:

1. IAM machine-learning evaluation, including the preserved four-model comparison.
2. Constructed offline rule-based evaluation.
3. Controlled live AWS evaluation, shown as historical observations.

Version 1 tables remain available through the historical loaders. They are labelled as the earlier stage. Live and offline rows keep separate evidence classes. The two risk scales are not merged. Undefined classification rates are labelled Undefined or N/A. A missing live IAM risk export is labelled as not exported.

## Research counts shown on the overview

The overview derives these values from the saved tables and checks them against the version 2 record:

- 5 AWS service categories
- 15 detection rules
- 4 trained classifiers
- 1,000 synthetic IAM profiles
- 200 held-out profiles
- 71 formal offline fixtures
- 7 controlled live executions, including 3 configurations of the same S3 bucket
- 4 partially achieved objectives

No pooled accuracy is calculated. Random Forest remains the model selected on training cross-validation. Gradient Boosting retains the highest observed held-out F1. The models are not described as having performed live AWS inference.

## IAM rule results shown from the saved tables

Live IAM: IAM-001 NOT_APPLICABLE, IAM-002 PASS, IAM-003 PASS, TP 0, TN 2, FP 0, FN 0, coverage 66.6667 percent, accuracy and specificity 1.0, and precision, recall, F1 and the false-negative rate Undefined.

Offline IAM: 19 fixtures, 58 assessments, 30 binary, 28 excluded, TP 10, TN 20, FP 0, FN 0. Exclusions are ERROR 10, NOT_APPLICABLE 9 and UNKNOWN 9.

IAM-002 remains an explicit administrative permission indicator. The detection logic was not changed.

Offline risk evidence on the multi-service scale: IAM-001 53 High, IAM-002 63 High, IAM-003 33 Medium, EC2-002 30 Medium. The live IAM result has no FAIL outcome and no risk-findings array, so the page does not show a score of zero.

IAM live timing, taken from the stage and operation exports: authentication 424.688 ms, collection 1792.063 ms, configuration verification 0.001 ms, rule evaluation 0.079 ms, risk scoring 0.042 ms, end-to-end 2226.777 ms, unallocated overhead 9.904 ms. Nine recorded operations sum to 1791.875 ms. No individual STS duration is shown.

## Files

The five previously approved interface files were not modified: `README.md`, `app.py`, `assets/styles.css`, `src/ui.py` and `views/overview.py`. Their hashes still match `research_results/dashboard_integration/approved_post_integration_interface_manifest.csv`. The new manifest is `dashboard_v2_approved_interface_hashes.csv`. It records those unchanged hashes and the files that this integration did change.

Changed application and test files, with hashes in `dashboard_v2_completed_hashes.csv`:

- `src/research_dashboard.py`
- `src/dashboard_ui.py`
- `views/security_overview.py`
- `views/multiservice_assessment.py`
- `views/rule_catalogue.py`
- `views/experimental_findings.py`
- `views/risk_heuristics.py`
- `views/combined_evaluation.py`
- `views/detection_time.py`
- `views/objective_traceability.py`
- `tests/test_research_dashboard.py`
- `tests/test_dashboard_integration_v2.py`
- `pytest.ini`

A timestamped copy of the application files taken before those edits is in `backups/dashboard_before_v2_integration_20261210T071626Z/`. The pre-integration hash list is `dashboard_v2_preintegration_hashes.csv`.

Original experimental evidence, trained models, both risk engines, Combined Evaluation V1, Combined Evaluation V2 and `supervisor_package/dashboard.zip` were not edited. The IAM live result hash remains `1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2` (5,447 bytes). The supervisor archive hash remains `180eea8c9116dedaa7e32577a4631b6b032285ce7baf2dd8348cdcce1cb58189`. Working-scope approval flags remain false.

## Launch

From the project root:

```
python -m streamlit run app.py --server.headless true --server.port 8501 --browser.gatherUsageStats false
```

No AWS API call was made during this integration.
