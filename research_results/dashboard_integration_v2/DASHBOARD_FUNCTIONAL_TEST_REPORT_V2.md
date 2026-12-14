# Functional test report

Automated tests and browser checks are recorded separately. An interaction is marked as a browser pass only where the control was actually used.

## Automated tests

Command, from the project root:

```
python -m pytest -q --tb=line
```

Result after the final findings-page wording change: **270 passed, 0 failed, 15.16 seconds**. The count before this integration was 247 passed. The additional tests cover version 2 loading, IAM live and offline reconciliation, undefined metrics, exclusion counts, separate cohorts, a missing version 2 file, preservation of the machine-learning pages through Streamlit AppTest, the filtered-download control, a one-row CSV assessment on the scanner, and the distinct NOT_APPLICABLE message.

AppTest loaded all sixteen page modules without an exception. That is an automated load check. It is not a substitute for the browser notes below.

`tests/test_dashboard_integration_v2.py` also asserts that the dashboard source files do not import boto3.

## Browser checks that were exercised

The application was the local Streamlit process on port 8501. No AWS client was invoked.

| Check | Result |
| --- | --- |
| Security Intelligence overview | Counts 5, 15, 4, 1,000, 200, 71, 7 and 4 partial. Three category sections. S3 offline shown as N/A. Historical research-mode banner. |
| Service Assessment, IAM | Live row TP 0 TN 2 FP 0 FN 0, precision recall F1 and false-negative rate Undefined, specificity 1.000, coverage 66.6667. Offline 19 / 58 / 30 / 28, TP 10 TN 20. Exclusions ERROR 10, NOT_APPLICABLE 9, UNKNOWN 9. |
| Service Assessment, S3 | Offline section states that no saved offline fixture assessments exist and that absence is not a successful empty scan. |
| Rule Catalogue, IAM-002 | Title, detection condition and the sentence that IAM-002 is an explicit administrative indicator and not an effective-permission calculation. Live and offline evidence notes are present. |
| Experimental Findings | 242 saved rows at the default filter. Actual status set to NOT_APPLICABLE produced 16 excluded rows and the dedicated exclusion sentence. Score text for the inspected row was "not scored". |
| Findings filters from the earlier pass in this integration | Service IAM, cohort live_aws and binary inclusion reduced the table to IAM-002 and IAM-003. The downloaded CSV contained those two rows, classification TN, an empty priority score and band "not scored". |
| Risk Heuristics | Switched from the notebook heuristic to the multi-service heuristic. Table showed IAM-001 53 High, IAM-002 63 High, IAM-003 33 Medium, EC2-002 30 Medium, and IAM live risk evidence "none exported". |
| Detection Time | Stage table showed 424.688, 1792.063, 0.001, 0.079, 0.042, 9.904 and 2226.777 ms. Nine operations, each with individual STS duration "not_recorded". Caption states the sum 1791.875 ms is collection time. |
| Combined Evaluation and Objective Traceability | Methodology diagram and the four Partially achieved objectives were displayed in the earlier browser pass of this integration. The objective page was not reopened after the findings-page wording change, which does not affect that page. |
| IAM Study Overview | Detection model changed to Gradient Boosting. Threshold moved from 0.50 to 0.55. Scope changed to all labelled profiles. The page showed 1,000 profiles and an exploratory-mode warning that the figures are not the held-out benchmark. |
| Model Evaluation | Gradient Boosting on the held-out set at 0.50 showed accuracy 0.9500, precision 0.9808, recall 0.8500, F1 0.9107, TP 51, FP 1, TN 139, FN 9. |
| Model Comparison | Held-out F1 chart annotated Gradient Boosting 0.911 as the highest bar. The latency checkbox was left unused. |
| IAM Risk, Explainable AI, IAM Methodology | Pages rendered the notebook bands, the permutation chart, and the 800/200 split check. |
| Policy Explorer | Page loaded and showed a stored synthetic profile, a model prediction and the synthetic label. |
| Navigation | "View 6 more" expanded IAM Scanner, IAM Risk Prioritisation, Policy Explorer, Explainable AI, IAM Methodology and Objective Traceability. Each of the sixteen routes was opened. |
| Viewports | 1366×768, 1920×1080 and 2560×1440 on the overview: document scroll width equalled the viewport and no page-level horizontal overflow was measured. Findings filters at 1366×768 remained in separate rows. |

## Browser checks that were not completed

- The IAM Scanner batch uploader was opened. The empty state said that nothing is uploaded until a file is chosen. A file was not submitted through the browser file dialog. The one-row upload is covered by AppTest only (`Rows assessed` = 1).
- Expected status, finding class, rule and severity filters were visible and left at All. Actual status was the status filter that was changed.
- EC2, VPC and CloudTrail were not each selected on the Service Assessment page. S3 and IAM were.
- Missing-file behaviour was not reproduced by removing a file in the running browser. The isolated pytest check raises `FileNotFoundError` when a required version 2 CSV is absent and confirms the real file is still present afterwards.
- "Measure prediction latency on this computer" was not clicked.

## Integrity checks run with the record writer

- The five approved interface hashes still match the historical manifest.
- IAM live result hash and size match the preserved values.
- Supervisor ZIP hash matches `180eea8c9116dedaa7e32577a4631b6b032285ce7baf2dd8348cdcce1cb58189`.
- `approval_flags_are_false()` returned true, meaning the working-scope approval flags are false.
