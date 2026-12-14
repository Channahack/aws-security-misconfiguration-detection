# Changelog

## Data loading

- Added explicit version 2 paths for Combined Evaluation V2 and `iam_final_evaluation`, while version 1 loaders remain available as historical evidence.
- Empty tables, missing files, missing columns and invalid JSON fail closed. They are not rendered as a successful empty scan.
- Overview counts are computed from the saved tables and rejected if they differ from the version 2 record.
- IAM live findings reconcile to the version 2 confusion counts. Their priority score stays blank because the live JSON has no risk-findings array.
- VPC `live_baseline` is treated as live evidence. Offline fixture cohort names stay distinct.
- Nine IAM API rows are checked against the recorded total of 1791.875 ms. The total row itself is not shown as a tenth operation.
- EC2-002 must appear as 30 Medium in the version 2 risk table or loading stops. The score was present, so no historical file was edited.

## Pages

- Security Intelligence shows the five services, fifteen rules, four classifiers, dataset sizes, seventy-one fixtures, seven live executions and four partial objectives, in three unpooled sections.
- Service Assessment separates live and offline summaries, confusion matrices, coverage and the IAM exclusion breakdown. Undefined rates stay Undefined.
- Rule Catalogue keeps all fifteen rule definitions and refreshes the IAM-001, IAM-002 and IAM-003 evidence notes. IAM-002 remains an explicit indicator.
- Experimental Findings adds expected status, inclusion, actual status, finding class and rule filters. The CSV export uses the filtered rows. NOT_APPLICABLE has its own exclusion message.
- Risk Heuristics shows the version 2 multi-service table and figure without merging it with the notebook scale.
- Combined Evaluation uses the version 2 report, methodology figure, coverage, limitations and evidence inventory, and keeps version 1 as historical.
- Detection Time shows IAM live stages, the nine operations, local fixture means and the separate in-memory ML benchmark.
- Objective Traceability loads the version 2 table. All four objectives remain partially achieved. No completion percentage was added.

## Tests and records

- Added `tests/test_dashboard_integration_v2.py` and pointed pytest at `tests` so the pre-integration backup is not collected.
- Updated the catalogue assertion so live evidence includes the VPC baseline and the three S3 rules remain the offline gaps.
- Left the five approved interface files and the historical manifest unchanged. The new hash record is `dashboard_v2_approved_interface_hashes.csv`.

## Not changed

Detection logic, risk weights, severity bands, score caps, trained models, original evidence, ethics documents, live approval flags and `supervisor_package/dashboard.zip`.
