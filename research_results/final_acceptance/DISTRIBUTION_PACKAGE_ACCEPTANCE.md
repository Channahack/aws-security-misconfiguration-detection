# Distribution package acceptance, 10 December 2026

Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments.

This note is the acceptance record sealed inside `supervisor_package/dissertation_final_20261210_v2.zip`. The SHA-256 of that zip is stored beside it in `dissertation_final_20261210_v2.sha256` and is not written into the zip. The earlier archive `dissertation_final_20261210.zip` is unchanged.

## Suites

| Command | Where | Result |
| --- | --- | --- |
| `python -m pytest` | Original project | 276 passed, 0 failed. The previous count was 270. Six saved-result tests were added. The original 270 tests still run. |
| `python -m pytest -c pytest.distribution.ini` | Packaged tree | 261 passed, 15 deselected, 0 skipped, 0 failed. |

Each deselected test is classified in `PACKAGE_TEST_SCOPE.md`. The distribution command is expected to finish without failures.

## Browser record

`BROWSER_ACCEPTANCE_NOTES.md` and `browser_acceptance_20261210.json` are included. The Edge script did not pass every assertion. Three script flags are false for the reasons in that note: the upload label is “ROWS ASSESSED”, the latency header sits inside the data grid, and the objective heading is “Methodology and objective traceability”. Separate checks confirmed the three-row upload, the latency column, and the partial-achievement statement.

## Limits that remain

All four objectives remain partially achieved. Model metrics are not an AWS-wide accuracy. IAM machine learning and IAM rule evaluation are separate. Cleanup deletions and access-key deactivation that lack a later screenshot stay operator statements. An ethics approval document is not included, and this package does not record an inspection of one.

No AWS API call was made to build this archive. Models were not retrained and historical experiments were not rerun.
