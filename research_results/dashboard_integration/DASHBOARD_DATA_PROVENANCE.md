# Dashboard data provenance

The application opens in historical research mode. It reads saved files. It does not call AWS, and every live-execution approval flag remains false.

## Source of truth

Combined metrics, objective wording, and the detection-time table come from `research_results/combined_evaluation/`. That folder's own hash list, `combined_evaluation_sha256.csv`, was rechecked after the dashboard work: 43 files matched and none failed.

Individual findings are read from the original comparison files, not from a pooled table:

- S3 live rows: `controlled_experiments/final_evaluation/combined_expected_vs_actual.csv`
- VPC live and offline rows: `vpc_final_evaluation/combined_expected_vs_actual.csv`
- EC2 offline rows: `ec2_preparation/ec2_expected_vs_actual.csv`
- EC2 live rows: `ec2_runs/EXP-EC2-A/20261208T203209Z/expected_vs_actual.csv`
- CloudTrail offline rows: `cloudtrail_preparation/cloudtrail_expected_vs_actual.csv`
- CloudTrail live rows: `cloudtrail_runs/EXP-CT-LIVE/20261210T034819Z/expected_vs_actual.csv`

Scores are joined from the saved risk-finding files. A row that is not `FAIL` is shown as not scored. `UNKNOWN` and `ERROR` are not stored as true negatives.

`EXP-EC2-A` is both an offline fixture and a live run. The dashboard identifier is `{evidence class}::{experiment}::{rule}::{resource or scope}`, so those rows do not collide. The loader check found 181 rows and no duplicate identifiers.

S3 comparison files record bucket versioning on every rule row. The assessment page therefore labels that field "Observed bucket versioning" rather than presenting it as the public-access or encryption result. VPC rows are labelled "Observed inbound state".

## What is not shown as a live measurement

- IAM-001, IAM-002, and IAM-003 have no live or offline experimental run. The IAM figures are the synthetic held-out study.
- The feature-flag baseline is not the IAM rule set.
- S3 has no separate offline cohort. Its offline cells are N/A.
- S3 has no separate verification timer. The cell is "not recorded", not a measured zero.
- Undefined rates stay Undefined. They are not shown as zero or as a complete rate.
- No pooled AWS detection accuracy is calculated.
- Detection times are the saved measurements. Historical benchmarks were not rerun.
- The two risk scales are not placed on one ranking.

## Redaction

The new research loader redacts a 12-digit sequence before display. The preserved IAM scanner and policy explorer still show the stored synthetic policy document, which can contain 12-digit identifiers from that dataset. Those pages were not rewritten. The live account number is not written into the new dashboard files.

## Evidence mode

Every new page shows "Research mode · Historical experimental evidence." The sidebar says the IAM controls apply to the machine-learning pages and do not scan AWS.
