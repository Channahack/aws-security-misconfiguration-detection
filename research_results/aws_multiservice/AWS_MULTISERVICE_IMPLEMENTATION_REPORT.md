# Multi-service AWS security detection framework

This report describes the local implementation added after the IAM machine-learning study. It is not a live AWS experiment and it does not replace the published IAM results.

## Separation from the completed research

The new code lives in `src/aws_security/` and `tests/aws_security/`. It does not import `src.risk_engine`, does not load the four saved models, and does not read the IAM training table. No model was retrained. The notebook, dataset, feature schema, held-out split, IAM risk weights, detection-time benchmark, evaluation reports and dashboard were left byte-for-byte as they were at the start of this task.

Before any of the new files were added, 109 protected research files were hashed and stored in:

`backups/pre_aws_multiservice_20261206/protected_hashes_before.csv`

The same bytes were written to `protected_research_backup.zip` in that directory. Re-hashing the zip members matched the manifest (`mismatches=0`). A pytest check recomputes those 109 digests and fails if any protected file changes.

`requirements.txt` was not edited, so the existing dashboard install line is unchanged. The scanner imports Boto3, which is already present in this environment as Boto3 1.44.19 and Botocore 1.44.19 on Python 3.12.10. A brand-new virtual environment built only from `requirements.txt` would still need Boto3 installed before the collector tests can run.

## Architecture

The package is a read-only configuration assessment. Importing it does not create an AWS client.

| Module | Role |
| --- | --- |
| `authentication.py` | Builds a Boto3 session from an explicit profile or the process environment, then checks STS identity, region, expiry, denial and root or unexpected principals. |
| `collector.py` | Turns authorised resource names into a normalised snapshot. Pagination is handled for marker and token APIs. |
| `schemas.py` | Finding records, rule documentation, the read-only operation allowlist, and the PASS / FAIL / NOT_APPLICABLE / UNKNOWN / ERROR statuses. |
| `iam_checks.py`, `s3_checks.py`, `ec2_checks.py`, `network_checks.py`, `cloudtrail_checks.py` | The 15 representative checks. They read the normalised snapshot only. |
| `rule_engine.py` | Runs every check and then asks the prioritiser for a proposed severity. |
| `risk_prioritisation.py` | A separate, configurable score. It is not the notebook risk engine. |
| `reporting.py` | JSON and Markdown reports. Fixture runs are labelled synthetic. |

Detailed collection is name-scoped. The collector does not call `iam:ListUsers` or `s3:ListBuckets`, so users and buckets outside the names passed by the operator are not enumerated. CloudTrail is the exception that has an explicit account-complete mode, because "no trail" can only be said after a complete `DescribeTrails`. A named CloudTrail subset that is empty stays UNKNOWN. It is not reported as a missing trail.

`open_authorised_session` refuses to create a live session in this phase, including when the approval flag and confirmation phrase are both present. Live calls wait for a later, explicit approval.

## Assessment statuses

| Status | Meaning |
| --- | --- |
| PASS | The collected evidence matches the compliant condition. |
| FAIL | The condition in the rule was observed. |
| NOT_APPLICABLE | The rule does not apply, for example a user with no console password, an inactive key, or no EBS volume. |
| UNKNOWN | Evidence was missing, unreadable, or the scope was not authorised. This is not a pass. |
| ERROR | The API call failed, including access denied, expiry and throttling. This is not a pass. |

FAIL rows also carry a finding class:

- `misconfiguration` — the control itself is in the failing state, such as IMDSv1 still allowed, an unencrypted volume, or a world SSH rule.
- `permission_indicator` — IAM-002. Explicit broad-admin evidence only. The score cannot enter the Critical band.
- `control_gap` — a missing or weak control that is not, by itself, an exploit. Versioning, Block Public Access gaps, and CloudTrail settings use this class. The score cannot enter High or Critical.
- `contextual_indicator` — EC2-003. A public address was present. The score cannot rise above Low.

## Prioritisation proposal

A FAIL finding adds the weights selected by its exposure indicator, permission indicator, impact key and resource type. PASS, NOT_APPLICABLE, UNKNOWN and ERROR are not scored. They are not given zero, because zero would look like an informational finding.

The weights and caps below are a research proposal. They were not fitted to the IAM dataset and they are not an externally validated severity scale. The band edges are deliberately different from the notebook engine, which uses 19, 39 and 69.

| Weight | Points |
| --- | ---: |
| impact_all_ports | 35 |
| impact_ec2_ebs | 20 |
| impact_ec2_imds | 25 |
| impact_ec2_public_ip | 5 |
| impact_iam_001 | 30 |
| impact_iam_002 | 25 |
| impact_iam_003 | 15 |
| impact_rdp | 25 |
| impact_s3_bpa_gap | 10 |
| impact_s3_encryption | 15 |
| impact_s3_latent | 15 |
| impact_s3_public | 30 |
| impact_s3_versioning | 8 |
| impact_ssh | 25 |
| impact_trail_absent | 25 |
| impact_trail_region | 15 |
| impact_trail_validation | 12 |
| internet_exposure_confirmed | 40 |
| internet_exposure_contextual | 10 |
| internet_exposure_latent | 15 |
| permission_broad_admin_indicator | 30 |
| permission_console_without_mfa | 15 |
| permission_stale_access_key | 10 |
| resource_audit | 6 |
| resource_compute | 8 |
| resource_data | 10 |
| resource_identity | 8 |
| resource_production_context | 5 |

| Band | Inclusive range |
| --- | --- |
| Informational | 0–9 |
| Low | 10–24 |
| Medium | 25–49 |
| High | 50–74 |
| Critical | 75–100 |

| Finding class | Score cap |
| --- | ---: |
| contextual_indicator | 24 |
| control_gap | 49 |
| misconfiguration | 100 |
| permission_indicator | 74 |

On the mixed synthetic account used in the tests, those defaults produce: a confirmed public bucket at 80 (Critical), unrestricted SSH at 73 (High), an explicit admin indicator at 63 (High), disabled versioning at 18 (Low), and a public IP at 23 (Low). A production tag adds 5 and, on the SSH example, moves 73 to 78. That step across a band edge is a property of this proposal, not a measured risk increase. Overlapping security-group findings are scored separately and are not added together.

The active-key age threshold defaults to 90 days and fails only when age is strictly greater. Exactly 90 days is compliant with the default. The threshold is an argument on `EvaluationConfig`.

## What this phase did not do

No AWS API was called. No resource was created, changed or deleted. The dashboard was not redesigned and the new checks were not added to it. `supervisor_package/dashboard.zip` was not rewritten. Fixture FAIL rows are test oracles, not measurements from the dissertation account.
