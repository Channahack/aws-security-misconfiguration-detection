# AWS multi-service test results

These results are from local pytest runs. They are not live AWS measurements. No account was queried, and no resource was created.

## Command

From the dissertation project directory, with Python 3.12.10, Boto3 1.44.19 and Botocore 1.44.19:

```text
python -m pytest -q --tb=line
```

Final result:

```text
84 passed in 1.96s
```

The collection is 52 new tests under `tests/aws_security/` and 32 existing dissertation tests. The existing files were not edited. An earlier run, before the catalogue-consistency test was added, reported `83 passed in 16.24s` and already included those 32 original tests.

One collection attempt, before any test body ran, failed while importing pandas: Windows Application Control blocked `pandas._libs.tslibs.parsing`. A direct `import pandas` then succeeded (pandas 3.1.0), and the full suite passed on the next runs. That was an environment block, not a failed assertion and not a change to the IAM tests.

## What the new tests cover

| Area | Evidence |
| --- | --- |
| 84 synthetic cases | `tests/aws_security/fixtures/synthetic_cases.json`, checked against `expected_outcomes.json` |
| All 15 rules | Positive, negative, boundary, missing-configuration, empty-scope and error cases |
| Authentication | Fake sessions only: success, missing credentials, expiry, access denied, region mismatch, root refusal, administrator refusal, ambiguous profile plus environment, and a live entry point that never builds a session |
| Collector | Botocore Stubber for IAM pagination, S3 missing-configuration mapping, EC2 pagination, security-group inbound versus outbound, and CloudTrail account versus named scope |
| Prioritisation | Exact default scores, band edges, class caps, configurable weights, and no score on PASS or ERROR |
| Protection | SHA-256 of the 109 files in `backups/pre_aws_multiservice_20261206/protected_hashes_before.csv` |

The expected-outcome file was written as an oracle. The detector does not generate it. Fixture reports are labelled `SYNTHETIC LOCAL FIXTURE RESULT — NOT LIVE AWS EXPERIMENTAL EVIDENCE`.

Representative default scores on the mixed synthetic account, using the proposed weights, were: public bucket 80 (Critical), unrestricted SSH 73 (High), explicit admin indicator 63 (High), public IP 23 (Low), versioning suspended 18 (Low). Those numbers test the formula. They are not incident severities from AWS.

## Protected hashes

The backup was taken before the new package existed. Zip members were re-hashed against the manifest with `mismatches=0`. The final pytest run includes `test_protected_research_hashes_are_unchanged`, which recomputed all 109 digests and compared sizes. It passed, so the notebook, datasets, four model files, feature schema, IAM risk engine, existing tests, published evaluation outputs and `supervisor_package/dashboard.zip` still match that manifest.

## Not in these results

No latency figure for a live collection is reported. No detection count from the dissertation account is reported. The manual inventory described before this implementation is not reused here as an experimental result.
