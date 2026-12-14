# Live AWS validation report

**ACTUAL LIVE AWS VALIDATION EVIDENCE.** This report is calculated from the first authorised read-only scanner execution. It is not a synthetic fixture result. Synthetic results remain in `tests/aws_security/fixtures/` and are not combined with these counts.

The source file is `research_results/aws_multiservice/live_validation_evidence.json`. A byte-for-byte archive is `research_results/aws_multiservice/archive/live_validation_evidence_20261207T000304Z.json`. SHA-256 `6aae0110854639f6726297a50c5fd7b03fcd45f1f3e407acd19970047330bd5a`. Size 4820 bytes. Archived at 20261207T000304Z UTC. The analysis reads that evidence and does not overwrite it.

Region `eu-west-2`. Identity status `authenticated`. Scanner user `dissertation-scanner`. Account match recorded as `true`. The account id is not present in the evidence file.

## API calls

The evidence contains 16 recorded API calls.

| Measure | Count |
| --- | ---: |
| Total API calls | 16 |
| Successful API responses | 15 |
| Expected not-found responses | 1 |
| Permission errors | 0 |
| Unexpected errors | 0 |

A successful response has `outcome` `success`. The expected not-found response is the one call with `outcome` `error` and `error_class` `not_found`. A permission error would have `error_class` `access_denied`. Every remaining call would be an unexpected error. These four counts sum to 16.

| Call | Operation | Outcome | Error class | Duration (ms) |
| ---: | --- | --- | --- | ---: |
| 1 | `get_caller_identity` | success |  | 342.565 |
| 2 | `get_user` | success |  | 634.693 |
| 3 | `get_login_profile` | error | not_found | 149.143 |
| 4 | `list_mfa_devices` | success |  | 136.865 |
| 5 | `list_access_keys` | success |  | 142.166 |
| 6 | `list_attached_user_policies` | success |  | 136.93 |
| 7 | `get_policy` | success |  | 145.693 |
| 8 | `get_policy_version` | success |  | 139.714 |
| 9 | `list_user_policies` | success |  | 145.504 |
| 10 | `list_groups_for_user` | success |  | 129.104 |
| 11 | `list_buckets` | success |  | 285.777 |
| 12 | `describe_instances` | success |  | 343.576 |
| 13 | `describe_security_groups` | success |  | 310.777 |
| 14 | `describe_security_groups` | success |  | 72.361 |
| 15 | `describe_vpcs` | success |  | 91.775 |
| 16 | `describe_trails` | success |  | 352.585 |

## API duration

These durations are the scanner's per-call `elapsed_ms` values. The scanner had already rounded each value to three decimal places. Mean and median are calculated from those recorded values.

| Statistic | Milliseconds |
| --- | ---: |
| Minimum | 72.361 |
| Maximum | 634.693 |
| Mean | 222.45175 |
| Median | 145.5985 |
| Sum | 3559.228 |

There are 16 durations, so the median is the mean of the 8th and 9th values after sorting: 145.504 ms and 145.693 ms.

The minimum is `describe_security_groups` at call 14. The maximum is `get_user` at call 2. Two `describe_security_groups` calls are separate measurements, 310.777 ms and 72.361 ms, and both are included.

### Duration is not end-to-end execution time

The evidence file has no end-to-end scanner execution time. `end_to_end_execution_time_ms` is null in `live_validation_summary.json`. The sum of API durations, 3559.228 ms, is only the sum of the 16 per-call measurements. It excludes client construction, identity handling outside an individual call, local rule evaluation, risk scoring, result writing, and any gap between calls.

The S3 and EC2 inventory blocks also carry elapsed times. Those timers wrap the same successful calls:

| Measurement | Milliseconds |
| --- | ---: |
| `list_buckets` API duration | 285.777 |
| S3 inventory wrapper | 285.794 |
| Wrapper minus API | 0.017 |
| `describe_instances` API duration | 343.576 |
| EC2 inventory wrapper | 343.591 |
| Wrapper minus API | 0.015 |

The wrapper figures are not extra API calls and are not added to the sum above.

`GetTrailStatus` does not appear in the API list. `status_skipped_count` is 0 because the trail list was empty, so there was no trail whose home region could be skipped. That count does not mean a trail was logging.

## Rule outcomes

The catalogue contains 15 rules. Nine have a scanner finding. Six have no finding because the corresponding inventory was empty.

| Outcome | Rules |
| --- | ---: |
| PASS | 5 |
| FAIL | 2 |
| NOT_APPLICABLE | 2 |
| Not evaluated, absent resources | 6 |
| UNKNOWN | 0 |
| ERROR | 0 |

Applicable rules, meaning a recorded PASS or FAIL: IAM-002, IAM-003, VPC-001, VPC-002, VPC-003, CT-001, CT-002.

Non-applicable rules, meaning a recorded NOT_APPLICABLE: IAM-001, CT-003.

Rules not evaluated because the authorised inventory count was zero: S3-001, S3-002, S3-003, EC2-001, EC2-002, EC2-003.

`NOT_EVALUATED` is an analysis label. It is not one of the scanner's assessment statuses.

| Service | Catalogue | Evaluated | Applicable | Not applicable | Not evaluated | PASS | FAIL |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| IAM | 3 | 3 | 2 | 1 | 0 | 2 | 0 |
| S3 | 3 | 0 | 0 | 0 | 3 | 0 | 0 |
| EC2 | 3 | 0 | 0 | 0 | 3 | 0 | 0 |
| VPC | 3 | 3 | 3 | 0 | 0 | 3 | 0 |
| CloudTrail | 3 | 3 | 2 | 1 | 0 | 0 | 2 |

S3 and EC2 were reached by a successful count API. Their six rules were not evaluated. IAM, VPC, and CloudTrail produced rule findings. A successful service call is therefore not the same thing as rule coverage.

## IAM GetLoginProfile and IAM-001

`get_login_profile` is call 3. Its outcome is `error` and its error class is `not_found`. It is the only non-success call. `list_mfa_devices` succeeded on the next call, so the not-found result is not an MFA failure. No call has error class `access_denied`, so this is not a permission error. No call is in the unexpected-error class.

In this scanner, `not_found` is the class used for IAM `NoSuchEntity`. For `GetLoginProfile`, that response means the named user has no console login profile. The collector records console access as absent. IAM-001 applies only when a login profile was collected. With console access absent, the recorded assessment is `NOT_APPLICABLE` for `dissertation-scanner`. The rule does not turn `NoSuchEntity` into a FAIL, and it does not turn any other `GetLoginProfile` error into `NOT_APPLICABLE`.

The evidence does not include a console password, an MFA device serial, or a claim that MFA is missing. IAM-001 was not applicable because there was no console login profile to assess.

## CloudTrail control gaps

`describe_trails` succeeded. `trail_count` is 0 and `error_class` is null. CT-001 and CT-002 are both `FAIL` with finding class `control_gap` on resource `account`. Both outcomes come from that one empty account trail list.

CT-001 fails because a complete account list contained no trail. CT-002 fails because that same empty list contains no trail that is both multi-region and logging. They are two rule results about one condition: no configured trail. They are not evidence of two separately broken trails.

CT-003 is `NOT_APPLICABLE` for the same absence. Log-file validation applies to a trail. With no trail, the validation rule does not fail; absence remains the CT-001 result.

The API list contains no `lookup_events` call and no other event-history query. This evidence does not say whether CloudTrail event history is enabled or disabled. A missing configured trail is a control gap in trail delivery. It is not a measurement of event history.

## What this evidence cannot support

Detection accuracy is not calculated. `detection_accuracy` is null. The live findings do not have an independently established experimental ground truth. A PASS or FAIL in this file is an observation from one read-only run, not a true-positive or false-positive label. Accuracy remains a question for the controlled experiment, where the expected outcome is defined before the scanner result is used.

## Figures

All three figures contain only this live evidence.

- `research_results/aws_multiservice/figures/fig_live_api_response_times.png`
- `research_results/aws_multiservice/figures/fig_live_rule_outcomes.png`
- `research_results/aws_multiservice/figures/fig_live_rule_coverage_by_service.png`

## Outputs

- `research_results/aws_multiservice/live_api_performance.csv`
- `research_results/aws_multiservice/live_rule_outcomes.csv`
- `research_results/aws_multiservice/live_service_coverage.csv`
- `research_results/aws_multiservice/live_validation_summary.json`
