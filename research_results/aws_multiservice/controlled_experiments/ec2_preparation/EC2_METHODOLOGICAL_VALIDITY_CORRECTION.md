# EC2 methodological validity correction

Experimental validity for a controlled EC2 run is now separate from whether the detector's label matches the expected label. A valid secure baseline whose detector returns one false positive stays in the confusion matrix. Its accuracy is 66.67% (2 true negatives and 1 false positive out of 3 binary assessments). The seven original EXP-EC2-A evidence files are unchanged.

## Original behaviour

This is the behaviour that was in the code before this correction.

`execute_ec2_read` set `valid_for_accuracy` from `not problems`. The problem list mixed four different questions:

| Question | What added a problem |
| --- | --- |
| Identity, account, region, and caller | `authenticate_session` failed |
| Collection of the authorised instance | Describe failed, the instance was missing, or the returned id did not match |
| Configuration against the registered secure baseline | `baseline_problems`: instance type, name, VPC, metadata, addresses, volume, security group, and attachments |
| Detector classification | `The three baseline rules were not all PASS` whenever EC2-001, EC2-002, or EC2-003 was missing or had any status other than PASS |
| Contaminated evidence | A PASS row was returned together with a collection error |

`LIVE_EXPECTED` for EXP-EC2-A is PASS for all three rules. The classification check therefore made `valid_for_accuracy` false whenever the detector disagreed with that expected PASS.

`_live_comparisons` then recorded a true negative only when the run was accepted and both the expected and actual statuses were PASS. Every other row was written with an empty classification and `metrics_inclusion` of `excluded`. Because a non-PASS result had already made the run unaccepted, a false positive could not enter the matrix.

Offline `compare_case` already labelled binary disagreements as TP, TN, FP, or FN. UNKNOWN, ERROR, and NOT_APPLICABLE were excluded, with the status string itself as the exclusion reason. That offline function did not clear a fixture because the detector was wrong.

## Selection bias

Accuracy was conditioned on the detector agreeing with the expected PASS labels. A correctly authenticated, correctly collected secure baseline would be dropped if one rule returned FAIL. The stored outcomes would still contain the FAIL, but the confusion-matrix row would be blank and the run would be marked invalid. An evaluation that keeps only `valid_for_accuracy` true, or only rows included in the binary metrics, would omit the disagreement. That selects for correct predictions and inflates accuracy.

The completed EXP-EC2-A directory is not an example of that drop. Its three rules are PASS, so it was valid under both the old rule and the corrected rule. The bias is in the rule that would have been applied to a later mismatched run.

## Corrected validity criteria

`valid_for_accuracy` is true only when all of the following hold:

- The caller authenticated as `dissertation-scanner`, in `eu-west-2`, for the account id supplied on the command line.
- The read was authorised: operator approval, live-execution authorisation, the confirmation phrase, exactly one explicit instance id, the research VPC, and the research security group. Positive misconfiguration cases remain offline-only. These checks are unchanged.
- Collection returned the authorised instance and no fatal collection error.
- The evidence required to establish the registered ground truth was collected. Missing metadata is reported as ground truth for EC2-001. Missing EBS encryption evidence is reported as ground truth for EC2-002.
- The observed configuration agrees with the registered secure baseline in `baseline_problems`. A public address, an open group, a hop limit other than 1, or any other baseline gap makes the run invalid.
- A PASS row was not returned together with a collection error.

`valid_for_accuracy` does not depend on whether EC2-001, EC2-002, or EC2-003 returned the expected label.

For a valid run, binary assessments are labelled as follows. FAIL is the positive class and PASS is the negative class.

| Expected | Actual | Label |
| --- | --- | --- |
| PASS | PASS | TN |
| PASS | FAIL | FP |
| FAIL | PASS | FN |
| FAIL | FAIL | TP |

UNKNOWN, ERROR, and NOT_APPLICABLE are excluded from the binary matrix on a valid run. The exclusion reason names the status, for example `UNKNOWN is excluded from the binary confusion matrix`. A missing actual status is excluded as `missing_result`. `assessment_coverage` reports how many assessments were included, how many were excluded, the four counts, `accuracy_percent` rounded to two decimal places, and the exclusion reasons.

An invalid run does not contribute those rows to accuracy. Each comparison keeps `actual_status`, leaves `classification` empty, and copies the validity reason into `exclusion_reason`. The detector rows remain in `outcomes`. They are not deleted. They are also not counted.

`accuracy_percent` is `(TP + TN) / (TP + TN + FP + FN) * 100`, rounded to two decimal places. It is null when no binary assessment is included. Two true negatives and one false positive is `66.67`.

## Before and after

Before, a secure configuration with EC2-003 FAIL produced `valid_for_accuracy` false, the reason `The three baseline rules were not all PASS`, and three excluded rows with empty classifications.

After, the same secure configuration produces `valid_for_accuracy` true, classifications TN, TN, and FP, and this coverage:

```text
binary_included: 3
excluded: 0
true_negatives: 2
false_positives: 1
accuracy_percent: 66.67
```

A secure configuration with EC2-001 and EC2-003 both FAIL stays valid. Coverage is 1 true negative, 2 false positives, and accuracy 33.33%.

A collected instance with a public IPv4 address stays invalid because that configuration is not the registered secure baseline. The EC2-003 FAIL remains in `outcomes`. All three comparisons are excluded with the public-address reason, and accuracy is null. That FAIL is not counted as a false positive of the secure baseline.

## False positives and false negatives

A false positive on a valid secure baseline is included. The test substitutes a FAIL from the unchanged `evaluate_ec2` function for an instance that still satisfies `baseline_problems`. The detection rules, risk weights, and severity bands were not edited. The substitution is in the test, so the recorded EXP-EC2-A predictions are untouched.

A false negative on a valid offline positive fixture is included. EXP-EC2-L remains a registered ground-truth FAIL for EC2-003. The comparison is given an actual status of PASS. The result is FN, `metrics_inclusion` binary, and an empty exclusion reason. The expected-outcome file still says FAIL.

## Regression tests

`python -m pytest -q --tb=line` from the project root: **172 passed** in 2.26 seconds.

`tests/aws_security/test_ec2_experiment.py`: **32 passed**. The new tests are:

| Test | Result locked |
| --- | --- |
| `test_valid_secure_configuration_with_correct_predictions_stays_in_the_matrix` | Valid baseline, 3 true negatives, accuracy 100.0 |
| `test_valid_secure_configuration_keeps_one_false_positive` | Valid baseline, 2 TN and 1 FP, accuracy 66.67 |
| `test_valid_secure_configuration_keeps_multiple_false_positives` | Valid baseline, 1 TN and 2 FP, accuracy 33.33 |
| `test_valid_positive_offline_fixture_keeps_a_false_negative` | EXP-EC2-L stays registered FAIL; substituted PASS is FN and is included |
| `test_invalid_experimental_configuration_is_excluded_from_accuracy` | Public IPv4. Invalid. FAIL is retained in outcomes and excluded from accuracy |
| `test_missing_ground_truth_evidence_invalidates_the_experiment` | DescribeVolumes denied. Encryption ground truth missing. Accuracy null |
| `test_api_collection_failure_is_invalid_and_keeps_the_error_outcome` | DescribeInstances denied. ERROR outcomes. Excluded |
| `test_unknown_and_not_applicable_have_explicit_exclusion_reasons` | UNKNOWN, ERROR, and NOT_APPLICABLE named in the exclusion reason |
| `test_incorrect_resource_identity_invalidates_the_read` | Returned instance id differs from the authorised id |
| `test_missing_operator_approval_refuses_before_a_client_is_created` | No session is created |
| `test_dry_run_with_a_closed_scope_makes_no_aws_call` | Dry run. No AWS call. Scope stays closed |

`test_protected_research_and_completed_vpc_evaluation_hashes_match` passed in the same run. It checks the 109-file protected manifest, the 61-file S3 manifest, the 7-file EXP-VPC-A manifest, and the completed VPC evaluation set. `test_preserved_exp_ec2_a_evidence_is_unchanged` passed as well.

## S3 and VPC audit

S3 and VPC were inspected and were not modified. Their historical evidence was not rewritten.

Neither framework sets `valid_for_accuracy` from the detector label.

S3 validity is `bucket_not_collected`, `region_mismatch`, `missing_versioning_evidence`, or `versioning_state_mismatch`. Those checks compare collection and the observed versioning state with the registered experiment. On a valid run, `_label` assigns TP, TN, FP, and FN. `aggregate_experiments` includes every one of those four labels. A disagreement sets `match` to `no` and still keeps the classification.

VPC validity is group collection, rejection of the default group, group id, group name, VPC, region, outbound rule count, and inbound state against the registered experiment. The offline fixture is valid when the constructed inbound state equals the registered state and the outbound count is 0. The same `_label` and aggregation path includes FP and FN on a valid run.

No EC2-style "all rules must be PASS or the run is invalid" condition was found in either module. When a S3 or VPC run is invalid, the comparison blanks the classification and stores the validity reason. `actual_status` is kept. That excludes an invalid experiment. It does not drop a false positive from a valid experiment. Changing either implementation needs a separate approval.

## Research integrity

SHA-256 hashes were taken before this correction and again after the code, tests, and this document. All seven match. The checked-in EC2 scope remains `operator_approved` false, `live_execution_authorised` false, and `instance_ids` empty.

| File | Bytes | SHA-256 |
| --- | ---: | --- |
| `actual_rule_outcomes.csv` | 295 | `a07ee869680a8165b33c81d155e8a9179dd0aae6db4634152134d6cf81edf3a6` |
| `api_performance.csv` | 321 | `4e473a4225bcc0478028a022320e75457313e23ccc93346b5669468cc3314f68` |
| `configuration_evidence.json` | 2104 | `1f1644c315bc952712ebf9a22602f048f111c250e2323cd2b4b1dda5b7566982` |
| `execution_summary.json` | 2639 | `a088bd97b3cfbde7286b584bfd80fc91465f55814492e7b2d5ac581d652fbf96` |
| `expected_vs_actual.csv` | 287 | `bd69b0420ba3ffdd93c14567d2ec916236b57d949f56d92d29d92f72d280afc9` |
| `isolation_verification.json` | 643 | `8109fac2d1d21e385a0dfc7e3c1b4a7c461515a2014e0ba5e095a3d1401de71c` |
| `risk_findings.csv` | 80 | `e6e53fc07ac05e87cdda5a195c42d3395835c79b7067dda4890e2137206f6a50` |

The stored EXP-EC2-A summary remains `valid_for_accuracy` true, 6 AWS calls, authentication 638.409 ms, collection 588.203 ms, verification 357.179 ms, rule evaluation 0.056 ms, risk scoring 0.054 ms, and end-to-end 1633.586 ms. `expected_vs_actual.csv` remains three true negatives. No AWS API call was made. Detection rules, risk weights, and severity bands were not edited. IAM, S3, and VPC evidence were not edited.

## Remaining limitations

- `run_ec2_offline_evaluation.py` still stops if a fixture's detector output disagrees with the hand-specified outcomes, before it writes the offline metric files. That guard was left in place so this correction would not rebuild or overwrite the stored offline timings and metrics. A future change to that generator needs approval, and it must not be run against the stored corpus without a separate decision.
- An invalid experiment still leaves `classification` blank. The actual status and the validity reason are kept. Only valid binary disagreements are counted.
- A configuration that fails `baseline_problems` is an invalid observation of EXP-EC2-A even when the detector's FAIL is the label that configuration deserves. The public-address case is that situation. It is not a 66.67% accuracy example.
- The stored EXP-EC2-A `execution_summary.json` does not contain `assessment_coverage`. The file was not rewritten. A new run written by the corrected runner includes that block.
- S3 and VPC were not changed.

## Modified files

- `src/aws_security/ec2_experiment.py` — validity no longer uses the all-PASS rule. Binary disagreements are labelled. Coverage is reported. Missing metadata and missing encryption evidence are distinguished from a configuration that was collected and does not match the baseline. A returned instance id that is not the authorised id is named as an identity failure.
- `tests/aws_security/test_ec2_experiment.py` — the eleven regression tests above.
- `research_results/aws_multiservice/controlled_experiments/ec2_preparation/EC2_METHODOLOGICAL_VALIDITY_CORRECTION.md` — this document.
