# EC2 runner correction report

The sentence `no live instance is named in the checked-in scope` was a fixed execution-plan line. It did not read the loaded scope, and it was not one of the checks that decide whether AWS is called. The live read of `i-0e1a4f1e57494a259` succeeded because scope validation already required that instance id. The seven evidence files under `ec2_runs/EXP-EC2-A/20261208T203209Z/` are byte-for-byte unchanged.

The issue was cosmetic. Authorisation, collection, rule evaluation, and the stored EXP-EC2-A results were already correct. This correction changes the sentences the runner prints so they follow the scope and the mode of the current invocation.

## Root cause

`main` prints the execution plan after it loads the scope file and before it decides between a dry run and a live read. Before this correction, that plan came from `plan_lines()` with no arguments. The function returned the same eight sentences on every invocation, including:

`no live instance is named in the checked-in scope`

Inspection of the implementation showed three separate facts.

- The sentence was a string literal. Nothing in `plan_lines` read `instance_ids`, `operator_approved`, `live_execution_authorised`, or the selected experiment.
- The same list was printed for a dry run and for a live run. A successful live read did not replace the plan.
- The decision to call AWS is `execution_blockers`. That function still requires exactly one instance id of the form `i-` plus 8 to 17 hexadecimal characters, both approval flags, the confirmation phrase, the expected account id, region `eu-west-2`, the research VPC and security group, and experiment `EXP-EC2-A`. An empty instance list is refused before a client is created.

The scope loaded for the completed run contained `i-0e1a4f1e57494a259`, with both approval flags true. `execution_blockers` accepted that scope, and `execute_ec2_read` collected that instance. The plan text was stale relative to the scope. It was not a failure of the scope check, and it was not a second copy of the scope hiding the instance.

`validate_scope` is a different check. It requires the checked-in preparation file to keep both flags false and `instance_ids` empty. That check was already correct and was not relaxed.

At the start of this audit the checked-in `ec2_experiment_scope.json` still had `operator_approved` true, `live_execution_authorised` true, and `instance_ids` set to `i-0e1a4f1e57494a259`. Its notes already said that the file names no instance and that both flags stay false. Those flags and the instance list were restored to the closed state required by `validate_scope` and by item 8 of `EC2_CLEANUP_CHECKLIST.md`. The instance id remains in the historical evidence. The scope notes were not rewritten.

## What the plan uses now

`plan_lines` receives the loaded scope, the selected experiment id, and whether this invocation passed `--execute`. It also receives the confirmation phrase and the expected account id so it can call the existing `execution_blockers` function. The plan reports that AWS calls are permitted only when `--execute` is set and `execution_blockers` returns no problems. A dry run stays closed even when the scope would pass a later live read.

`main` still calls `execution_blockers` again before it creates a session. The plan does not grant permission. Positive misconfiguration cases stay offline unless the authorised live case is some experiment other than `EXP-EC2-A` and that experiment is absent from `offline_only_cases`. With the checked-in scope, the authorised case remains `EXP-EC2-A` and the positive cases remain in `offline_only_cases`.

Detection rules, `apply_severity`, authentication, and the collection functions were not edited.

## Modified files

- `src/aws_security/ec2_experiment.py` — `plan_lines` now describes the loaded scope and this invocation. `main` passes that state into the plan.
- `tests/aws_security/test_ec2_experiment.py` — regression tests for the plan, dry runs, mocked live execution, missing approval, and the preserved EXP-EC2-A hashes.
- `research_results/aws_multiservice/controlled_experiments/ec2_experiment_scope.json` — `operator_approved` false, `live_execution_authorised` false, `instance_ids` empty.
- `research_results/aws_multiservice/controlled_experiments/ec2_preparation/EC2_RUNNER_CORRECTION_REPORT.md` — this report.

No file under `ec2_runs/EXP-EC2-A/20261208T203209Z/` was written. IAM, S3, and VPC evidence files were not written. No AWS API call was made, and the completed live experiment was not repeated.

## Execution-plan messages

### Before

Every dry run and every live run printed this fixed plan:

```
EC2 experiment plan:
- offline fixtures for the registered EC2 cases, using evaluate_ec2 and apply_severity
- no live instance is named in the checked-in scope
- sts:GetCallerIdentity for dissertation-scanner, only after a later approval
- ec2:DescribeInstances filtered to one explicit instance id, only after a later approval
- ec2:DescribeVolumes for volumes attached to that instance, only after a later approval
- ec2:DescribeSecurityGroups, ec2:DescribeVpcs and ec2:DescribeNetworkInterfaces for the research security group, only after a later approval
- not called: RunInstances, TerminateInstances, CreateVolume, AllocateAddress, DescribeImages, DescribeInstanceCreditSpecifications, DescribeInstanceAttribute, DescribeRouteTables, or any KMS call
- positive IMDS, unencrypted-volume and public-address cases stay offline
```

That text was produced while the live scope named `i-0e1a4f1e57494a259` and again while that read completed.

### After: checked-in scope, dry run

This is the plan for `ec2_experiment_scope.json` as it stands after the correction. No experiment id is selected, both flags are false, and the instance list is empty. No session is created.

```
EC2 experiment plan:
- offline fixtures use evaluate_ec2 and apply_severity and are outside this AWS read
- no EC2 instance is registered in the loaded scope
- selected experiment: not selected
- operator approval: not approved
- live execution authorisation: not authorised
- execution mode: dry run
- AWS API calls: not permitted
- positive misconfiguration cases remain restricted to offline fixtures
- sts:GetCallerIdentity for dissertation-scanner is not called in this run
- ec2:DescribeInstances is not called in this run
- ec2:DescribeVolumes is not called in this run
- ec2:DescribeSecurityGroups, ec2:DescribeVpcs and ec2:DescribeNetworkInterfaces are not called in this run
- not called: RunInstances, TerminateInstances, CreateVolume, AllocateAddress, DescribeImages, DescribeInstanceCreditSpecifications, DescribeInstanceAttribute, DescribeRouteTables, or any KMS call
```

### After: the scope that the completed run loaded, dry run

The lines below were produced locally from an in-memory copy of the scope as it was registered for EXP-EC2-A: instance `i-0e1a4f1e57494a259`, both flags true, experiment `EXP-EC2-A`. The copy was not written back to the scope file. No AWS client was created. A dry run still permits no calls, and the plan names the instance that is actually loaded.

```
EC2 experiment plan:
- offline fixtures use evaluate_ec2 and apply_severity and are outside this AWS read
- registered EC2 instance: i-0e1a4f1e57494a259
- selected experiment: EXP-EC2-A
- operator approval: approved
- live execution authorisation: authorised
- execution mode: dry run
- AWS API calls: not permitted
- positive misconfiguration cases remain restricted to offline fixtures
- sts:GetCallerIdentity for dissertation-scanner is not called in this run
- ec2:DescribeInstances is not called in this run
- ec2:DescribeVolumes is not called in this run
- ec2:DescribeSecurityGroups, ec2:DescribeVpcs and ec2:DescribeNetworkInterfaces are not called in this run
- not called: RunInstances, TerminateInstances, CreateVolume, AllocateAddress, DescribeImages, DescribeInstanceCreditSpecifications, DescribeInstanceAttribute, DescribeRouteTables, or any KMS call
```

### After: the same registered scope, live gates satisfied

`AWS API calls: permitted` means `--execute` is set and `execution_blockers` returned no problems. The session is still created only after that check. The destructive and out-of-scope operations stay on the `not called` line. Positive cases stay on the offline list.

```
EC2 experiment plan:
- offline fixtures use evaluate_ec2 and apply_severity and are outside this AWS read
- registered EC2 instance: i-0e1a4f1e57494a259
- selected experiment: EXP-EC2-A
- operator approval: approved
- live execution authorisation: authorised
- execution mode: live
- AWS API calls: permitted
- positive misconfiguration cases remain restricted to offline fixtures
- sts:GetCallerIdentity for dissertation-scanner is permitted for this live read
- ec2:DescribeInstances filtered to i-0e1a4f1e57494a259 is permitted for this live read
- ec2:DescribeVolumes for volumes attached to that instance is permitted for this live read
- ec2:DescribeSecurityGroups, ec2:DescribeVpcs and ec2:DescribeNetworkInterfaces for the research security group are permitted for this live read
- not called: RunInstances, TerminateInstances, CreateVolume, AllocateAddress, DescribeImages, DescribeInstanceCreditSpecifications, DescribeInstanceAttribute, DescribeRouteTables, or any KMS call
```

With the instance still registered, clearing `operator_approved` prints `operator approval: not approved`, `execution mode: live`, and `AWS API calls: not permitted`. Clearing `live_execution_authorised` prints `live execution authorisation: not authorised` and `AWS API calls: not permitted`. In both cases the runner returns before a session exists.

## Regression tests

`python -m pytest -q --tb=line` from the project root: **161 passed** in 5.35 seconds.

The new tests in `tests/aws_security/test_ec2_experiment.py` cover:

| Test | What it locks |
| --- | --- |
| `test_empty_instance_scope_reports_that_no_instance_is_registered` | Closed scope. Exact plan text. Dry run creates no session. |
| `test_approved_empty_instance_list_still_refuses_a_live_read` | Approval flags do not turn an empty instance list into permission to call AWS. |
| `test_registered_instance_scope_names_the_instance_and_keeps_a_dry_run_closed` | A scope that would pass `execution_blockers` still names its instance id, stays in dry-run mode, and makes no AWS call. |
| `test_live_execution_plan_with_mocked_clients_reflects_the_registered_scope` | Live plan text, then mocked STS and EC2 clients. Describe calls stay on the mock. |
| `test_missing_operator_approval_is_shown_and_makes_no_aws_call` | Missing `operator_approved`. Plan and refusal. No session. |
| `test_missing_live_execution_authorisation_is_shown_and_makes_no_aws_call` | Missing `live_execution_authorised`. Plan and refusal. No session. |
| `test_execution_plan_messages_follow_the_loaded_scope` | The old fixed sentence is gone. Two instance ids are not described as one registered instance. A positive case authorised and removed from `offline_only_cases` is reported as no longer restricted. |
| `test_preserved_exp_ec2_a_evidence_is_unchanged` | SHA-256 of the seven EXP-EC2-A files, the recorded timings, and the classification counts. |

`test_protected_research_and_completed_vpc_evaluation_hashes_match` passed in the same run. That test checks the 109-file protected manifest, the 61-file S3 manifest, the 7-file EXP-VPC-A manifest, and the completed VPC evaluation set.

The mocked live test records five EC2 operations on the fake client (`describe_instances`, `describe_volumes`, `describe_security_groups`, `describe_vpcs`, `describe_network_interfaces`) and one mocked `get_caller_identity`. Those calls do not leave the test process.

## Methodological audit of `valid_for_accuracy`

This is a separate finding. The validity flag and the live confusion-matrix writer were not changed. Approval is required before any change to them. Historical evidence was not rewritten.

`execute_ec2_read` sets `valid_for_accuracy` from `not problems`. After the rules have been evaluated, the runner adds the problem `The three baseline rules were not all PASS` whenever EC2-001, EC2-002, or EC2-003 is missing or has any status other than PASS. That check is in `src/aws_security/ec2_experiment.py`.

`LIVE_EXPECTED` for EXP-EC2-A is PASS for all three rules. A live result that does not match those expected labels therefore clears `valid_for_accuracy`, including a run whose collection and authentication succeeded.

The evidence writer then drops the row from the confusion matrix. In `_live_comparisons` (`src/aws_security/ec2_experiment.py`), a true negative is recorded only when the run was accepted and the actual status is PASS. Every other outcome is stored with an empty classification and `metrics_inclusion` of `excluded`. `accepted` is `not problems` at the call on the live evidence writer. A classification mismatch both invalidates the run and removes the comparison from the accuracy counts. The actual status remains in the CSV, so the raw observation is not deleted, but an evaluation that keeps only `valid_for_accuracy` true, or only rows included in the binary metrics, would omit the disagreement.

That can bias an accuracy estimate. A correctly executed live baseline whose detector returned FAIL would be a false positive relative to the expected PASS labels, and this path would exclude it instead of counting it. The offline helper `compare_case` does record FP and FN and does not clear a case for that reason. The coupling is specific to the live runner.

`baseline_problems` is a second contributor to the same `problems` list. It records configuration gaps such as a public IPv4 address, an open research security group, or a hop limit other than 1. The existing open-group and hop-limit tests already show `valid_for_accuracy` false while the three rule results are still PASS. That gate checks whether the instance had the secure baseline shape. It is separate from the all-PASS classification check. Both were left as they are.

The completed directory is unaffected by this coupling. Its three rules are PASS, `expected_vs_actual.csv` records three true negatives, and `valid_for_accuracy` is true. Changing the flag now would be a change to the evaluation rule, not a repair of the plan text, so it was not applied.

## SHA-256 verification

Hashes were taken before any file in this correction was edited, and again after the code, tests, scope restoration, and this report. All seven match.

| File | Bytes | SHA-256 before | SHA-256 after |
| --- | ---: | --- | --- |
| `actual_rule_outcomes.csv` | 295 | `a07ee869680a8165b33c81d155e8a9179dd0aae6db4634152134d6cf81edf3a6` | `a07ee869680a8165b33c81d155e8a9179dd0aae6db4634152134d6cf81edf3a6` |
| `api_performance.csv` | 321 | `4e473a4225bcc0478028a022320e75457313e23ccc93346b5669468cc3314f68` | `4e473a4225bcc0478028a022320e75457313e23ccc93346b5669468cc3314f68` |
| `configuration_evidence.json` | 2104 | `1f1644c315bc952712ebf9a22602f048f111c250e2323cd2b4b1dda5b7566982` | `1f1644c315bc952712ebf9a22602f048f111c250e2323cd2b4b1dda5b7566982` |
| `execution_summary.json` | 2639 | `a088bd97b3cfbde7286b584bfd80fc91465f55814492e7b2d5ac581d652fbf96` | `a088bd97b3cfbde7286b584bfd80fc91465f55814492e7b2d5ac581d652fbf96` |
| `expected_vs_actual.csv` | 287 | `bd69b0420ba3ffdd93c14567d2ec916236b57d949f56d92d29d92f72d280afc9` | `bd69b0420ba3ffdd93c14567d2ec916236b57d949f56d92d29d92f72d280afc9` |
| `isolation_verification.json` | 643 | `8109fac2d1d21e385a0dfc7e3c1b4a7c461515a2014e0ba5e095a3d1401de71c` | `8109fac2d1d21e385a0dfc7e3c1b4a7c461515a2014e0ba5e095a3d1401de71c` |
| `risk_findings.csv` | 80 | `e6e53fc07ac05e87cdda5a195c42d3395835c79b7067dda4890e2137206f6a50` | `e6e53fc07ac05e87cdda5a195c42d3395835c79b7067dda4890e2137206f6a50` |

The preserved results in those files remain:

- Valid for accuracy evaluation: true
- True negatives: 3
- True positives: 0
- False positives: 0
- False negatives: 0
- AWS API calls: 6
- Authentication: 638.409 ms
- Collection: 588.203 ms
- Verification: 357.179 ms
- Rule evaluation: 0.056 ms
- Risk scoring: 0.054 ms
- End-to-end time: 1633.586 ms

`risk_findings.csv` is a header only, which matches the three PASS rows: a PASS row has no priority score and is not written into that file.

## Remaining limitations

- `valid_for_accuracy` still becomes false when any of the three live rules is not PASS, and `_live_comparisons` still excludes that run from the binary counts. That behaviour is reported above and is unchanged pending approval.
- `baseline_problems` still withholds validity when the collected instance does not have the secure baseline shape, including cases where the three rules return PASS. That gate was also left unchanged.
- The plan is printed before the AWS session is created. `AWS API calls: permitted` means this invocation passed the existing execution gate. A later session failure still stops the read, as it did before this correction.
- The checked-in scope no longer names `i-0e1a4f1e57494a259`. A dry run of the checked-in file correctly says that no instance is registered. Reproducing the registered-instance plan requires a scope outside the checked-in file. This correction did not perform that live read.
- The original console transcript is not one of the seven evidence files. The "before" plan is the source that `main` printed on every invocation, which was deterministic because `plan_lines` ignored its surroundings.
- Preparation documents that describe the experiment as not yet run were not revised.

## Conclusion

The misleading plan line was cosmetic. The runner already validated the registered instance, the live read completed, and the original EXP-EC2-A results are unchanged. The execution plan now states the loaded instance, the selected experiment, both approval flags, the dry-run or live mode, whether AWS calls are permitted, and that positive misconfiguration cases remain restricted to offline fixtures.
