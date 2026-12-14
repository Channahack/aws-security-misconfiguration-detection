# Controlled EC2 experiment protocol

This preparation does not launch an instance, create a volume, allocate an address, or call AWS. `operator_approved` stays false. The scanner identity remains the IAM user `dissertation-scanner` in `eu-west-2`, and it remains read-only.

The confirmation phrase, used only after a later approval, is:

`I APPROVE READ-ONLY EC2 EXPERIMENT FOR THE NAMED INSTANCE`

The account id is supplied on the command line. It is not stored in the scope file.

## What is registered

`ec2_experiment_scope.json` names no instance. `instance_ids` is empty. An empty list is not permission to call `DescribeInstances` across the account. `authorised_live_case` is null. Every case except the secure-baseline description is listed in `offline_only_cases`.

EXP-EC2-A describes a configuration that could later be a live secure baseline: IMDSv2 required, one encrypted volume, and no public address. It is not authorised.

Positive configurations stay offline: IMDSv2 optional, an unencrypted volume, a public IPv4 address, a contextual IPv6 address, combined weaknesses, and manufactured collection errors.

## Ground truth and actual results

`build_ec2_ground_truth.py` writes the fixture configurations and the expected outcomes. It does not import `evaluate_ec2`. Expected statuses come from the rule specifications. Expected scores come from the published weights: 33 Medium, 30 Medium and 23 Low.

`run_ec2_offline_evaluation.py` reads the configuration file, calls `evaluate_ec2` and `apply_severity`, and only then joins the actual rows to `ec2_expected_outcomes.json`. The expected file is not an input to the detector.

Local timing discards 5 warm-up iterations and records 30 measured iterations for every case. Those samples are local Python time. They are not AWS latency. No live EC2 detection time exists.

## Dry run

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\run_ec2_controlled_experiment.py --scope .\research_results\aws_multiservice\controlled_experiments\ec2_experiment_scope.json
```

The command prints the plan and `Dry run only. No AWS calls were made.` It returns 0.

## Execute command

The command-line runner calls `execute_ec2_read` only after the approval checks pass. While the checked-in scope stays unapproved, `--execute` returns 2 and does not open a session. The exact commands for the later baseline, the subnet deviation, the security-group isolation note, the permission audit and the cleanup checklist are in `EC2_LIVE_BASELINE_PROTOCOL.md` and `EC2_CLEANUP_CHECKLIST.md`.

Do not run `--execute` until the instance has been launched manually, its id has been written into the scope, and both approval flags have been set.
