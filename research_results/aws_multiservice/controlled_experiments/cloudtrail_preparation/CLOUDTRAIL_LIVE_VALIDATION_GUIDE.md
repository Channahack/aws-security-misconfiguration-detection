# Live CloudTrail validation guide

This guide prepares a later read-only assessment. It does not authorise that assessment. The checked-in scope keeps both approval flags false. The ground-truth file records the Europe (London) console page and marks the account list incomplete. No live call is part of this preparation.

## Operator console evidence, before any scanner run

The scanner must not be the source of the expected labels. Record the account configuration from the CloudTrail console, in `eu-west-2`, before the scanner runs.

1. Keep the Europe (London) console screenshot as console evidence. AWS CloudShell is unavailable because account verification is in progress, and `aws configure list-profiles` returned only `dissertation-base`. No separate operator profile is available. The manual account inventory uses the existing MFA-authenticated `dissertation-scanner` identity through that profile.
2. The Europe (London) Trails page is a regional view. It is not the account inventory. Record it, and record a separate paginated `ListTrails` transcript as described below. Do not treat one as a substitute for the other.
3. For every trail, record the name, home region, whether it is multi-region, whether logging is on, and whether log file validation is enabled. Record the source screen. Do not record log-file contents.
4. An empty trail page is a possible observation only after the account filter has been confirmed. Do not convert a previous assessment, an empty fixture, or an unread page into that observation.
5. After the CLI transcript is saved, and before any detector run, write the trail names, ARNs and home Regions into `cloudtrail_live_ground_truth.json`. Set `cli_inventory.status` and `cli_inventory.pagination` to `complete` only when the CLI followed every page and the saved JSON contains no leftover `NextToken`. Set `collected_before_detector` to true. Set `account_list_complete` to true only for that finished pagination. Assign each expected assessment by hand from the transcript, the London screenshot and the written rules. Set `cli_expected_outcomes_registered_manually` to true. Leave `derived_from_detector` false and `fully_independent_validation` false. Do not run the detector in order to fill those rows.
6. The current file records the operator's saved `ListTrails` transcript: an empty `Trails` array and no `NextToken`. `cli_inventory.status` and `pagination` are `complete`, `account_list_complete` is true, and `ground_truth_ready` is true. CT-001 and CT-002 are FAIL for resource `account`. CT-003 is NOT_APPLICABLE and excluded. `ready_for_execution` stays false. The checked-in approval flags stay false, so the dry run still makes no AWS call. Do not replace these labels with Boto3 output.

Event history in the console is not a trail. A visible event-history window does not satisfy CT-001. Event selectors are not part of the three rules; do not invent a CT-001 label from a selector screen.

## What the scanner will do after approval

The runner authenticates `dissertation-scanner` with temporary MFA credentials in `eu-west-2` and checks the account id supplied on the command line. It calls `ListTrails` on that regional endpoint and follows every pagination token. That finished list is the account inventory. It then calls `DescribeTrails` with shadow trails included for configuration, and `GetTrailStatus` only for a trail homed in `eu-west-2`. It applies the unchanged rules and the unchanged scorer. Validity of the experiment depends on identity, a finished account inventory, the home-region restriction, and agreement between the collected fields and the operator record. It does not depend on whether the detector label matches the operator's expected label. A binary disagreement on a valid read remains a false positive or a false negative.

The runner does not call `GetTrail` or `GetEventSelectors` on the account path. It does not create a client outside `eu-west-2`. It does not create or modify a trail, a bucket, a log group, a role or a key. The deployed scanner policy was not changed. If that policy does not already allow `cloudtrail:ListTrails`, the inventory call fails and the account list is not treated as complete.

## Manual CLI inventory, before the detector

Run these commands by hand, with the existing MFA temporary session for `dissertation-scanner`. The only configured CLI profile is `dissertation-base`. Use that profile only when `AWS_ACCESS_KEY_ID` is unset. Do not create another IAM user or another access key. Do not add `--no-paginate` or `--max-items`. Do not run the experiment runner before the transcript is registered. This preparation did not run the commands.

```powershell
Set-Location "E:\desertation'"
aws sts get-caller-identity --profile dissertation-base --region eu-west-2 --output json --no-cli-pager
aws cloudtrail list-trails --profile dissertation-base --region eu-west-2 --output json --no-cli-pager
```

The caller ARN must be the `dissertation-scanner` user, the access key must be a temporary MFA key rather than a long-lived `AKIA` key, and a session token must be present. Save the `list-trails` JSON only after reviewing it. Pagination is complete only when the CLI has followed every `NextToken` and the saved document does not still contain `NextToken`. Record each trail's `Name`, `TrailARN` and `HomeRegion` by hand.

The London screenshot remains separate console evidence: it shows no trails in the Europe (London) Trails table. A trail whose `HomeRegion` is `eu-west-2` would be expected on that page. A multi-region trail would also be expected on that page. `ListTrails` does not return `IsMultiRegionTrail`, `IsLogging` or `LogFileValidationEnabled`, so a single-region trail homed outside London can appear in the CLI result and be absent from the screenshot. Assign expected labels from that combined reading and the written rules before the Boto3 detector runs.

The CLI transcript and the later detector read are different records. They share `dissertation-scanner` and the `ListTrails` API. Agreement tests whether the automated collector reproduces the saved transcript and whether the rules match the manually registered labels. It is not fully independent ground-truth validation.

The saved transcript is `evidence/CloudTrail/EXP_CT_LIVE_02_Account_Inventory.json`. It is registered. Ground truth is ready. Live execution remains unauthorised while both approval flags are false.

## Dry run, safe during preparation

From the repository root:

```powershell
Set-Location "E:\desertation'"
python research_results/aws_multiservice/run_cloudtrail_controlled_experiment.py --scope research_results/aws_multiservice/controlled_experiments/cloudtrail_experiment_scope.json --experiment EXP-CT-LIVE
```

The dry run prints the plan and makes no AWS call. The plan must say that approval is absent, live execution is not authorised, the empty account inventory is registered separately from execution authorisation, and `ListTrails`, `DescribeTrails` and `GetTrailStatus` are not called.

## Reproducing the corrected preparation

From the repository root, the dry-run command above and the test command below make no AWS call. They do not require credentials. The offline fixture metrics and timing files were not regenerated for this correction.

```powershell
Set-Location "E:\desertation'"
python -m pytest -q
```

The pre-correction hashes are in `cloudtrail_preparation/cloudtrail_pre_correction_sha256.csv`. Compare that file with the current tree before treating any later edit as part of this correction. The six protected IAM, S3, VPC and EC2 manifests are separate and were not rewritten.

## Later live command, not part of this preparation

Use this command only after the console inventory has been written, the ground-truth file has been marked observed, and the operator has set both approval flags true for that invocation. Replace the account placeholder with the authorised 12-digit account id. Restore both flags to false after the read. Do not run this command as part of preparation.

```powershell
Set-Location "E:\desertation'"
python research_results/aws_multiservice/run_cloudtrail_controlled_experiment.py --scope research_results/aws_multiservice/controlled_experiments/cloudtrail_experiment_scope.json --experiment EXP-CT-LIVE --execute --confirm "I APPROVE READ-ONLY CLOUDTRAIL EXPERIMENT FOR THE AUTHORISED ACCOUNT" --expected-account-id <twelve-digit-account-id> --ground-truth research_results/aws_multiservice/controlled_experiments/cloudtrail_preparation/cloudtrail_live_ground_truth.json
```

Supply temporary MFA credentials for `dissertation-scanner`. A long-term access key is refused. Setting both a profile and `AWS_ACCESS_KEY_ID` is refused. Evidence is written to a new timestamped directory under `cloudtrail_runs`. The preparation directories and the earlier research evidence are not valid output locations.

Offline regeneration, which does not call AWS, is:

```powershell
Set-Location "E:\desertation'"
python research_results/aws_multiservice/controlled_experiments/cloudtrail_preparation/run_cloudtrail_offline_evaluation.py
```

That command repeats the local timing protocol and can replace the recorded local samples. It does not change the historical IAM, S3, VPC or EC2 files.
