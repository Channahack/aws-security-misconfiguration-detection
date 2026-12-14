# CloudTrail account-completeness correction

## Root cause

`collect_cloudtrail` treated one successful `DescribeTrails` response as an account-wide inventory and set `account_level_complete` true. `DescribeTrails` returns trails associated with the current Region, plus shadow trails when they are requested. A single-region trail that logs only in another Region is not in that response. An empty Europe (London) page, or an empty `eu-west-2` `DescribeTrails` result, therefore could not prove that the account had no trails. CT-001, CT-002 and CT-003 use `account_level_complete` before an absence result, so the flag was broader than the API.

## Official AWS API semantics

`ListTrails` lists trails that are in the current account. Each entry returns the trail name, ARN and home Region, and the home Region is the Region in which the trail was created. The response includes `NextToken`. When that token does not appear, there are no further results. The AWS CLI documents `list-trails` as a paginated operation and follows the token unless `--no-paginate` is set. Called through the `eu-west-2` endpoint, this is an account-wide identity inventory. It does not return `IsMultiRegionTrail`, `IsLogging` or `LogFileValidationEnabled`.

Sources: [ListTrails](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_ListTrails.html) and [list-trails](https://docs.aws.amazon.com/cli/latest/reference/cloudtrail/list-trails.html).

`DescribeTrails` retrieves settings for trails associated with the current Region. `includeShadowTrails` adds a shadow trail, which is the replication in a Region of a trail created in a different Region, or the replication of an organization trail. The response is `trailList`. It has no continuation token.

Source: [DescribeTrails](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DescribeTrails.html).

Those semantics support the correction. `ListTrails` from `eu-west-2` is the account inventory. `DescribeTrails` remains regional configuration. The deployed IAM policy was not read and was not changed. `cloudtrail:ListTrails` was added only to the collector allowlist. If the existing read-only policy does not already allow it, the call fails and the inventory stays incomplete.

## Previous and corrected collection

Previous account mode called `DescribeTrails` with shadow trails and then `GetTrailStatus` when the home Region was authorised. Any successful `DescribeTrails` response set `account_level_complete` true, including an empty `trailList`.

Corrected account mode:

1. Call `ListTrails` on the client already restricted to `eu-west-2`.
2. Follow every `NextToken`, up to the existing page limit. A missing token ends the inventory. A repeated token, a malformed page, an `AccessDenied` result, or any other API failure stops the inventory and leaves it incomplete. Pages already read are kept. `DescribeTrails` is not called after that failure and is not used to fill the gap.
3. Deduplicate by trail ARN. The first record is kept. A missing ARN, or the same ARN with conflicting name or home Region, is an identity gap and the inventory is not complete.
4. Call `DescribeTrails` with shadow trails included. Match records to the account inventory by ARN, or by a unique name when the regional record has no ARN. Home Region is taken from `ListTrails`.
5. A regional record that `ListTrails` did not list is retained and the inventory is marked incomplete. A listed trail with no regional record is retained with configuration unavailable.
6. Call `GetTrailStatus` only when the trail name is present and the home Region is inside the authorised set. For this experiment that set is `eu-west-2`. A skipped status leaves `is_logging` unset. It is not stored as false.
7. Set `account_level_complete` true only when every `ListTrails` page succeeded, every retained trail has a stable ARN, and the regional list did not contain an unmatched trail. Unreadable configuration does not by itself clear that flag. A malformed `DescribeTrails` body does, because the two lists could not be reconciled.

Named-trail collection is unchanged and remains incomplete by definition. No client is created outside `eu-west-2`. Mutating operations stay off the allowlist.

## Completeness criteria

The account inventory is complete only when all of the following hold:

- Every `ListTrails` page was read and no token repeated.
- Every retained trail has a trail ARN.
- Duplicate ARNs do not disagree on name or home Region.
- `DescribeTrails` did not return a trail absent from that inventory.
- The response bodies used for those decisions were well formed.

An empty finished `ListTrails` result is a complete empty account inventory. An empty `DescribeTrails` result is not. A partial or failed `ListTrails` result is not.

## Detection rules

The finding branches in `evaluate_cloudtrail` were not changed. The published weights were not changed. The corrected collector now supplies the flag those branches already required.

- A complete empty account inventory still produces CT-001 FAIL, CT-002 FAIL and CT-003 NOT_APPLICABLE. The absence text still distinguishes a missing trail from CloudTrail event history.
- An empty regional inventory does not set the flag when `ListTrails` contains a trail, so it cannot produce those absence results.
- An incomplete inventory carries a section error or leaves the flag false. An API failure becomes ERROR for the three rules. ERROR and UNKNOWN are not PASS.
- CT-002 still returns PASS when any collected trail is multi-region and logging, including when another trail's status was not read.
- CT-003 still returns PASS or FAIL only when `LogFileValidationEnabled` was returned, and UNKNOWN when it was not. NOT_APPLICABLE remains limited to a complete empty list.

One annotation was updated. The required-permission lists on CT-001, CT-002 and CT-003 now include `cloudtrail:ListTrails`, and the generated rule catalogue was regenerated from those lists. The detection logic strings and the scoring weights were not edited.

## Screenshot

The original file remains at `evidence/CloudTrailCloudTrail/EXP_CT_LIVE_01_Trail_Inventory.png`. A byte-for-byte copy is at `evidence/CloudTrail/EXP_CT_LIVE_01_Trail_Inventory.png`. Both have SHA-256 `a0560931d92546fe844b2249c769285b35ec7f1221b74f4e8f58e386fd608018`. The original was not deleted.

The console header in that image shows the account identifier and the signed-in name. The ground-truth file does not copy either value. The redacted supervisor copy is `evidence/CloudTrail/EXP_CT_LIVE_01_Trail_Inventory_redacted.png`, SHA-256 `6f759e5fca2c48325ae76259537272e3c9e1232cfe4c8b545c0108ac09ae3d94`. It covers that header and still shows “No trails to display.” The unredacted files remain the private evidence of record.

## Live ground truth

`cloudtrail_live_ground_truth.json` still records the London observation only. `account_list_complete` is false, `operator_inventory_supplied` is false, and `derived_from_detector` is false. CT-001, CT-002 and CT-003 stay UNKNOWN and excluded. Both approval flags stay false. The runner refuses execution until an operator inventory is registered independently of the detector.

The operator command, which this preparation did not run, is:

```powershell
Set-Location "E:\desertation'"
aws cloudtrail list-trails --region eu-west-2 --output json --no-cli-pager
```

The identity instruction in this paragraph was amended in `CLOUDTRAIL_GROUND_TRUTH_PROTOCOL_AMENDMENT.md`. CloudShell is unavailable and the only CLI profile is `dissertation-base`, so the manual transcript uses the existing MFA-authenticated `dissertation-scanner` identity. Do not pass `--no-paginate`. Do not copy the detector's `ListTrails` output into the ground-truth file. The shared identity means the comparison is not fully independent ground-truth validation. Combine the JSON with the London screenshot as a configuration observation: trails homed in `eu-west-2`, and multi-region trails, are the trails that page would show; a single-region trail homed elsewhere can be absent from the page and present in `ListTrails`. Expected labels are then assigned from that record and the written rules. Agreement with the detector tests collection and rule agreement. It does not test the AWS API as an independent source, because both sides call `ListTrails`.

## Modified files

- `src/aws_security/collector.py`
- `src/aws_security/schemas.py`
- `src/aws_security/cloudtrail_checks.py` (permission annotations only)
- `src/aws_security/cloudtrail_experiment.py`
- `src/aws_security/reporting.py`
- `src/aws_security/live_validation.py`
- `src/aws_security/timing_benchmark.py`
- `research_results/aws_multiservice/AWS_PERMISSION_REQUIREMENTS.md`
- `research_results/aws_multiservice/AWS_RULE_CATALOGUE.md`
- `research_results/aws_multiservice/controlled_experiments/cloudtrail_experiment_scope.json`
- `research_results/aws_multiservice/controlled_experiments/cloudtrail_preparation/cloudtrail_live_ground_truth.json`
- `research_results/aws_multiservice/controlled_experiments/cloudtrail_preparation/CLOUDTRAIL_LIVE_VALIDATION_GUIDE.md`
- `research_results/aws_multiservice/controlled_experiments/cloudtrail_preparation/CLOUDTRAIL_RESEARCH_LIMITATIONS.md`
- `research_results/aws_multiservice/controlled_experiments/cloudtrail_preparation/CLOUDTRAIL_EXPERIMENT_PROTOCOL.md`
- `research_results/aws_multiservice/controlled_experiments/cloudtrail_preparation/CLOUDTRAIL_IMPLEMENTATION_AUDIT.md`
- `research_results/aws_multiservice/controlled_experiments/cloudtrail_preparation/CLOUDTRAIL_ACCOUNT_COMPLETENESS_AUDIT.md`
- `tests/aws_security/test_collector.py`
- `tests/aws_security/test_cloudtrail_experiment.py`
- `tests/aws_security/test_cloudtrail_account_inventory.py`
- `evidence/CloudTrail/EXP_CT_LIVE_01_Trail_Inventory.png`
- `evidence/CloudTrail/EXP_CT_LIVE_01_Trail_Inventory_redacted.png`

The pre-correction manifest is `cloudtrail_preparation/cloudtrail_pre_correction_sha256.csv` (73 files). It was written before these edits.

## Regression results

`python -m pytest -q` reported 209 passed. The new file covers an empty finished inventory, multiple pages, duplicate ARNs, a second-page failure, a repeated token, `AccessDenied`, a malformed page, a single-region trail homed outside London, unread cross-region logging, shadow reconciliation, an empty regional list beside a non-empty account list, coverage PASS while another trail is unread, missing validation, retained false positive and false negative labels, dry-run refusal, and the checked-in ground truth.

The six protected manifests still matched: 109 IAM, 61 S3, 7 VPC-A, 65 VPC, 330 EC2 integrity and 31 EC2 completed-evaluation hashes. Of the 73 pre-correction hashes, 55 files were unchanged, including the offline fixture specifications, expected outcomes, metric tables and timing samples. Eighteen files changed. `cloudtrail_checks.py` is one of them and changed only in the permission annotations above; its finding branches were not edited. No historical timing benchmark was rerun.

## Impact on the offline results

The offline corpus is 21 constructed sections. Their `account_level_complete` values were authored in the fixtures. They were not produced by the old collector and they were not regenerated. The published offline counts therefore still describe those fixtures: 69 assessments, 39 binary, 30 excluded, 12 true positives, 27 true negatives, 0 false positives and 0 false negatives. Those counts are not a measurement of the corrected live collector. The local timing samples were left as recorded.

## Remaining limitations

`ListTrails` does not return logging, validation or the multi-region flag. A single-region trail homed outside `eu-west-2` remains in the inventory with those fields unknown, because `DescribeTrails` in London does not return it and `GetTrailStatus` is not called outside London. A multi-region trail homed elsewhere can still contribute its shadow configuration, while its logging status stays unknown. Unknown logging is not disabled logging.

The account inventory is complete only within the page limit of 100. A later page beyond that limit leaves the inventory incomplete. `ListTrails` and the operator CLI are the same API, so operator agreement does not validate AWS independently. Event history is still not a trail. No live read has been executed.

## Corrected execution plan

Dry run, which makes no AWS call:

```powershell
Set-Location "E:\desertation'"
python research_results/aws_multiservice/run_cloudtrail_controlled_experiment.py --scope research_results/aws_multiservice/controlled_experiments/cloudtrail_experiment_scope.json --experiment EXP-CT-LIVE
```

The plan reports approval absent, live execution not authorised, the London console recorded with the account inventory incomplete, and no call to `ListTrails`, `DescribeTrails` or `GetTrailStatus`.

After a later approval, and only after the operator inventory has been registered, the live plan is: `GetCallerIdentity` for `dissertation-scanner`; `ListTrails` in `eu-west-2` with every pagination token; `DescribeTrails` with shadow trails in `eu-west-2`; `GetTrailStatus` only when `HomeRegion` is `eu-west-2`. `GetTrail`, `GetEventSelectors`, and every mutating trail, bucket, log-group, role and key operation stay uncalled. Both approval flags are false now. This correction stops before that live command.
