# Account-wide completeness audit for EXP-CT-LIVE

This file records the defect as it was found. The correction is described in `CLOUDTRAIL_ACCOUNT_COMPLETENESS_CORRECTION.md`. A byte-for-byte copy of the screenshot is now at `evidence/CloudTrail/EXP_CT_LIVE_01_Trail_Inventory.png`. The original file named below was retained.

The operator inspected the CloudTrail Trails console in Europe (London), `eu-west-2`. The page states “No trails to display.” The visible table contains no configured trail, no active logging trail, and no multi-region trail. The screenshot is stored at `evidence/CloudTrailCloudTrail/EXP_CT_LIVE_01_Trail_Inventory.png`. The path `evidence/CloudTrail/EXP_CT_LIVE_01_Trail_Inventory.png` is not present. No account identifier is copied into the ground-truth file.

This registration does not treat that page as an account-wide inventory.

## What the console shows

AWS documentation for creating a trail states that, beginning on 12 April 2019, trails can be viewed only in the Regions where they log events. A multi-region trail appears in the console in every enabled Region. A trail that logs events in only one Region can be viewed and managed only in that Region. Trails created in the console are multi-region; a single-region trail is created with the AWS CLI.

Source: [Creating a trail for your AWS account](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-create-and-update-a-trail.html).

The London page therefore supports three limited statements:

- No trail that logs events in `eu-west-2` was displayed.
- No multi-region trail was displayed. Such a trail would appear in this enabled Region.
- No statement is available about a single-region trail whose events are logged only in some other Region.

## What DescribeTrails returns

`DescribeTrails` retrieves settings for trails associated with the current Region. `includeShadowTrails` adds a shadow trail, which is the replication in a Region of a trail created in a different Region, or the replication of an organization trail. The response is a `trailList`. It has no continuation token.

Source: [DescribeTrails](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_DescribeTrails.html).

A call restricted to `eu-west-2`, even with shadow trails enabled, still does not return a single-region trail that is not associated with `eu-west-2`. Shadow inclusion repairs the multi-region and organization-trail case. It does not turn the call into an account-wide census.

`ListTrails` lists trails in the current account and is paginated. The collector does not call it.

Source: [ListTrails](https://docs.aws.amazon.com/awscloudtrail/latest/APIReference/API_ListTrails.html).

## The collector assumption

`collect_cloudtrail` calls `DescribeTrails` with `includeShadowTrails` true. After a successful response it sets `account_level_complete` to true. CT-001 uses that flag before failing an empty list as account-wide absence. CT-002 uses it before failing the absence of a logging multi-region trail. CT-003 uses a complete empty list before returning NOT_APPLICABLE.

That flag is broader than the API. An empty regional `trailList` is not independent evidence that the account has no trails. The detection rules and the collector were not changed. The ground-truth file refuses the account-complete interpretation instead.

## Registered expectations

The London observation is preserved. The account list is marked incomplete. Each rule is UNKNOWN and excluded from the binary matrix:

| Rule | Expected outcome | Why it is not a binary absence label |
| --- | --- | --- |
| CT-001 | UNKNOWN, excluded | Absence FAIL requires a complete account list. |
| CT-002 | UNKNOWN, excluded | Coverage FAIL requires that same complete list. The empty London page is not that list. |
| CT-003 | UNKNOWN, excluded | NOT_APPLICABLE also requires a complete empty list. |

These labels were assigned from the console observation and the written applicability rules. They were not produced by running the detector.

## Execution

`operator_approved` and `live_execution_authorised` remain false. `ready_for_execution` is false. A later attempt to execute against this file is refused because the recorded observation is not an account-wide inventory. EXP-CT-LIVE is not ready for execution.
