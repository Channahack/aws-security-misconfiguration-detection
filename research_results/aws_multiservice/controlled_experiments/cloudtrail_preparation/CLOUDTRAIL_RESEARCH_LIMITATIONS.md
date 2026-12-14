# Research limitations of the CloudTrail preparation

## No live read has been taken

EXP-CT-LIVE has not been executed by the Boto3 detector. The scope flags are false. The operator has registered a manual `ListTrails` transcript with an empty `Trails` array and no remaining `NextToken`, together with the London console screenshot. The registered outcomes are CT-001 FAIL, CT-002 FAIL and CT-003 NOT_APPLICABLE. There is no live accuracy figure, no live confusion matrix, and no live API timing from the detector. A dry-run plan is not a measurement.

## The registered inventory is a manual transcript

The account list used as ground truth is the operator's saved CLI transcript, not a Boto3 response and not the London page alone. The labels were assigned from that transcript and the written rules. They were not copied from a detector run. The later detector read, if it is authorised, is a separate record that shares the same identity and the same `ListTrails` API.

## Offline agreement is not generalisation

The offline fixtures were specified from the same rules the detector implements. Agreement on those fixtures shows that the implementation matches the specification on the constructed rows. It does not estimate performance on another account, another region, or a trail configuration that was not specified. False positives and false negatives remain admissible in a valid comparison. Their absence from this particular matrix is a property of these fixtures.

## A missing trail is not missing event history

CT-001 fails when a complete list contains no configured trail, or when a trail is not logging. The CloudTrail console can still show recent management events. The rules do not read event history, log objects or digest files. A FAIL is a control gap in the durable trail configuration. It is not proof that an API call was hidden, and it is not proof of exploitation.

## Event selectors are not read

`IsLogging` does not describe which management or data events are selected. `GetEventSelectors` is outside the three rules. A pass on CT-001 can coexist with a selector configuration the scanner did not see.

## Cross-region status is intentionally unread

`GetTrailStatus` is restricted to trails homed in `eu-west-2`. A trail homed elsewhere can contribute its `DescribeTrails` fields, including validation and the multi-region flag, but its logging status stays unknown. Coverage then stays unresolved unless another collected trail is already multi-region and logging. The scanner does not bypass the London restriction to fill that gap.

## The manual CLI transcript shares the detector identity

CloudShell is unavailable, and `aws configure list-profiles` returned only `dissertation-base`. The manual `ListTrails` transcript therefore uses the existing MFA-authenticated `dissertation-scanner` identity. The later Boto3 detector uses that same identity and the same `ListTrails` API. Agreement between them tests whether the automated collector reproduces the manually saved transcript and whether the rules match the labels registered from that transcript. It is not fully independent ground-truth validation, and it is not a test of whether AWS returned the true account state. The London console screenshot remains a separate regional record.

## Account inventory and regional configuration are different calls

`ListTrails`, called through the `eu-west-2` endpoint, lists trails in the current account and returns each trail's name, ARN and home Region. The collector follows every `NextToken`. The account inventory is complete only when that pagination finishes and every retained trail has a stable ARN. `DescribeTrails` remains the regional configuration call, including shadow trails. It has no continuation token and is not an account inventory. `GetTrailStatus` is still limited to trails homed in `eu-west-2`. A single-region trail homed elsewhere stays in the inventory with unknown configuration and unknown logging status. That unknown status is not treated as logging disabled. A partial page, a repeated token, a malformed response, or an API failure leaves `account_level_complete` false.

## Scores are a research proposal

The scores 31 Medium, 21 Low and 18 Low follow the published weights and the control-gap cap of 49. They were not fitted to incident data and they were not checked against an external severity taxonomy. The cap keeps a CloudTrail control gap from entering the High or Critical band. That is a property of the proposal, not a measured severity.

## Local time is not API time

The offline times are repeated local evaluations of constructed sections, after a documented warm-up. They do not include authentication or `DescribeTrails` latency. No live collection time exists yet. The two kinds of time will not be placed on one axis.

## The live read, when it happens, will still be one observation

One account, one region endpoint, and one time do not support a claim about CloudTrail configuration in general. Positive offline fixtures are not a substitute for a live misconfiguration, and this preparation does not deploy one.
