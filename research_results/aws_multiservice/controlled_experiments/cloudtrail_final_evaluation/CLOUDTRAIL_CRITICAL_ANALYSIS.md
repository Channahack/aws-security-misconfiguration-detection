# Critical analysis of the CloudTrail experiment

## What the live result can support

The preserved EXP-CT-LIVE summary is internally consistent. The caller authenticated as `dissertation-scanner`, the account matched the account supplied for that run, three read-only calls succeeded, the collected trail list was empty and complete, and the three detector statuses matched the labels registered before the run. `valid_for_accuracy` is true on that record. Both binary rows are true positives. The third row is NOT_APPLICABLE and is excluded. Specificity is undefined because no registered PASS was available to form a negative class.

## What it cannot support

The external claim is much smaller. The read is one account, in eu-west-2, at one time. No secure live trail was present, and no trail was created or modified in order to manufacture one. A perfect result on two absence labels does not estimate how the detector would behave when a trail is logging, when validation is disabled, or when a single-region trail is homed in another Region. Those configurations exist only in the offline fixtures.

The manual CLI inventory and the Boto3 detector shared `dissertation-scanner` and `ListTrails`. Agreement shows that the automated collector reproduced the saved transcript and that the rules matched the pre-registered labels. It does not show that a different principal, a different client, or a different account would have returned the same list. It is not fully independent ground-truth validation.

The original collector treated one `DescribeTrails` response as an account-wide inventory. That was broader than the API. The correction requires a finished `ListTrails` pagination before absence can be scored. The preserved live calls show that the corrected path was the one executed: `ListTrails`, then `DescribeTrails`, and no `GetTrailStatus`. The London console screenshot remains regional evidence. By itself it could not have justified the absence labels.

CloudShell was unavailable while account verification was in progress, and the only CLI profile was `dissertation-base`. The manual transcript therefore used the existing MFA-authenticated scanner identity. That constraint is a limit on independence, not a second source of account truth.

## Scores and time

The scores 31 Medium and 21 Low follow the published weights. They were not fitted to incidents and they were not checked against an external taxonomy. The control-gap cap of 49 does not bind. Local rule evaluation took 0.060 ms and scoring took 0.064 ms. Almost all of the 774.088 ms end-to-end time sits in authentication and collection. Offline means of 0.029 ms to 0.053 ms measure repeated local evaluation of constructed sections. They are not service latency, and one live observation is not a distribution.

## Separation

Live counts and offline counts answer different questions and remain in different tables. Adding 2 true positives to 12 true positives would produce a number with no single population. No such pooled accuracy is reported.
