# IAM controlled experiment plan

IAM-001, IAM-002 and IAM-003 are evaluated as rule checks. The 1,000-profile machine-learning study is not an input, a baseline for these rules, or a cohort that these results are added to.

## Design

The positive class is FAIL. The negative class is PASS. UNKNOWN, ERROR and NOT_APPLICABLE are excluded from the rates. A zero denominator stays undefined. An API error is not a pass.

Expected statuses were assigned from the rule text before the detector result was accepted. FAIL scores were assigned from the published multi-service weights:

| Rule | Components | Score | Band | Class cap |
| --- | --- | --- | --- | --- |
| IAM-001 | permission 15, impact 30, identity 8 | 53 | High | misconfiguration 100 |
| IAM-002 | permission 30, impact 25, identity 8 | 63 | High | permission indicator 74 |
| IAM-003 | permission 10, impact 15, identity 8 | 33 | Medium | misconfiguration 100 |

No fixture sets a production environment, so the production component of 5 is not added. The notebook risk engine is not used.

The offline cohort is 19 synthetic fixtures, `EXP-IAM-A` to `EXP-IAM-S`. Each fixture is a constructed configuration. It is not `dissertation-scanner` and it is not a row from `02_iam_dataset.csv`. The cells cover console access with MFA, console access without MFA, no console access, restricted allows, `AdministratorAccess`, inline and attached broad allows, a group inline `iam:*`, Deny and NotAction, `s3:*` as a non-indicator, recent and old active keys, the exact 90-day boundary, one second over 90 days, a configured 30-day threshold at and just over the boundary, inactive keys, missing fields, `AccessDenied` on individual reads, an identity failure, a section failure, an empty scope, and an unauthorised scope.

## Live scope, not authorised

A later read may use only the existing `dissertation-scanner` user in `eu-west-2`, with the permissions that identity already has. The operator must register console, MFA, policy and key metadata outside the detector and write it into `iam_live_ground_truth.json` before any detector run. `operator_approved` and `live_execution_authorised` stay false in this preparation. The offline runner does not construct an AWS client.

Cells that are not already true of `dissertation-scanner` stay offline. This plan does not create a console password, disable MFA, attach an administrator policy, or create an access key in order to obtain those cells.

## Safety

No write permission is added to the scanner. Bedrock users are not modified. Credential secrets are not read. The account plan is not changed. The dashboard, the combined-evaluation outputs, and the supervisor package are not updated by this preparation.
