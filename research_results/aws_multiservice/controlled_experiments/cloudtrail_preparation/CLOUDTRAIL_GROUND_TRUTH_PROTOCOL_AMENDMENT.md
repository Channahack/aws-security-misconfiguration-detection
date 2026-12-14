# Ground-truth protocol amendment for EXP-CT-LIVE

## Reason

The previous instruction asked for a manual `ListTrails` transcript from a principal other than `dissertation-scanner`. That instruction cannot be carried out with the access that is available.

AWS CloudShell is unavailable. AWS reports that account verification is in progress. The operator ran `aws configure list-profiles`, and the only returned profile was `dissertation-base`. No separate operator CLI profile exists. This amendment does not create an IAM user, an access key, or a permission.

## Revised methodology

Two records are kept apart from the later automated read.

The London console screenshot remains console evidence. It shows the Europe (London) Trails page and the statement “No trails to display.” That page is regional. It is not the account inventory.

The account inventory is a manually executed AWS CLI transcript:

```powershell
Set-Location "E:\desertation'"
aws sts get-caller-identity --profile dissertation-base --region eu-west-2 --output json --no-cli-pager
aws cloudtrail list-trails --profile dissertation-base --region eu-west-2 --output json --no-cli-pager
```

Use the existing MFA temporary session for `dissertation-scanner`. Use `--profile dissertation-base` only when `AWS_ACCESS_KEY_ID` is unset. Do not pass `--no-paginate` or `--max-items`. The caller ARN must name `dissertation-scanner`, the access key must not be a long-lived `AKIA` key, and a session token must be present. Pagination is complete only when every `NextToken` has been followed and the saved JSON does not still contain `NextToken`.

That transcript is collected and registered before the Boto3 detector runs. The operator writes the trail names, ARNs and home Regions into `cloudtrail_live_ground_truth.json`, marks `cli_inventory.pagination` and `cli_inventory.status` complete, and assigns every expected rule outcome by hand from the transcript, the London screenshot and the written rules. `derived_from_detector` stays false. The detector is not run in order to produce those labels.

The operator has since saved the manual transcript at `evidence/CloudTrail/EXP_CT_LIVE_02_Account_Inventory.json`. Parsed without its leading UTF-8 BOM, the document is `{"Trails": []}` and it contains no `NextToken`. That file is now registered: `cli_inventory.status` and `pagination` are `complete`, `account_list_complete` is true, and the expected outcomes are CT-001 FAIL, CT-002 FAIL and CT-003 NOT_APPLICABLE. `ground_truth_ready` is true. `ready_for_execution` remains false, and both approval flags stay false. The preparation environment did not execute the AWS command.

## What the validation now requires

The checked-in file must declare the method and must stay unready:

- The manual inventory uses `dissertation-scanner` with temporary MFA credentials, in `eu-west-2`, through the AWS CLI.
- `same_identity_as_detector` and `same_api_as_detector` are true.
- `fully_independent_validation` is false.
- The Boto3 record has `source` `boto3` and `executed` false.
- The London screenshot path is unchanged.
- No CLI result is invented.

A later file can pass the ground-truth gate only when, in addition to the existing approval, region, identity, confirmation and home-region gates:

- The CLI status and pagination are both `complete`.
- `collected_before_detector` is true.
- `account_list_complete` is true only for that finished pagination.
- Expected outcomes were registered by hand and `derived_from_detector` is false.
- The Boto3 detector read is still unexecuted at registration time.
- The record does not claim fully independent validation.

A partial page, a repeated token, a missing session, or a label copied from the detector still leaves the live read refused. An empty regional console page still cannot establish account-wide absence. Detection rules and risk weights were not changed.

## Limitations

The CLI transcript and the Boto3 detector share `dissertation-scanner` and `ListTrails`. A match shows that the automated collector reproduced the saved transcript and that the rules agreed with the labels written from it. It does not show that a different principal, a different client, or a different AWS account would have returned the same list. It does not show that the AWS API response was the true state of the account, because both collection methods call that API. `ListTrails` still does not return logging, validation, or the multi-region flag. The London screenshot remains necessary console context and remains insufficient on its own.

`dissertation-base` is the only available profile. This amendment does not establish what that profile stores. If it holds a long-lived key, it does not satisfy the MFA temporary-credential requirement, and the transcript must not be registered as complete.

## Implications for research validity

The live comparison, if it is later authorised, is a same-identity, same-API reproduction of a manually saved transcript, plus a rule comparison against labels assigned before the detector ran. The valid claim is narrower than independent ground-truth validation. A binary disagreement would still be a false positive or a false negative for that comparison. UNKNOWN, ERROR and NOT_APPLICABLE remain excluded. The offline fixture metrics are unchanged and are not pooled with this live record. Until the real CLI JSON is supplied, EXP-CT-LIVE has no live accuracy result.

The exact commands above were not executed. The experiment stops before the live detector command.
