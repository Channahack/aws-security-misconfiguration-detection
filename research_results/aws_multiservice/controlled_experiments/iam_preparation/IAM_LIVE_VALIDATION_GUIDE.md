# IAM live validation guide

This guide prepares a later read-only check. It does not authorise that check. `iam_experiment_scope.json` keeps `operator_approved` and `live_execution_authorised` false. `run_iam_offline_evaluation.py` stops before an AWS client is constructed, including when those flags are inspected.

The only identity in scope is the existing user `dissertation-scanner`. The previous live validation already used that identity. This guide does not add a permission, create a user, or change that user.

## What can be read later

All three rules can be applied to the configuration that `dissertation-scanner` already has, after the operator registers that configuration independently.

| Rule | Safe live cell | Cells that stay offline |
| --- | --- | --- |
| IAM-001 | The existing login-profile state. The historical read recorded no login profile, which the rule treats as NOT_APPLICABLE. The operator must confirm the current state again. | Console with MFA, and console without MFA. Do not create a login profile or an MFA device, and do not remove one. |
| IAM-002 | The existing attached, inline and group policies, labelled from documents saved before the detector runs. | `AdministratorAccess`, `Action *`, and `iam:*` on `Resource *`, unless one of those is already present. Do not attach or edit a policy to create an indicator. |
| IAM-003 | Each existing key, using its current `Status` and `CreateDate` and the experiment clock. Age is exact seconds divided by 86400. The threshold stays 90 days. | A new key, an inactive key created for the experiment, a key aged to the boundary, and a missing-metadata case. Do not create, rotate, or deactivate a key. |

The historical PASS for IAM-002 and IAM-003 is not the label. Copying `live_validation_evidence.json` into the ground-truth file is not registration.

## Permissions already required

The scanner read set is the set named by the rules. No new permission is requested.

IAM-001: `iam:GetUser`, `iam:GetLoginProfile`, `iam:ListMFADevices`.

IAM-002: `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, `iam:GetUserPolicy`, `iam:ListGroupsForUser`, `iam:ListAttachedGroupPolicies`, `iam:ListGroupPolicies`, `iam:GetGroupPolicy`, `iam:GetPolicy`, `iam:GetPolicyVersion`.

IAM-003: `iam:ListAccessKeys`.

`iam:ListUsers` stays unused. The collector refuses an unauthorised IAM scope rather than listing every user. Do not grant a write action, `iam:CreateUser`, `iam:CreateLoginProfile`, `iam:CreateAccessKey`, `iam:DeactivateMFADevice`, or `iam:AttachUserPolicy` to `dissertation-scanner`.

## Operator steps before any later approval

Use the operator identity in the IAM console. Do not perform these steps with a change to the scanner policy.

1. Open only the user `dissertation-scanner`.
2. Record whether console access is enabled and how many MFA devices are listed. Do not enable or disable either.
3. Record each access key identifier, status, and creation time. Do not open, copy, or create a secret access key. Do not deactivate a key.
4. Save the names and documents of attached user policies, inline user policies, and group policies. Decide the IAM-002 label from those documents: FAIL if any saved document is named `AdministratorAccess`, its ARN ends with `/AdministratorAccess`, or an Allow uses `Action *` or `iam:*` with `Resource *`. Otherwise, if every saved document is interpretable, the label is PASS. Deny and NotAction do not create an indicator. `s3:*` does not create an indicator.
5. For each key, compute age on the chosen UTC clock as exact seconds divided by 86400. An Active key older than 90 days is FAIL. An Active key at or under 90 days is PASS. An Inactive key is NOT_APPLICABLE. A user with no key is NOT_APPLICABLE.
6. Write those labels into `iam_live_ground_truth.json`. Set `registered_before_detector` only after the notes are saved. Leave both approval flags false.
7. Stop. Do not run the detector until a separate approval says the flags may change. This preparation will still not call AWS, because it has no live client path.

Do not modify a Bedrock user. Do not change the account plan. Do not put the account id, a password, or a secret key in the research files.

## Cost

The later read, if it is approved, is an IAM control-plane read of one existing user. This preparation did not query the bill or a price list and does not state that the read is inside a free tier.
