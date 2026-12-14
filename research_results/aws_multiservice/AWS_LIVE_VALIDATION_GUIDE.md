# AWS live validation guide

The script is `research_results/aws_multiservice/run_live_validation.py`. The scope file is `research_results/aws_multiservice/proposed_live_scope.json`.

This preflight did not run the script against AWS. There is no live evidence file and there are no live results to interpret. The checks below were made with fake clients in `tests/aws_security/test_live_validation.py`.

`open_authorised_session` in `src/aws_security/authentication.py` still refuses every live session. The validation script is a separate gate. It creates a session only after every condition below is true.

## Current scope

The checked-in scope is not approved.

- `operator_approved` is false.
- `expected_account_id` is empty. Put the account id on the command line, not in the file.
- IAM user: `dissertation-scanner` only.
- S3: empty-inventory count. No bucket names, no object reads, no bucket configuration.
- EC2: empty-inventory count in `eu-west-2`. No instance ids and no volume reads.
- Default security group in `eu-west-2`: present in the file with `approved` false.
- CloudTrail account configuration: present in the file with `approved` false.

Do not add another IAM user. A name containing `bedrock` is rejected. Do not add bucket names or instance ids. Unknown fields are rejected so the file cannot claim a read the script ignores.

## Before any AWS call

1. Read `proposed_live_scope.json` and decide whether the default security group and CloudTrail flags stay false.
2. Set `operator_approved` to `true` only for the scope you accept. Leave the account id blank in the file.
3. Use MFA temporary credentials for `dissertation-scanner`. The access key must not use the long-lived `AKIA` prefix, and a session token must be present. Do not paste the keys into the command line or into the scope file.
4. Use either the environment (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`) or `--profile dissertation-base`. If both are set, the script refuses to choose.
5. Have the 12-digit account id ready. The script does not contain one.

## Commands

From the project root, this prints the plan and exits 2. It does not call AWS while `operator_approved` is false.

```text
python research_results/aws_multiservice/run_live_validation.py --scope research_results/aws_multiservice/proposed_live_scope.json
```

After you set `operator_approved` to true, confirm the temporary credentials are active, and you are ready for the reads in the file, run:

```text
python research_results/aws_multiservice/run_live_validation.py --scope research_results/aws_multiservice/proposed_live_scope.json --expected-account-id YOUR_12_DIGIT_ACCOUNT_ID --confirm "I APPROVE READ-ONLY VALIDATION FOR THE NAMED SCOPE" --execute
```

Add `--profile dissertation-base` only when `AWS_ACCESS_KEY_ID` is unset. The confirmation phrase must match exactly.

A profile-only dry run, with `operator_approved` already true and without `--execute`, still makes no AWS calls.

To compare a policy document you saved locally, without calling AWS:

```text
python research_results/aws_multiservice/run_live_validation.py --scope research_results/aws_multiservice/proposed_live_scope.json --compare-policy PATH_TO_POLICY.json
```

## What the script refuses

- A missing or mismatched confirmation phrase.
- A missing, non-numeric, or mismatched account id.
- `operator_approved` other than JSON `true`.
- Any region other than `eu-west-2`, including a client for another region.
- Root, an assumed role, or any IAM user other than `dissertation-scanner`.
- A long-lived `AKIA` key or a missing session token, before `GetCallerIdentity`.
- `ListUsers`, object reads, bucket configuration, `RunInstances`, and any write.

Error text from AWS is not printed. The script prints the identity status, whether execution started, and the inventory state. It writes `live_validation_evidence.json` beside the scope file only after execution has started. That file is redacted: account ids, ARNs, access-key ids, and security-group, volume, VPC, and instance ids are removed. Credentials are not written.

## How to read the inventory

| `inventory` | Meaning |
| --- | --- |
| `empty` | The list call succeeded and the count is 0 |
| `non_empty` | The list call succeeded and the count is greater than 0. Names and ids are not kept, and those resources are not opened |
| `error` | The call failed, or a truncated page had no continuation token. This is not an empty account |
| `not_run` | Identity verification failed, so the list was not attempted |

S3 `ListBuckets` is account-global. The EC2 count is only `eu-west-2`. A non-empty EC2 count does not mean those instances were assessed with EC2-001, EC2-002, or EC2-003.

If you set the security-group flag, only groups named `default` in `eu-west-2` are read. An `AccessDenied` on that describe is `error_class: access_denied`, not a count of zero. If you set the CloudTrail flag, `GetTrailStatus` runs only when `HomeRegion` is `eu-west-2`. A trail homed elsewhere is counted as skipped and is not reported as logging disabled.

## Tests already run

```text
python -m pytest -q --tb=line
```

100 passed, including the 109 protected research hashes. Do not treat that result as evidence about the dissertation account.
