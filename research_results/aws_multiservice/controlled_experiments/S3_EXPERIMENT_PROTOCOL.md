# Controlled S3 experiment protocol

This protocol defines the ground truth for one research bucket before any scanner execution. It does not authorise a live run. The runner was not executed against AWS while this protocol was written.

The bucket `dissertation-security-lab-20261207` was created manually in the AWS Management Console. The scanner does not create, delete, or modify it.

## Evidence classes

These stay separate:

| Class | Location |
| --- | --- |
| Initial live validation | `research_results/aws_multiservice/live_validation_evidence.json` and its archive |
| Controlled S3 experiment | `research_results/aws_multiservice/controlled_experiments/` |
| Synthetic fixtures | `tests/aws_security/fixtures/` |

## What has been observed

Experiment A is the only observed state. The operator-verified console review supplied with Task 3C records:

| Setting | Observed value |
| --- | --- |
| Bucket | `dissertation-security-lab-20261207` |
| Region | `eu-west-2` |
| Creation time | 2026-12-07 00:25:53 UTC |
| Bucket type | General purpose |
| Block all public access | Enabled |
| Bucket policy | None |
| Object ownership | Bucket owner enforced |
| ACLs | Disabled |
| Public ACL permissions | None |
| Default encryption | SSE-S3 |
| Versioning | Disabled |
| Object Lock | Disabled |
| Stored objects | 0 |
| Static website hosting | Disabled |
| Transfer acceleration | Disabled |
| Tags | Project = Dissertation, Environment = Research, Experiment = S3-Versioning |

Task 3A recorded that the account is on the Free plan, with $120 of credits remaining, 44 days remaining, zero displayed charges, and a budget notification when actual cost is greater than $0.01. The ethics application is Authorised and Low risk. Those statements are carried forward from that verification. This task did not query the bill, the budget, or the ethics file again.

One screenshot file is present locally:

`research_results/aws_multiservice/evidence/S3/EXP_S3_A_04_Empty_Bucket.png`

It shows the bucket name, the `eu-west-2` console URL, and an empty object list (`Objects (0)`). It does not show Block Public Access, the bucket policy, ownership, ACLs, encryption, versioning, Object Lock, website hosting, transfer acceleration, or tags. That file remains the Experiment A screenshot.

## Expected outcomes

FAIL is the positive class. PASS is the negative class. These labels were written from the configuration, not from the scanner.

| Experiment | Versioning | S3-001 | S3-002 | S3-003 | Status |
| --- | --- | --- | --- | --- | --- |
| EXP-S3-A | Disabled | PASS | PASS | FAIL | Observed |
| EXP-S3-B | Enabled | PASS | PASS | PASS | Observed on 2026-12-07 |
| EXP-S3-C | Suspended | PASS | PASS | FAIL | Observed on 2026-12-07 |

S3-003 FAIL for Disabled or Suspended is a versioning control gap. It is not, by itself, an exploitable vulnerability. S3-002 PASS for SSE-S3 follows the rule that AES256 is an accepted algorithm. S3-001 PASS requires the bucket public-access block to be fully enabled, no public policy, and no public ACL grant.

Experiment B’s versioning state is observed. `evidence/S3/EXP_S3_B_01_Versioning_Enabled.png` shows Bucket Versioning **Enabled**, the confirmation “Successfully edited Bucket Versioning”, the bucket name, region `eu-west-2`, and the original creation time. It also shows MFA delete Disabled, ABAC status Disabled, and a user-defined tag count of 3. The tag keys and values are not read from that image. The screenshot does not show Block Public Access, the bucket policy, object ownership, ACL grants, default encryption, Object Lock, the object count, website hosting, or transfer acceleration. S3-001 PASS and S3-002 PASS for Experiment B are unchanged-configuration assumptions carried forward from Experiment A. They are not a second observation of those controls.

Experiment C’s versioning state is observed. `evidence/S3/EXP_S3_C_01_Versioning_Suspended.png` shows Bucket Versioning **Suspended**, the confirmation “Successfully edited Bucket Versioning”, the bucket name, region `eu-west-2`, the original creation time, MFA delete Disabled, and ABAC status Disabled. The screenshot does not show Block Public Access, the bucket policy, object ownership, ACL grants, default encryption, Object Lock, the object count, website hosting, transfer acceleration, or tags. S3-001 PASS and S3-002 PASS for Experiment C are unchanged-configuration assumptions carried forward from Experiment B. Experiment B itself carried those settings forward from Experiment A, so the Experiment C screenshot is not an independent verification of public access or encryption. S3-003 FAIL is the observed Suspended state. The expected finding, from the unchanged rule and scoring formula, is `control_gap`, priority score 18, band Low.

The nine rule rows are repeated observations of this one bucket across three configuration states. They are not nine independent resources. Final accuracy, precision, recall, and F1 are not calculated in this preparation.

## Runner

`research_results/aws_multiservice/run_s3_controlled_experiment.py` uses the existing authentication check, S3 collector, S3 rule module, and multi-service risk scoring. It does not contain a second copy of the detection rules.

A live run reads only `dissertation-security-lab-20261207`. It requires `operator_approved: true`, the confirmation phrase, the expected account id, and temporary MFA credentials for `dissertation-scanner`. It checks the caller and the bucket region. It collects bucket configuration and account Block Public Access. `NoSuchBucketPolicy` is an absent policy, which the collector already records. `AccessDenied`, any other API failure, or missing required evidence stays ERROR or UNKNOWN and is not turned into PASS.

If the versioning value returned by AWS differs from the versioning value in the ground truth for the selected experiment, the run is saved and marked invalid for accuracy evaluation. The scanner result is not used to decide which experiment was run.

Each attempt that passes the approval gates writes a new directory:

`controlled_experiments/runs/<experiment-id>/<UTC-stamp>/`

That directory contains `configuration_evidence.json`, `actual_rule_outcomes.csv`, `expected_vs_actual.csv`, `risk_findings.csv`, `api_performance.csv`, and `execution_summary.json`. An existing stamp is not overwritten. The live-validation archive and the synthetic fixtures are rejected as output locations.

`aggregate_s3_experiments.py` reads completed directories. Rows that are NOT_APPLICABLE, UNKNOWN, ERROR, invalid, or unexecuted are counted with their reasons and are left out of the binary metrics. The script does not invent metrics when no valid run is present.

## Approval procedure

1. Read `s3_experiment_scope.json` and `s3_expected_outcomes.json`.
2. Confirm the bucket is `dissertation-security-lab-20261207`, the region is `eu-west-2`, and EXP-S3-A, EXP-S3-B, and EXP-S3-C are `observed`.
3. Set `operator_approved` to `true` only for that read. Leave the account id out of the file.
4. Use an MFA temporary session for `dissertation-scanner`. The access key must not use the long-lived `AKIA` prefix, and a session token must be present. Do not set `AWS_ACCESS_KEY_ID` and `--profile` together.
5. Run the dry-run command below and read the planned calls.
6. Run the execute command for the one observed experiment being scanned.
7. Set `operator_approved` back to `false` after the run.

The versioning changes for Experiments B and C were made by the operator in the console. The scanner must not change versioning.

## Commands

From the project directory, the dry run is:

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\run_s3_controlled_experiment.py --scope .\research_results\aws_multiservice\controlled_experiments\s3_experiment_scope.json --experiment EXP-S3-A
```

After the scope is approved, the EXP-S3-A execution command is:

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\run_s3_controlled_experiment.py --scope .\research_results\aws_multiservice\controlled_experiments\s3_experiment_scope.json --experiment EXP-S3-A --execute --confirm "I APPROVE READ-ONLY S3 EXPERIMENT FOR THE NAMED BUCKET" --expected-account-id YOUR_12_DIGIT_ACCOUNT_ID
```

The Experiment B dry run, which does not call AWS while `operator_approved` is false and `--execute` is omitted, is:

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\run_s3_controlled_experiment.py --scope .\research_results\aws_multiservice\controlled_experiments\s3_experiment_scope.json --experiment EXP-S3-B
```

After a new approval, the EXP-S3-B execution command is:

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\run_s3_controlled_experiment.py --scope .\research_results\aws_multiservice\controlled_experiments\s3_experiment_scope.json --experiment EXP-S3-B --execute --confirm "I APPROVE READ-ONLY S3 EXPERIMENT FOR THE NAMED BUCKET" --expected-account-id YOUR_12_DIGIT_ACCOUNT_ID
```

The Experiment C dry run, which does not call AWS while `operator_approved` is false and `--execute` is omitted, is:

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\run_s3_controlled_experiment.py --scope .\research_results\aws_multiservice\controlled_experiments\s3_experiment_scope.json --experiment EXP-S3-C
```

After a new approval, the EXP-S3-C execution command is:

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\run_s3_controlled_experiment.py --scope .\research_results\aws_multiservice\controlled_experiments\s3_experiment_scope.json --experiment EXP-S3-C --execute --confirm "I APPROVE READ-ONLY S3 EXPERIMENT FOR THE NAMED BUCKET" --expected-account-id YOUR_12_DIGIT_ACCOUNT_ID
```

Add `--profile dissertation-base` only when `AWS_ACCESS_KEY_ID` is unset.

## Read permissions the scanner needs

The deployed `DissertationSecurityReadOnly` policy is not in this repository and was not read or changed. A later run needs these read actions, and no write actions:

- `sts:GetCallerIdentity`
- `s3:GetBucketLocation`
- `s3:GetBucketPublicAccessBlock`
- `s3:GetBucketPolicyStatus`
- `s3:GetBucketPolicy`
- `s3:GetBucketAcl`
- `s3:GetEncryptionConfiguration`
- `s3:GetBucketVersioning`
- `s3:GetAccountPublicAccessBlock`

If one of those reads is denied, that call is recorded as `access_denied` and the affected rule is not a PASS.

## Safety

The runner has no create, delete, upload, download, versioning, public-access, IAM, or account-control operation. Object contents are not read. Unrelated buckets are rejected by the scope check. `operator_approved` remains false in the checked-in scope file.
