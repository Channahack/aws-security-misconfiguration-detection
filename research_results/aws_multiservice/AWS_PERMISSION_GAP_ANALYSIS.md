# AWS permission gap analysis

The deployed policy `DissertationSecurityReadOnly` is not in this repository. It was not read with IAM, and it was not changed. No permission was attached, replaced, or removed.

Because the document was not available, this analysis cannot confirm that any action is missing and cannot confirm that any action is already allowed. The confirmed missing-permission list is empty for that reason. It is not a claim that the deployed policy is complete.

## How to compare a policy file locally

Save the policy document yourself, then run this command from the project root. It reads only the file you pass. It does not call IAM.

```text
python research_results/aws_multiservice/run_live_validation.py --scope research_results/aws_multiservice/proposed_live_scope.json --compare-policy PATH_TO_POLICY.json
```

The command prints actions from the initial-run list below that the file's `Allow` statements do not cover. `NotAction` is not treated as a grant. A matching `Action` does not prove the resource element is wide enough for the scanner user. Exit code 0 means the supplied file covers the initial-run list. Exit code 2 means at least one of those actions is absent from the file. Either result is a local comparison, not a live authorisation check.

## Actions the first approved run would call

These are unverified against `DissertationSecurityReadOnly`.

| Action | Why the first run calls it |
| --- | --- |
| `sts:GetCallerIdentity` | Confirm the caller is `dissertation-scanner` in the supplied account |
| `iam:GetUser` | Read the named scanner user |
| `iam:GetLoginProfile` | Decide console access. `GetUser` does not provide this, and `PasswordLastUsed` is not a substitute |
| `iam:ListMFADevices` | IAM-001 |
| `iam:ListAccessKeys` | IAM-003 |
| `iam:ListAttachedUserPolicies` | IAM-002 |
| `iam:ListUserPolicies` | IAM-002 |
| `iam:GetUserPolicy` | IAM-002, only for inline policies found on this user |
| `iam:ListGroupsForUser` | IAM-002 |
| `iam:ListAttachedGroupPolicies` | IAM-002, only for groups of this user |
| `iam:ListGroupPolicies` | IAM-002, only for groups of this user |
| `iam:GetGroupPolicy` | IAM-002, only for inline group policies found above |
| `iam:GetPolicy` | IAM-002, only for managed policies attached above |
| `iam:GetPolicyVersion` | IAM-002, only for those managed policy versions |
| `s3:ListAllMyBuckets` | Empty-inventory count. Bucket names are discarded and no bucket configuration is read |
| `ec2:DescribeInstances` | Empty-inventory count in `eu-west-2`. Instance identifiers are discarded and volumes are not described |

`iam:ListUsers` is not required and must stay absent from the run. The script rejects any IAM user name other than `dissertation-scanner`.

## Actions used only if you later set `approved` to true

Still unverified. Leave both flags false until you intend these reads.

| Flag | Actions |
| --- | --- |
| `default_security_group.approved` | `ec2:DescribeSecurityGroups`, then `ec2:DescribeVpcs` for the VPC ids of groups whose name is `default` in `eu-west-2` |
| `cloudtrail.approved` | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus` when `HomeRegion` is `eu-west-2`. `cloudtrail:GetTrail` is on the collector allowlist for a named trail; the proposed scope uses account-level `DescribeTrails` only |

## Actions the code can call later, but the initial scope does not

These are not part of the proposed first run. Do not add them to the policy for this validation unless a later scope names buckets.

| Action | When it would be used |
| --- | --- |
| `s3:GetAccountPublicAccessBlock` | Account Block Public Access, S3 Control `get_public_access_block`, caller-supplied account id |
| `s3:GetBucketLocation` | A named bucket |
| `s3:GetBucketPublicAccessBlock` | A named bucket |
| `s3:GetBucketPolicyStatus` | A named bucket |
| `s3:GetBucketAcl` | A named bucket |
| `s3:GetBucketPolicy` | A named bucket |
| `s3:GetEncryptionConfiguration` | A named bucket |
| `s3:GetBucketVersioning` | A named bucket |
| `ec2:DescribeVolumes` | A named instance, after `DescribeInstances` returns a volume id |

`s3:GetObject`, `s3:ListBucket`, and object ACL reads are not used.

## What not to change

Do not attach, replace, or edit `DissertationSecurityReadOnly` from this document. Do not add a broad `iam:*` or `s3:*` grant to close an unknown gap. After you supply the policy file, the minimal change is the printed initial-run actions that the file does not already allow, scoped to the scanner user and to read-only use.
