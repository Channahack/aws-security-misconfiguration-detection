# Research limitations

These limits apply to the multi-service rule component. They are not a criticism of the completed IAM model evaluation, and they are not fixed by the synthetic tests.

## The checks are representative, not a full audit

Fifteen rules cannot stand in for IAM Access Analyzer, AWS Config, Security Hub or a penetration test. Service-control policies, permission boundaries, session policies and resource policies outside the collected user or bucket are not combined into an effective permission. IAM-002 says this in the finding itself: an `Allow` of `*` with a condition is still an indicator, because the condition was not evaluated.

## Scope is whatever the operator names

The collector does not list every IAM user or every bucket. That avoids touching unrelated identities, including any Bedrock users, but it also means an empty name list is "not in the authorised scope". It is not evidence that the account is empty. CloudTrail absence is reported only after an account-complete `DescribeTrails`. A named subset cannot prove that no trail exists.

EC2 and security-group reads use the client's region. A clean result in eu-west-2 says nothing about another region.

## Modern defaults are easy to overstate

Since 5 January 2023, S3 applies SSE-S3 to new uploads when a bucket has no encryption configuration. S3-002 passes that case and says so. The pass does not show that older objects are encrypted, because object versions were not listed and object bodies were not read.

Account-level S3 Block Public Access is read when the caller supplies an account id and an S3 Control client. The IAM action is `s3:GetAccountPublicAccessBlock`. A public bucket policy or ACL is classified as effective public exposure only when neither the bucket block nor a known account block covers that path. If the account block was not collected, or the call failed, the same grant is a bucket-configuration weakness and is not scored as confirmed internet exposure. If either block covers the path, the grant stays a latent control gap. A pass on a fully blocked non-public bucket can stand while the account block is unknown.

`GetBucketPolicyStatus` can report a public policy while Block Public Access still denies anonymous requests. That case is a latent control gap, not a confirmed public bucket.

## Several "FAIL" rows are not exploits

- EC2-003 records a public IPv4 or global IPv6 address as context. Security groups, NACLs and host firewalls are not folded into an attack path. Unique-local and link-local IPv6 addresses are excluded with a prefix check, which is a heuristic.
- S3-003 records versioning that is disabled or suspended as a recovery gap.
- Unrestricted outbound rules are counted and then ignored. They are not findings.
- A security group can allow TCP 22 from a prefix list. The prefix list is not expanded, so the SSH check stays UNKNOWN rather than passing or failing.
- Only the exact CIDRs `0.0.0.0/0` and `::/0` count as world routes. Two smaller ranges that together cover the internet are not detected.
- VPC-003 treats protocol `-1`, or TCP/UDP ports 0–65535, as all ports. A range such as 1–65535 is not classified as all ports. It can still match SSH or RDP if those ports sit inside it.
- IMDSv2 hop limit is stored and not scored. A hop limit above 1 can matter for containers and is only mentioned in the limitation text.
- EBS encryption is taken from `DescribeVolumes`. Instance-store disks are out of scope. The `Encrypted` flag is not read from the instance block-device mapping, because that field is not part of the instance description shape.

## CloudTrail is not event history

CT-001 fails when an account-complete list has no trail, or when a trail is not logging. The finding text says event history can still exist. The scanner does not call the event-history lookup and does not read log objects. Log-file validation is the boolean on the trail. Digest files are not recomputed. A trail can have validation enabled and logging disabled; those are two different results.

`IsMultiRegionTrail` is trusted. The scanner does not describe the trail from every region to confirm delivery.

## The priority score is a proposal

The weights, the caps, and the bands 0–9, 10–24, 25–49, 50–74 and 75–100 are documented so they can be tested and changed. They were not fitted, not compared with CVSS or with the notebook score on the same incidents, and not validated on live incidents. A production tag adds five points and can move a finding across a band. That is a property of the formula. Findings on the same security group are not summed, because SSH and "all ports" would otherwise be counted twice for one rule.

## Credentials and the deployed policy

No credential file was read by the new modules. Boto3 will read the standard provider chain only when a session is actually built. Tests inject a fake session or a Stubber and do not use the operator's keys.

The deployed `DissertationSecurityReadOnly` policy was not downloaded or edited. If it omits one of the read actions, the live check returns ERROR or UNKNOWN. The code treats that as a failed collection, not as a compliant configuration. Whether the current policy already allows every action in `AWS_PERMISSION_REQUIREMENTS.md` is unverified.

The library identity check can still be called without an expected account id. The live validation script refuses to run unless the operator supplies a 12-digit account id, and it refuses a mismatch. No account id is hard-coded. `iam:GetLoginProfile` is required for console-access detection; `PasswordLastUsed` is not a substitute. Boto3 is recorded in `requirements-aws-security.txt`. The protected `requirements.txt` was not changed.

## What the tests are

The automated tests use synthetic JSON fixtures and Botocore Stubber responses. Expected outcomes are stored in `expected_outcomes.json` and are not written by the detector. Agreement between those files and the checks is evidence about the rule logic. It is not evidence about the dissertation AWS account.

The first full pytest run in this session hit a transient Windows Application Control failure while importing pandas (`DLL load failed while importing parsing`). A direct pandas import succeeded immediately afterwards, and the full suite then passed. That failure was an environment block during collection, not a change to the IAM tests. The IAM tests were not edited.
