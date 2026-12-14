# Controlled experiment matrix

This matrix prepares a later evaluation of the 15 implemented rules. It does not authorise a live run, and this task did not call AWS, create a resource, or use the live findings as ground truth.

The file `live_validation_evidence.json` is an observation from one read-only scan. It is not an accuracy result. For each scenario below, the expected outcome is defined from the configuration the operator records independently, before that configuration is passed to the scanner. The scanner output is the prediction. It does not supply the label.

Synthetic fixtures in `tests/aws_security/fixtures/` remain a separate evidence class. They are labelled synthetic. They are not mixed into the live-validation tables.

`dissertation-scanner` stays read-only. Provisioning, where a later decision allows it, uses a separate operator identity. Do not add write permissions to the scanner, do not create a credential for the experiment, and do not modify a Bedrock IAM user.

Do not assume a free-tier plan covers an operation. This task did not query the account bill or the AWS price list. Cost notes below name the billing dimension. They are not a price quotation.

The minimal live set uses four preparations, not fifteen resources:

| Preparation | Used by | Live in this matrix |
| --- | --- | --- |
| Existing `dissertation-scanner` baseline | EXP-IAM-001, EXP-IAM-002, EXP-IAM-003 | Read only |
| One new empty private bucket | EXP-S3-001, EXP-S3-002, EXP-S3-003 | Only after a separate provisioning approval |
| One new isolated security group with no attached workload | EXP-VPC-001, EXP-VPC-002, EXP-VPC-003 | Only after a separate provisioning approval |
| Existing account CloudTrail configuration | EXP-CT-001, EXP-CT-002, EXP-CT-003 | Read only |
| No EC2 instance | EXP-EC2-001, EXP-EC2-002, EXP-EC2-003 | Not feasible in this matrix |

Do not modify the existing default security group. The VPC scenarios use a new group. The earlier live read of the default group stays an observation, not the ground truth for EXP-VPC-001, EXP-VPC-002, or EXP-VPC-003.

## EXP-IAM-001

| Field | Value |
| --- | --- |
| Experiment ID | EXP-IAM-001 |
| Rule ID | IAM-001 |
| Resource type | AWS::IAM::User |
| Required configuration | The existing user `dissertation-scanner`, with no console login profile created for the experiment. |
| Independently defined expected outcome | The operator records the `GetLoginProfile` result for that user outside the scanner. `NoSuchEntity` means no console login profile, and the expected outcome is `NOT_APPLICABLE`. The label is not copied from `live_validation_evidence.json`. |
| Required AWS permissions | Scanner reads: `iam:GetUser`, `iam:GetLoginProfile`, `iam:ListMFADevices`. No new permission is added. |
| Estimated cost considerations | IAM control-plane reads are not an instance, storage, or public-address charge. This task did not confirm a free-tier allowance. |
| Live execution feasible | Yes, as a later approved read-only scan. Not authorised by this task. |
| Synthetic fixtures required | Yes, for the cells this live configuration cannot produce: `iam_console_without_mfa` (FAIL) and `iam_console_with_mfa` (PASS). |
| Safety precautions | Do not create a login profile, password, or MFA device. Do not modify a Bedrock user. Do not weaken `dissertation-scanner`. |
| Cleanup procedure | No resource is created. No cleanup. |

## EXP-IAM-002

| Field | Value |
| --- | --- |
| Experiment ID | EXP-IAM-002 |
| Rule ID | IAM-002 |
| Resource type | AWS::IAM::User |
| Required configuration | The existing attached, inline, and group policies on `dissertation-scanner`, left unchanged. |
| Independently defined expected outcome | The operator saves those policy documents before the scan. The expected outcome is FAIL if any saved document is `AdministratorAccess` or contains an Allow of `Action *` or `iam:*` on `Resource *`. Otherwise, if every saved document is interpretable and none of those indicators is present, the expected outcome is PASS. This is an explicit-indicator label, not an effective-permission label. |
| Required AWS permissions | Scanner reads: `iam:ListAttachedUserPolicies`, `iam:ListUserPolicies`, `iam:GetUserPolicy`, `iam:ListGroupsForUser`, `iam:ListAttachedGroupPolicies`, `iam:ListGroupPolicies`, `iam:GetGroupPolicy`, `iam:GetPolicy`, `iam:GetPolicyVersion`. |
| Estimated cost considerations | IAM reads only. No new policy and no new identity. Free-tier coverage was not queried. |
| Live execution feasible | Yes, as a later approved read of the existing baseline. Not authorised by this task. |
| Synthetic fixtures required | Yes. FAIL indicators are `iam_administrator_access`, `iam_inline_action_star`, and `iam_inline_iam_star`. Do not attach those policies to the live user. |
| Safety precautions | Do not attach, detach, or edit a policy. Do not grant `AdministratorAccess` in order to observe a FAIL. |
| Cleanup procedure | No resource is created. No cleanup. |

## EXP-IAM-003

| Field | Value |
| --- | --- |
| Experiment ID | EXP-IAM-003 |
| Rule ID | IAM-003 |
| Resource type | AWS::IAM::AccessKey |
| Required configuration | The existing access key or keys on `dissertation-scanner`. No key is created, deactivated, or deleted for this scenario. The age threshold remains the research default of 90 days. |
| Independently defined expected outcome | The operator records each key `Status` and `CreateDate` outside the scanner, using the experiment clock in UTC. Age in days is exact seconds divided by 86400. An Active key whose age is greater than 90 has expected outcome FAIL. An Active key whose age is less than or equal to 90 has expected outcome PASS. An Inactive key, or a user with no key, has expected outcome `NOT_APPLICABLE`. The previous live PASS is not the label, because the key can cross the threshold between runs. |
| Required AWS permissions | Scanner read: `iam:ListAccessKeys`. |
| Estimated cost considerations | IAM metadata read only. Creating a second key would be a new credential and is out of this scenario. |
| Live execution feasible | Yes, as a later approved read. Not authorised by this task. |
| Synthetic fixtures required | Yes, for the boundary and inactive cells that must not be manufactured with a new live key: `iam_key_age_exact_boundary`, `iam_key_age_just_over_boundary`, and `iam_inactive_old_key`. |
| Safety precautions | Do not create an access key. Do not rotate or disable the scanner key as part of the experiment. |
| Cleanup procedure | No resource is created. No cleanup. |

## EXP-S3-001

| Field | Value |
| --- | --- |
| Experiment ID | EXP-S3-001 |
| Rule ID | S3-001 |
| Resource type | AWS::S3::Bucket |
| Required configuration | One new empty bucket in `eu-west-2`, all four bucket Block Public Access settings true, no bucket policy, and an ACL with no `AllUsers` or `AuthenticatedUsers` grant. No objects are uploaded. Suggested name prefix: `dissertation-experiment-private-`. |
| Independently defined expected outcome | The operator records Block Public Access, policy status, and the ACL before the scanner run. If all four bucket settings are true, the policy is not public, and the ACL has no public grant, the expected outcome is PASS. Account Block Public Access may remain unknown on that PASS, which matches the rule definition. A different independent reading replaces this planned label. |
| Required AWS permissions | Scanner reads, only after the bucket exists: `s3:GetBucketLocation`, `s3:GetBucketPublicAccessBlock`, `s3:GetBucketPolicyStatus`, `s3:GetBucketAcl`, `s3:GetBucketPolicy`. Optional account block read: `s3:GetAccountPublicAccessBlock`. Operator provisioning, not granted to the scanner: create the bucket with Block Public Access enabled, then delete it. |
| Estimated cost considerations | An empty bucket has no object storage. Configuration reads are request charges. This task did not confirm that those requests are inside a free tier. Do not upload objects, inventory reports, or log files into the bucket. |
| Live execution feasible | Conditional. The read is feasible only after a separate approval to create one empty private bucket. This task does not give that approval. |
| Synthetic fixtures required | Yes, for public and latent exposure, which must not be created live: `s3_public_policy`, `s3_public_acl_all_users`, `s3_public_acl_authenticated_users`, `s3_latent_public_policy`, and `s3_bpa_incomplete`. |
| Safety precautions | Do not create a public bucket, a public policy, or a public ACL. Do not disable Block Public Access. Do not put an object in the bucket. Create and delete the bucket with the operator identity. |
| Cleanup procedure | After EXP-S3-001, EXP-S3-002, and EXP-S3-003 have all been read, delete this bucket with the operator identity only if it is still empty. If it contains any object, stop. Do not delete any other bucket. |

## EXP-S3-002

| Field | Value |
| --- | --- |
| Experiment ID | EXP-S3-002 |
| Rule ID | S3-002 |
| Resource type | AWS::S3::Bucket |
| Required configuration | The same empty private bucket as EXP-S3-001, with no customer-managed encryption configuration stored on the bucket. The research flags `s3_require_kms` and `s3_require_encryption_policy` stay false. |
| Independently defined expected outcome | The operator records `GetBucketEncryption` before the scan. An absent configuration, or a stored algorithm of `AES256`, `aws:kms`, or `aws:kms:dsse`, has expected outcome PASS while the two optional requirement flags are false. Absence is the SSE-S3 default for new uploads since 5 January 2023. It is not a label of disabled encryption. |
| Required AWS permissions | Scanner reads: `s3:GetEncryptionConfiguration`, `s3:GetBucketPolicy`, `s3:GetBucketLocation`. |
| Estimated cost considerations | Same empty bucket as EXP-S3-001. No KMS key is created. No object is uploaded, so object storage and KMS request charges are not introduced. |
| Live execution feasible | Conditional, on the same later bucket approval as EXP-S3-001. Not authorised by this task. |
| Synthetic fixtures required | Yes. `s3_default_encryption_absent` and `s3_explicit_kms` cover the pass cells in fixtures. `s3_bogus_algorithm` and `s3_require_kms_not_met` cover non-compliant cells that are not created live. |
| Safety precautions | Do not upload an object in order to inspect its encryption. Do not turn on the optional KMS requirement for the live bucket. |
| Cleanup procedure | Shared with EXP-S3-001. Delete the empty bucket once, after all three S3 reads. |

## EXP-S3-003

| Field | Value |
| --- | --- |
| Experiment ID | EXP-S3-003 |
| Rule ID | S3-003 |
| Resource type | AWS::S3::Bucket |
| Required configuration | The same empty private bucket, with versioning left at the default unset state. Do not call `PutBucketVersioning`. |
| Independently defined expected outcome | The operator records `GetBucketVersioning` before the scan. A missing status or `Disabled` has expected outcome FAIL, finding class `control_gap`. `Suspended` would also be FAIL. `Enabled` would be PASS and is not the planned live configuration. A disabled or suspended state is a recovery gap, not an exploitable vulnerability. |
| Required AWS permissions | Scanner read: `s3:GetBucketVersioning`, plus `s3:GetBucketLocation` as part of the bucket collection. |
| Estimated cost considerations | Versioning is not enabled, and no objects are stored, so version storage is not introduced. Request charges are the same class as the other reads of this bucket. |
| Live execution feasible | Conditional, on the same later bucket approval. Not authorised by this task. |
| Synthetic fixtures required | Yes, for the compliant cell: the Enabled versioning case in the synthetic S3 fixtures, including `s3_compliant`. `s3_versioning_disabled` and `s3_versioning_suspended` are the fixture counterparts of the non-compliant states. |
| Safety precautions | Do not enable versioning by uploading objects. Do not suspend versioning on any bucket other than this experiment bucket, and do not change this bucket either. |
| Cleanup procedure | Shared with EXP-S3-001. One deletion of the still-empty bucket after the three S3 reads. |

## EXP-EC2-001

| Field | Value |
| --- | --- |
| Experiment ID | EXP-EC2-001 |
| Rule ID | EC2-001 |
| Resource type | AWS::EC2::Instance |
| Required configuration | No instance is launched. The synthetic case supplies an instance metadata configuration: IMDSv2 required for the compliant cell, and optional tokens for the non-compliant cell. |
| Independently defined expected outcome | From the fixture specification, not from a live instance. `ec2_compliant_private` expects PASS where IMDSv2 is required. `ec2_imds_optional` expects FAIL. Those labels were authored independently of the detector. |
| Required AWS permissions | None for a live call. The scanner permission, if a later design ever names an instance, would be `ec2:DescribeInstances`. That call is not part of this scenario. |
| Estimated cost considerations | A running instance is billed by the hour. A stopped instance can still leave an EBS volume billed by gigabyte-month, and a public address is a separate charge. Those charges are avoided by not creating an instance. Free-tier hour allowances were not treated as a reason to launch one. |
| Live execution feasible | No. |
| Synthetic fixtures required | Yes. `ec2_compliant_private` and `ec2_imds_optional`. |
| Safety precautions | Do not launch an instance. Do not open a workload to the internet in order to observe IMDSv1. |
| Cleanup procedure | No AWS resource is created. No cleanup. |

## EXP-EC2-002

| Field | Value |
| --- | --- |
| Experiment ID | EXP-EC2-002 |
| Rule ID | EC2-002 |
| Resource type | AWS::EC2::Volume |
| Required configuration | No volume is created. The synthetic cases carry encrypted and unencrypted volume attributes. |
| Independently defined expected outcome | `ec2_compliant_private` expects PASS for an encrypted collected volume. `ec2_unencrypted_volume` expects FAIL. `ec2_no_ebs_volumes` expects `NOT_APPLICABLE`. |
| Required AWS permissions | None for a live call. A later named-instance read would use `ec2:DescribeInstances` and `ec2:DescribeVolumes`. Not used here. |
| Estimated cost considerations | EBS storage is billed while the volume exists, including after an instance is stopped. No volume is created, so that charge is not introduced. |
| Live execution feasible | No. |
| Synthetic fixtures required | Yes. `ec2_compliant_private`, `ec2_unencrypted_volume`, and `ec2_no_ebs_volumes`. |
| Safety precautions | Do not create an unencrypted volume in the account in order to obtain a FAIL. |
| Cleanup procedure | No AWS resource is created. No cleanup. |

## EXP-EC2-003

| Field | Value |
| --- | --- |
| Experiment ID | EXP-EC2-003 |
| Rule ID | EC2-003 |
| Resource type | AWS::EC2::Instance |
| Required configuration | No instance and no elastic network interface are created. Public addressing is evaluated only in synthetic fixtures. |
| Independently defined expected outcome | `ec2_compliant_private` expects the private-address cell to pass. `ec2_public_ipv4` records a public IPv4 address as context, not as an exploitable vulnerability by itself. The fixture file, not a live instance, is the ground truth for this rule in the minimal matrix. |
| Required AWS permissions | None for a live call. |
| Estimated cost considerations | Public IPv4 addresses are a current commercial charge and are also an exposure. Neither is introduced. |
| Live execution feasible | No. |
| Synthetic fixtures required | Yes. `ec2_compliant_private`, `ec2_public_ipv4`, and `ec2_public_ipv6`. |
| Safety precautions | Do not assign a public address and do not place an instance in a public subnet for this experiment. |
| Cleanup procedure | No AWS resource is created. No cleanup. |

## EXP-VPC-001

| Field | Value |
| --- | --- |
| Experiment ID | EXP-VPC-001 |
| Rule ID | VPC-001 |
| Resource type | AWS::EC2::SecurityGroup |
| Required configuration | One new security group in the existing default VPC in `eu-west-2`, named `dissertation-experiment-isolated-sg`, with no attached instance or network interface. Ingress is left empty. No rule for TCP port 22 from `0.0.0.0/0` or `::/0` is added. The existing default security group is not the subject and is not edited. |
| Independently defined expected outcome | The operator records the group's ingress rules before the scan. With no world SSH ingress, the expected outcome is PASS. |
| Required AWS permissions | Scanner reads, after the group exists: `ec2:DescribeSecurityGroups` and `ec2:DescribeVpcs` for that group id. Operator provisioning, not granted to the scanner: `ec2:CreateSecurityGroup` and `ec2:DeleteSecurityGroup`. `ec2:AuthorizeSecurityGroupIngress` is not required and is not used. |
| Estimated cost considerations | A security group with no attached workload has no instance-hour, EBS, or public IPv4 charge. This task did not confirm a free-tier allowance for the describe calls. |
| Live execution feasible | Conditional. Feasible only after a separate approval to create the isolated group. Not authorised by this task. |
| Synthetic fixtures required | Yes, for world SSH, which is not added to any live group: `network_ssh_ipv4_world` and `network_ssh_ipv6_world`. The compliant fixture is `network_restricted_ssh`. |
| Safety precautions | Do not modify the default security group. Do not add a world ingress rule, even on the new group. Do not attach the group to a workload. |
| Cleanup procedure | After EXP-VPC-001, EXP-VPC-002, and EXP-VPC-003 have been read, delete `dissertation-experiment-isolated-sg` with the operator identity only after confirming it has no attached network interface. Do not delete the group named `default`. |

## EXP-VPC-002

| Field | Value |
| --- | --- |
| Experiment ID | EXP-VPC-002 |
| Rule ID | VPC-002 |
| Resource type | AWS::EC2::SecurityGroup |
| Required configuration | The same isolated group as EXP-VPC-001. No TCP port 3389 ingress from `0.0.0.0/0` or `::/0`. |
| Independently defined expected outcome | The operator's recorded ingress list has no world RDP rule, so the expected outcome is PASS. |
| Required AWS permissions | Same scanner reads as EXP-VPC-001. |
| Estimated cost considerations | No additional resource and no additional charge beyond the shared group. |
| Live execution feasible | Conditional, on the same later approval as EXP-VPC-001. Not authorised by this task. |
| Synthetic fixtures required | Yes. `network_rdp_ipv4_world` is the non-compliant cell and is not created live. |
| Safety precautions | Do not open RDP to the internet. Do not modify the default security group. |
| Cleanup procedure | Shared with EXP-VPC-001. Delete the isolated group once, after all three VPC reads, and do not delete the default group. |

## EXP-VPC-003

| Field | Value |
| --- | --- |
| Experiment ID | EXP-VPC-003 |
| Rule ID | VPC-003 |
| Resource type | AWS::EC2::SecurityGroup |
| Required configuration | The same isolated group. No all-protocol or all-port ingress from `0.0.0.0/0` or `::/0`. Outbound rules are ignored by the check and are not changed. |
| Independently defined expected outcome | The operator's recorded ingress list has no world all-port rule, so the expected outcome is PASS. |
| Required AWS permissions | Same scanner reads as EXP-VPC-001. |
| Estimated cost considerations | No additional resource. |
| Live execution feasible | Conditional, on the same later approval as EXP-VPC-001. Not authorised by this task. |
| Synthetic fixtures required | Yes. `network_all_protocols_world` and `network_tcp_all_ports_world`. |
| Safety precautions | Do not add an all-port world rule. Do not modify the default security group. |
| Cleanup procedure | Shared with EXP-VPC-001. |

## EXP-CT-001

| Field | Value |
| --- | --- |
| Experiment ID | EXP-CT-001 |
| Rule ID | CT-001 |
| Resource type | AWS::CloudTrail::Trail |
| Required configuration | The existing account trail configuration, read with an account-complete `DescribeTrails`. No trail is created. The scope mode must be account-complete. A named empty list is not evidence of absence. |
| Independently defined expected outcome | The operator records the trail list outside the scanner. If that complete list is empty, the expected outcome is FAIL with finding class `control_gap`. If the list is not empty, the expected outcome follows the recorded `IsLogging` value for each trail and is not taken from the earlier live file. An empty list does not mean CloudTrail event history is disabled. Event history is not queried. |
| Required AWS permissions | Scanner reads: `cloudtrail:DescribeTrails`, `cloudtrail:GetTrail`, `cloudtrail:GetTrailStatus`. `GetTrailStatus` runs only when a trail exists and its home region is `eu-west-2`. |
| Estimated cost considerations | Describing trail configuration is not the billed trail-delivery or S3 log-storage dimension. Creating a trail would store log objects and is not part of this scenario. |
| Live execution feasible | Yes, as a later approved read of the existing baseline. Not authorised by this task. |
| Synthetic fixtures required | Yes, for a logging trail and a logging-disabled trail: `cloudtrail_compliant` and `cloudtrail_logging_disabled_validation_enabled`. `cloudtrail_absent` is the fixture counterpart of an empty list. |
| Safety precautions | Do not create a trail in order to turn the FAIL into a PASS during the minimal matrix. Do not disable event history. Do not read log objects. |
| Cleanup procedure | No trail is created. No cleanup. |

## EXP-CT-002

| Field | Value |
| --- | --- |
| Experiment ID | EXP-CT-002 |
| Rule ID | CT-002 |
| Resource type | AWS::CloudTrail::Trail |
| Required configuration | The same account-complete trail list as EXP-CT-001. No second trail is created. |
| Independently defined expected outcome | If the independently recorded complete list is empty, the expected outcome is FAIL with finding class `control_gap`, because no trail is both multi-region and logging. That FAIL is the same underlying absence as EXP-CT-001. It is not a second broken trail. If a trail exists, the expected outcome is PASS only when the recorded trail has both `IsMultiRegionTrail` true and `IsLogging` true. |
| Required AWS permissions | Same CloudTrail reads as EXP-CT-001. |
| Estimated cost considerations | No additional resource. A multi-region trail is not created, so no additional log storage is introduced. |
| Live execution feasible | Yes, as part of the same later read as EXP-CT-001. Not authorised by this task. |
| Synthetic fixtures required | Yes. `cloudtrail_single_region` is the case of a logging trail that still fails CT-002, which an empty account cannot represent. `cloudtrail_compliant` is the multi-region logging pass. |
| Safety precautions | Do not create a trail. Do not describe the shared absence as two independent defects. Do not query or disable event history. |
| Cleanup procedure | No trail is created. No cleanup. |

## EXP-CT-003

| Field | Value |
| --- | --- |
| Experiment ID | EXP-CT-003 |
| Rule ID | CT-003 |
| Resource type | AWS::CloudTrail::Trail |
| Required configuration | The same account-complete trail list. Log-file validation is not changed because no trail is created. |
| Independently defined expected outcome | If the independently recorded complete list is empty, the expected outcome is `NOT_APPLICABLE`. Validation applies to a trail. Absence stays with CT-001. If a trail is present, the expected outcome is PASS when the recorded `LogFileValidationEnabled` is true and FAIL when it is false. |
| Required AWS permissions | `cloudtrail:DescribeTrails` and `cloudtrail:GetTrail`. |
| Estimated cost considerations | No trail and no digest files are created. |
| Live execution feasible | Yes, as part of the same later read as EXP-CT-001. Not authorised by this task. |
| Synthetic fixtures required | Yes, for validation on an existing trail: `cloudtrail_validation_disabled` and the validation-enabled trails in `cloudtrail_compliant` and `cloudtrail_logging_disabled_validation_enabled`. |
| Safety precautions | Do not create a trail, a log bucket, or digest files for this cell. |
| Cleanup procedure | No trail is created. No cleanup. |

## Later approval, if a scenario is run

A live read still needs all of the following at the time of the run:

1. A new operator decision. Restoring `operator_approved` on `proposed_live_scope.json` does not approve this matrix.
2. Temporary credentials for `dissertation-scanner`, not a long-lived access key, and not root.
3. Region `eu-west-2`.
4. The benchmark confirmation phrase, which is separate from the validation confirmation phrase.
5. Resource names written into `timing_benchmark_scope.json` only after the operator has created the empty private bucket or the isolated security group.
6. The repetition count set explicitly, from 1 to 20.

The benchmark script refuses to run until those gates are present. It was not executed against AWS in this task.

## Cells the minimal matrix deliberately does not open

- A console password without MFA, an old access key, or an administrator policy on a live user.
- A public bucket, a public ACL, or a disabled Block Public Access setting.
- An EC2 instance, a public address, or an unencrypted volume.
- SSH, RDP, or all-port ingress from `0.0.0.0/0` or `::/0` on any live security group.
- A new CloudTrail trail or a change to event history.
- Any change to the default security group, a Bedrock user, or the scanner identity.
