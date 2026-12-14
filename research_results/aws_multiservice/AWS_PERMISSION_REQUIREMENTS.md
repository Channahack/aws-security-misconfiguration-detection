# AWS permission requirements

The scanner is read-only. This phase did not read or change the deployed `DissertationSecurityReadOnly` policy.
The actions below are the ones the new collector and the STS identity check are written to call.
If the deployed policy does not grant one of them, the corresponding check returns ERROR or UNKNOWN. It does not return PASS.

Authentication uses the standard Boto3 credential provider chain through `boto3.Session`.
Temporary MFA credentials may arrive from the process environment, or from an explicitly selected profile.
If both `AWS_ACCESS_KEY_ID` and a profile name are set, the scanner refuses to choose.
Root and any principal other than the expected IAM user (default `dissertation-scanner`) are refused.
The expected region is `eu-west-2` unless a test injects a different expectation.
No account id is hard-coded. The library identity check accepts an optional expected account id.
The live validation script requires a 12-digit account id from the operator and refuses a mismatch.
Boto3 is a dependency of this scanner. It is recorded in `requirements-aws-security.txt`.
The protected research `requirements.txt` was not modified.

## Read-only operations the code is allowed to call

- `describe_instances`
- `describe_network_interfaces`
- `describe_security_groups`
- `describe_trails`
- `describe_volumes`
- `describe_vpcs`
- `get_bucket_acl`
- `get_bucket_encryption`
- `get_bucket_location`
- `get_bucket_policy`
- `get_bucket_policy_status`
- `get_bucket_versioning`
- `get_caller_identity`
- `get_group_policy`
- `get_login_profile`
- `get_policy`
- `get_policy_version`
- `get_public_access_block`
- `get_trail`
- `get_trail_status`
- `get_user`
- `get_user_policy`
- `list_access_keys`
- `list_attached_group_policies`
- `list_attached_user_policies`
- `list_group_policies`
- `list_groups_for_user`
- `list_mfa_devices`
- `list_trails`
- `list_user_policies`

## Operations the collector guard rejects

- `authorize_security_group_ingress`
- `create_access_key`
- `create_user`
- `delete_bucket`
- `delete_trail`
- `get_object`
- `get_parameter`
- `get_secret_value`
- `list_buckets`
- `list_objects`
- `list_objects_v2`
- `list_users`
- `put_bucket_policy`
- `put_object`
- `run_instances`
- `select_object_content`
- `stop_logging`
- `terminate_instances`
- `update_trail`

## Service actions by check

IAM checks need `iam:GetUser`, `iam:GetLoginProfile`, `iam:ListMFADevices`, `iam:ListAccessKeys`,
the attached and inline policy reads, and the group policy reads listed on IAM-002.
`iam:GetLoginProfile` is required for IAM-001. `GetUser.PasswordLastUsed` is not a substitute,
because a console password that has never been used has no `PasswordLastUsed` timestamp.
The collector does not call `iam:ListUsers`, so Bedrock or other users outside the named scope are not enumerated.

S3 configuration checks need bucket-level reads: location, public access block, policy status,
bucket policy, bucket ACL, encryption configuration and versioning.
Account-level Block Public Access uses the S3 Control API method `get_public_access_block` with the caller-supplied account id.
The IAM action for that call is `s3:GetAccountPublicAccessBlock`, not an `s3control:` action.
The collector does not call `s3:ListAllMyBuckets`. The live empty-inventory probe is a separate allowlist and returns only a count.
`s3:GetObject`, `s3:ListBucket` and object ACL reads are not used.

EC2 and VPC checks use `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVpcs` and `ec2:DescribeNetworkInterfaces`.
Describe calls are filtered by the authorised ids. The collector does not start or stop instances.
`ec2:DescribeNetworkInterfaces` is allowed only for the filtered isolation check on the named experimental security group.
A denial, an API error, or an incomplete page does not count as proof that the group is isolated.

CloudTrail account inventory uses `cloudtrail:ListTrails` through the eu-west-2 endpoint and follows every pagination token.
Configuration uses `cloudtrail:DescribeTrails`, including shadow trails. `cloudtrail:GetTrail` remains the named-trail path.
`cloudtrail:GetTrailStatus` is used only for a trail homed in an authorised region.
The deployed policy was not changed. If it does not already allow `cloudtrail:ListTrails`, that call returns an error and the account list is not treated as complete.
Account-complete absence detection requires the finished ListTrails inventory. An empty DescribeTrails response is not that inventory.
Log objects in the trail bucket are not read.

STS uses `sts:GetCallerIdentity` only.

No call creates, modifies or deletes a resource, disables a control, or generates a credential.
