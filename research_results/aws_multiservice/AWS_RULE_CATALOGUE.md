# AWS rule catalogue

These 15 checks are a separate research component from the completed IAM machine-learning study.
They do not retrain models and they do not use the notebook risk engine.
A public IP address, disabled or suspended versioning, and unrestricted outbound traffic are not classified as exploitable vulnerabilities.
IAM-002 is an explicit permission indicator, not an effective-permission analysis.
A missing CloudTrail trail is not described as missing CloudTrail event history.
Since 5 January 2023, a bucket with no stored encryption configuration is treated as SSE-S3 for new uploads.

## IAM-001 — Console-enabled IAM user without MFA

- Service: IAM
- Resource type: AWS::IAM::User
- Default finding class: misconfiguration

### Security rationale

An IAM user with a console password and no MFA device can be used with a single factor. The check is limited to console access. It does not decide whether access keys are protected by an MFA condition.

### Applicability

Applies to an authorised IAM user whose login profile was collected. A user with no console password is out of scope for this rule.

### Required AWS API permissions

- `iam:GetUser`
- `iam:GetLoginProfile`
- `iam:ListMFADevices`

### Detection logic

Console access is decided by iam:GetLoginProfile, not by GetUser.PasswordLastUsed. A console password that has never been used has no PasswordLastUsed value, so that timestamp cannot prove or exclude a login profile. FAIL when console access is present and the MFA device list is empty. PASS when console access is present and at least one MFA device is listed. NOT_APPLICABLE when GetLoginProfile reports that no login profile exists. ERROR when the login-profile or MFA call fails for any reason other than NoSuchEntity. UNKNOWN when either value was not collected.

### Expected compliant configuration

The user has a console password and at least one MFA device.

### Expected non-compliant configuration

The user has a console password and the MFA device list is empty.

### Limitations

iam:GetLoginProfile is required. NoSuchEntity is the only login-profile response treated as no console access. AccessDenied or any other GetLoginProfile error is ERROR, not a silent NOT_APPLICABLE. Access keys are not covered here; key age is IAM-003. Hardware versus virtual MFA is not distinguished. An MFA condition inside a policy is not read by this rule.

### Remediation

Enable an MFA device for the console user and require MFA before privileged console actions. Prefer a role with temporary credentials where a long-lived IAM user is not required.

### Potential security impact

A stolen or guessed console password can be used without a second factor. The check does not show which permissions that user holds.

## IAM-002 — Explicit broad administrative permission indicator

- Service: IAM
- Resource type: AWS::IAM::User
- Default finding class: permission_indicator

### Security rationale

AdministratorAccess, Allow on action * and resource *, or Allow on iam:* and resource * are explicit indicators of broad administrative permission. This is not an effective-permission analysis.

### Applicability

Applies to attached and inline policies on the authorised user and on groups collected for that user. It does not apply to users whose policy documents could not be read, unless a policy name or ARN is already AdministratorAccess.

### Required AWS API permissions

- `iam:ListAttachedUserPolicies`
- `iam:ListUserPolicies`
- `iam:GetUserPolicy`
- `iam:ListGroupsForUser`
- `iam:ListAttachedGroupPolicies`
- `iam:ListGroupPolicies`
- `iam:GetGroupPolicy`
- `iam:GetPolicy`
- `iam:GetPolicyVersion`

### Detection logic

FAIL when a collected policy is named AdministratorAccess, its ARN ends with /AdministratorAccess, or an Allow statement sets Action * or iam:* together with Resource *. Deny statements are ignored. NotAction is ignored. PASS only when every collected policy was interpretable and none of those indicators was present. ERROR when a required policy read fails and no indicator was already confirmed. UNKNOWN when a document cannot be interpreted and no indicator was confirmed.

### Expected compliant configuration

Collected user and group policies contain no AdministratorAccess attachment and no Allow of Action * or iam:* on Resource *.

### Expected non-compliant configuration

AdministratorAccess is attached, or an Allow statement grants Action * or iam:* on Resource *.

### Limitations

This is not an effective-permission analysis. IAM Access Analyzer and the policy simulator were not used. Permission boundaries, service-control policies, session policies and conditions are not evaluated. A restrictive condition on an Allow * statement is still reported as an indicator. Service wildcards other than iam:* , such as s3:*, are outside this rule. NotAction allows are outside this rule.

### Remediation

Remove AdministratorAccess from routine users. Replace Action * and iam:* on Resource * with the API calls and resource ARNs the identity needs. Confirm the result with a policy simulator before treating the identity as least privilege; this check cannot do that.

### Potential security impact

The collected documents contain an explicit broad-admin indicator. Effective access may be narrower or wider once boundaries, denies and organisational policies are included.

## IAM-003 — Active access key older than the configured age threshold

- Service: IAM
- Resource type: AWS::IAM::AccessKey
- Default finding class: misconfiguration

### Security rationale

Long-lived active access keys are harder to rotate and remain useful after a laptop or pipeline is lost. The default threshold is 90 days and is configurable. A key is non-compliant only when its age is strictly greater than the threshold.

### Applicability

Applies to access keys on an authorised IAM user whose key metadata was collected. Inactive keys are not failed by this rule. Users with no keys are not applicable.

### Required AWS API permissions

- `iam:ListAccessKeys`

### Detection logic

Age is (as_of - CreateDate) in days, using exact seconds divided by 86400. FAIL when Status is Active and age is greater than access_key_max_age_days. PASS when Status is Active and age is less than or equal to the threshold, including exactly 90 days at the default. NOT_APPLICABLE when Status is Inactive, or when the user has no keys. UNKNOWN when CreateDate or status is missing. ERROR when the list call fails.

### Expected compliant configuration

Each active access key is younger than or exactly at the configured age threshold.

### Expected non-compliant configuration

An access key is Active and older than the configured threshold.

### Limitations

Last-used time is recorded when present but it does not change the age decision. The check does not see whether the key is unused, scoped by a condition, or stored in a secret manager. Inactive keys are not described as compliant active keys; they are out of scope.

### Remediation

Deactivate and delete active keys older than the threshold after a replacement key or a role is in use. Prefer IAM roles for workloads so that long-lived keys are unnecessary.

### Potential security impact

An active key older than the threshold remains a durable credential. Age alone does not show that the key has been disclosed.

## S3-001 — Public access configuration and exposure indicators

- Service: S3
- Resource type: AWS::S3::Bucket
- Default finding class: misconfiguration

### Security rationale

A bucket policy or ACL that grants AllUsers or AuthenticatedUsers exposes object access beyond the account. Block Public Access reduces that exposure, but a public policy that remains in place is still a weakened configuration when the block is the only thing stopping it.

### Applicability

Applies to an authorised bucket whose public-access block, policy status and ACL were collected, or to a bucket where a public grant is already confirmed.

### Required AWS API permissions

- `s3:GetBucketPublicAccessBlock`
- `s3:GetAccountPublicAccessBlock`
- `s3:GetBucketPolicyStatus`
- `s3:GetBucketAcl`
- `s3:GetBucketPolicy`
- `s3:GetBucketLocation`

### Detection logic

Effective public exposure (public_bucket, misconfiguration) requires a public policy or a public ACL and a confirmed open path: the matching bucket Block Public Access settings are off and the account Block Public Access settings are known and do not block that path. FAIL as a control gap with public_policy_latent or public_acl_latent when the grant exists but the bucket block or the account block covers it. FAIL as a control gap with exposure bucket_configuration_weakness when a public grant exists but the account block was not collected or the bucket block could not be read, so effective exposure is not claimed. FAIL as a control gap with exposure not_confirmed when no public grant was seen and any of the four bucket-level settings is off or the bucket configuration is absent. PASS when all four bucket settings are true, the policy is not public, and the ACL has no AllUsers or AuthenticatedUsers grant. Account Block Public Access may be unknown on that pass. ERROR or UNKNOWN when public-access evidence is missing and no public grant was confirmed.

### Expected compliant configuration

All four bucket Block Public Access settings are true, GetBucketPolicyStatus is not public, and the ACL does not grant AllUsers or AuthenticatedUsers.

### Expected non-compliant configuration

A public policy or public ACL is effective because neither the bucket block nor a known account block covers it, or the grant exists but effective exposure cannot be confirmed, or bucket-level Block Public Access is incomplete.

### Limitations

Account Block Public Access is used only when the section carries account_public_access_block from an S3 Control get_public_access_block call for a caller-supplied account id. The IAM action is s3:GetAccountPublicAccessBlock. If that value is missing or the call failed, a public policy or ACL is a bucket-configuration weakness, not confirmed internet exposure. Object ACLs and object bodies were not read. A public grant is not proof that a specific object is sensitive. GetBucketPolicyStatus can report a public policy even when Block Public Access later denies anonymous requests; that result stays latent when a block covers it.

### Remediation

Enable all four bucket Block Public Access settings unless a reviewed public website requires otherwise. Remove Principal * and AllUsers or AuthenticatedUsers grants. Keep a public website in a separate reviewed bucket.

### Potential security impact

A public_bucket result is the only S3-001 outcome scored as confirmed internet exposure. A latent grant is scored separately because bucket or account Block Public Access covers it. bucket_configuration_weakness means a public grant was seen but effective exposure was not confirmed. An incomplete block without a public grant is a control gap, not confirmed exposure.

## S3-002 — Default encryption configuration

- Service: S3
- Resource type: AWS::S3::Bucket
- Default finding class: control_gap

### Security rationale

Encryption at rest reduces the impact of a copied disk or a misplaced snapshot. Since 5 January 2023 Amazon S3 applies SSE-S3 (AES256) to new uploads when a bucket has no stored encryption configuration. That default is treated as encryption, not as a missing control.

### Applicability

Applies to an authorised bucket whose encryption configuration was collected or was confirmed absent. Optional KMS and bucket-policy enforcement apply only when the evaluation config turns them on.

### Required AWS API permissions

- `s3:GetEncryptionConfiguration`
- `s3:GetBucketPolicy`
- `s3:GetBucketLocation`

### Detection logic

PASS when the algorithm is AES256, aws:kms or aws:kms:dsse. PASS when the configuration is absent, because SSE-S3 applies to new uploads, unless s3_require_kms or s3_require_encryption_policy is set. FAIL when an explicit algorithm is outside that set. FAIL as a control gap when an optional KMS or encryption-policy requirement is enabled and not met. ERROR when GetEncryptionConfiguration fails. UNKNOWN when encryption was not collected. Object contents are not listed or read, so existing unencrypted objects are not proven.

### Expected compliant configuration

The bucket uses AES256, aws:kms or aws:kms:dsse, or it has no stored encryption configuration and therefore uses the SSE-S3 default for new uploads.

### Expected non-compliant configuration

The stored algorithm is not one of the SSE algorithms above, or an explicitly enabled KMS or policy requirement is not met.

### Limitations

The January 2023 default does not prove that objects uploaded earlier are encrypted. A customer-managed KMS key is not required unless s3_require_kms is set. The optional policy check only looks for a Deny that mentions s3:x-amz-server-side-encryption. It is not a full policy simulation.

### Remediation

Keep the SSE-S3 default or set SSE-KMS where key control is required. Do not treat a missing bucket encryption element, by itself, as disabled encryption. Add a Deny for unencrypted uploads only when the research configuration asks for that extra policy.

### Potential security impact

New uploads are encrypted under the default or the stored configuration when this rule passes. A pass does not inventory older objects and does not read them.

## S3-003 — Bucket versioning disabled or suspended

- Service: S3
- Resource type: AWS::S3::Bucket
- Default finding class: control_gap

### Security rationale

Versioning keeps prior object versions so that an overwrite or deletion can be recovered. Disabled or suspended versioning is a recovery gap. It is not an exploitable vulnerability by itself.

### Applicability

Applies to an authorised bucket whose versioning status was collected.

### Required AWS API permissions

- `s3:GetBucketVersioning`
- `s3:GetBucketLocation`

### Detection logic

PASS when status is Enabled. FAIL as a control gap when status is Disabled or Suspended. Disabled includes a bucket whose GetBucketVersioning response has no status, which AWS uses for versioning that was never enabled. ERROR when the call fails. UNKNOWN when versioning was not collected.

### Expected compliant configuration

Versioning status is Enabled.

### Expected non-compliant configuration

Versioning status is Disabled or Suspended.

### Limitations

Disabled versioning is not an exploitable vulnerability. The check does not read object versions, replication, or MFA Delete. A bucket can be private and encrypted and still fail this recovery control.

### Remediation

Enable versioning when the bucket must survive overwrite or deletion. Combine it with a lifecycle rule so retained versions have a cost bound. Do not describe a versioning failure as proof that the bucket is publicly exploitable.

### Potential security impact

Overwrite and deletion are harder to reverse when versioning is off. This does not by itself expose the bucket to the internet.

## EC2-001 — IMDSv2 not enforced

- Service: EC2
- Resource type: AWS::EC2::Instance
- Default finding class: misconfiguration

### Security rationale

Instance metadata contains temporary credentials for the instance role. When HttpTokens is optional, IMDSv1 can still answer those requests. Requiring tokens, or disabling the metadata endpoint, closes that path.

### Applicability

Applies to an authorised instance whose metadata options were collected.

### Required AWS API permissions

- `ec2:DescribeInstances`

### Detection logic

PASS when HttpEndpoint is disabled, or when HttpTokens is required. FAIL when the endpoint is enabled and HttpTokens is optional. UNKNOWN when metadata options were not collected. ERROR when the instance description fails. HttpPutResponseHopLimit is recorded and is not a failure by itself.

### Expected compliant configuration

Metadata HttpTokens is required, or the metadata endpoint is disabled.

### Expected non-compliant configuration

The metadata endpoint is enabled and HttpTokens is optional.

### Limitations

Hop limit is not scored. A hop limit above 1 can weaken IMDSv2 inside a container or NAT path and is only noted. The check does not prove that an instance role exists or that metadata is reachable from an application.

### Remediation

Set the instance metadata options to HttpTokens required and keep the hop limit at 1 unless a reviewed workload needs more. Disable the metadata endpoint when the instance does not need it.

### Potential security impact

If a process on the instance can be induced to read metadata, IMDSv1 makes that read easier. This does not by itself show internet exposure.

## EC2-002 — Unencrypted EBS volume

- Service: EC2
- Resource type: AWS::EC2::Volume
- Default finding class: misconfiguration

### Security rationale

An unencrypted EBS volume stores data at rest without volume encryption. Snapshots of that volume inherit the same gap unless a separate copy encrypts them.

### Applicability

Applies to EBS volumes collected for an authorised instance. An instance with no EBS volumes is not applicable. Instance-store disks are not assessed.

### Required AWS API permissions

- `ec2:DescribeInstances`
- `ec2:DescribeVolumes`

### Detection logic

PASS when Encrypted is true. FAIL when Encrypted is false. UNKNOWN when the volume was seen but encryption was not returned. NOT_APPLICABLE when the instance has no collected EBS volumes. Encryption reported on the instance block-device mapping is not trusted; DescribeVolumes is the source.

### Expected compliant configuration

Each collected EBS volume has Encrypted true.

### Expected non-compliant configuration

A collected EBS volume has Encrypted false.

### Limitations

Instance store is out of scope. The check does not read volume contents and does not show which KMS key is used beyond the API field when it is present. A volume that was not returned by DescribeVolumes stays UNKNOWN rather than passing.

### Remediation

Create an encrypted volume or encrypted snapshot copy and move the workload onto it. New volumes can use the account EBS encryption default.

### Potential security impact

A snapshot or a stolen disk image of an unencrypted volume can be read without the volume key.

## EC2-003 — Public IP address as a contextual exposure indicator

- Service: EC2
- Resource type: AWS::EC2::Instance
- Default finding class: contextual_indicator

### Security rationale

A public IPv4 address or a global IPv6 address means the instance has an internet-routable address in the collected configuration. That is a contextual exposure indicator, not an exploitable vulnerability by itself.

### Applicability

Applies to an authorised instance whose network addresses were collected.

### Required AWS API permissions

- `ec2:DescribeInstances`

### Detection logic

FAIL as a contextual indicator when PublicIpAddress is present or a collected IPv6 address is not link-local and not unique-local. PASS when no such address is present. The pass means the address was not in the description. It does not mean the instance is unreachable through a load balancer, VPN or later address change. Unique-local addresses starting with fc or fd, and link-local fe80, are not treated as public.

### Expected compliant configuration

The instance description has no public IPv4 address and no global IPv6 address.

### Expected non-compliant configuration

The description includes a public IPv4 address or a global IPv6 address. The word non-compliant here means the indicator is present, not that an exploit was shown.

### Limitations

A public IP is not an exploitable vulnerability. Security-group filtering, NACLs and host firewalls are not combined into an attack path. Unique-local IPv6 detection is a prefix heuristic. No reachability probe is performed.

### Remediation

Remove the public address when inbound administration should arrive through a private path or a managed endpoint. Keep the address only when a reviewed listener needs it, and pair it with the security-group checks.

### Potential security impact

This is a contextual exposure indicator, not an exploitable vulnerability by itself. Impact depends on listeners and security groups, which this rule does not judge.

## VPC-001 — Unrestricted inbound SSH

- Service: VPC
- Resource type: AWS::EC2::SecurityGroup
- Default finding class: misconfiguration

### Security rationale

Inbound TCP 22 from 0.0.0.0/0 or ::/0 allows SSH attempts from any internet address that can reach the instance. Protocol -1 from a world CIDR includes SSH as well.

### Applicability

Applies to inbound rules on an authorised security group. UDP 22 is not treated as SSH.

### Required AWS API permissions

- `ec2:DescribeSecurityGroups`
- `ec2:DescribeVpcs`

### Detection logic

FAIL when an interpretable inbound rule uses TCP, protocol 6, or protocol -1, includes port 22, and lists 0.0.0.0/0 or ::/0. PASS when no inbound rule matches and no rule on port 22 is uninterpretable. UNKNOWN when a prefix list or an unreadable rule could still be SSH from the internet and no definite match exists. A wide range such as 0-65535 also matches because it includes port 22.

### Expected compliant configuration

No inbound rule allows TCP 22, or all protocols, from 0.0.0.0/0 or ::/0.

### Expected non-compliant configuration

An inbound rule allows TCP 22 or all protocols from 0.0.0.0/0 or ::/0.

### Limitations

Unrestricted outbound traffic is not classified as a vulnerability by these rules. Prefix lists are not expanded, so a prefix-list source on a sensitive port stays UNKNOWN. CIDRs other than the exact world routes 0.0.0.0/0 and ::/0 are not treated as internet-wide, including pairs of ranges that together cover all addresses. Security-group references and RFC 1918 ranges are not internet exposure.

### Remediation

Limit SSH to a bastion, an identity-aware proxy, or a named management prefix. Remove 0.0.0.0/0 and ::/0 from port 22.

### Potential security impact

Internet hosts can attempt SSH authentication against instances that use this security group.

## VPC-002 — Unrestricted inbound RDP

- Service: VPC
- Resource type: AWS::EC2::SecurityGroup
- Default finding class: misconfiguration

### Security rationale

Inbound TCP 3389 from 0.0.0.0/0 or ::/0 allows RDP attempts from any internet address that can reach the instance.

### Applicability

Applies to inbound rules on an authorised security group. UDP 3389 is not treated as RDP.

### Required AWS API permissions

- `ec2:DescribeSecurityGroups`
- `ec2:DescribeVpcs`

### Detection logic

FAIL when an interpretable inbound rule uses TCP, protocol 6, or protocol -1, includes port 3389, and lists 0.0.0.0/0 or ::/0. PASS and UNKNOWN follow the same evidence rule as VPC-001.

### Expected compliant configuration

No inbound rule allows TCP 3389, or all protocols, from 0.0.0.0/0 or ::/0.

### Expected non-compliant configuration

An inbound rule allows TCP 3389 or all protocols from 0.0.0.0/0 or ::/0.

### Limitations

Unrestricted outbound traffic is not classified as a vulnerability by these rules. Prefix lists are not expanded, so a prefix-list source on a sensitive port stays UNKNOWN. CIDRs other than the exact world routes 0.0.0.0/0 and ::/0 are not treated as internet-wide, including pairs of ranges that together cover all addresses. Security-group references and RFC 1918 ranges are not internet exposure.

### Remediation

Limit RDP to a private management path. Remove 0.0.0.0/0 and ::/0 from port 3389.

### Potential security impact

Internet hosts can attempt RDP authentication against instances that use this security group.

## VPC-003 — Unrestricted inbound traffic across all ports

- Service: VPC
- Resource type: AWS::EC2::SecurityGroup
- Default finding class: misconfiguration

### Security rationale

An inbound rule for every protocol, or for TCP or UDP ports 0 through 65535, from a world CIDR removes port filtering at the security group.

### Applicability

Applies to inbound rules on an authorised security group. A range that merely includes SSH and RDP, such as 22-3389, is not all ports.

### Required AWS API permissions

- `ec2:DescribeSecurityGroups`
- `ec2:DescribeVpcs`

### Detection logic

FAIL when an inbound rule has protocol -1, or TCP/UDP ports 0-65535, and a world CIDR. PASS when no such rule exists and nothing on an all-port shape is uninterpretable. UNKNOWN when a prefix list is attached to an all-protocol or all-port rule without a world CIDR. Port 80 alone does not match.

### Expected compliant configuration

No inbound world rule uses protocol -1 or ports 0-65535.

### Expected non-compliant configuration

An inbound world rule uses protocol -1 or TCP/UDP 0-65535.

### Limitations

Unrestricted outbound traffic is not classified as a vulnerability by these rules. Prefix lists are not expanded, so a prefix-list source on a sensitive port stays UNKNOWN. CIDRs other than the exact world routes 0.0.0.0/0 and ::/0 are not treated as internet-wide, including pairs of ranges that together cover all addresses. Security-group references and RFC 1918 ranges are not internet exposure. Partial ranges such as 1-65535 or 0-65534 are not classified as all ports.

### Remediation

Replace all-protocol and all-port world rules with the specific ports the workload serves.

### Potential security impact

Any listener on an instance using this group can receive internet traffic, subject to host and network firewalls that this rule does not see.

## CT-001 — Required trail absent or logging disabled

- Service: CloudTrail
- Resource type: AWS::CloudTrail::Trail
- Default finding class: control_gap

### Security rationale

A trail that is logging gives a durable copy of API activity. With no trail, or with logging turned off, that copy is not being written. A missing trail is not the same as missing CloudTrail event history. The CloudTrail console can still show recent management events when no trail is delivering logs to a bucket.

### Applicability

Absence is assessed only when the trail list is account-complete. A named subset that contains no trails is UNKNOWN, because other trails may exist outside the subset. Logging status is assessed per collected trail.

### Required AWS API permissions

- `cloudtrail:ListTrails`
- `cloudtrail:DescribeTrails`
- `cloudtrail:GetTrail`
- `cloudtrail:GetTrailStatus`

### Detection logic

When the account list is complete and empty, FAIL once for the account. When a trail has IsLogging false, FAIL for that trail. PASS for a trail whose status was read and IsLogging is true. ERROR when the status call fails. UNKNOWN when the list is partial or logging was not returned. Do not describe the account as having no event history.

### Expected compliant configuration

At least the assessed trail exists and GetTrailStatus reports IsLogging true.

### Expected non-compliant configuration

An account-complete list contains no trails, or a trail reports IsLogging false.

### Limitations

A missing trail is not the same as missing CloudTrail event history. The CloudTrail console can still show recent management events when no trail is delivering logs to a bucket. Log file contents and S3 object ACLs were not read. Organisation trails are recorded and not required.

### Remediation

Create a multi-region trail in a reviewed log bucket, or re-enable logging on the existing trail. Do not disable event history while investigating a missing trail; they are different controls.

### Potential security impact

Without a logging trail, an investigator may have only the retained event-history window. This finding does not say that event history is empty.

## CT-002 — Required multi-region trail coverage absent

- Service: CloudTrail
- Resource type: AWS::CloudTrail::Trail
- Default finding class: control_gap

### Security rationale

A single-region trail does not record management events from the other enabled regions. IsMultiRegionTrail marks the configuration AWS uses for that coverage. Coverage is counted only when that trail is also logging.

### Applicability

Assessed once per collection. A FAIL for absence requires an account-complete trail list. A partial name list cannot prove that coverage is absent.

### Required AWS API permissions

- `cloudtrail:ListTrails`
- `cloudtrail:DescribeTrails`
- `cloudtrail:GetTrail`
- `cloudtrail:GetTrailStatus`

### Detection logic

PASS when any collected trail has IsMultiRegionTrail true and IsLogging true. FAIL when the account list is complete and no trail meets both conditions, and every status was read. UNKNOWN when a relevant status failed, a field is missing, or the list is not account-complete and no logging multi-region trail was seen. The check trusts IsMultiRegionTrail. It does not query every region.

### Expected compliant configuration

One trail is multi-region and logging.

### Expected non-compliant configuration

The complete trail list has no multi-region trail that is logging.

### Limitations

IsMultiRegionTrail is not verified by calling each region. IncludeGlobalServiceEvents is recorded and is not a separate failure. A single-region logging trail still passes CT-001 and fails CT-002.

### Remediation

Enable multi-region logging on a trail that is already logging, or create one trail that is both multi-region and logging.

### Potential security impact

API calls in regions outside a single-region trail are missing from that trail. Event history in those regions is a separate control.

## CT-003 — Log file validation disabled

- Service: CloudTrail
- Resource type: AWS::CloudTrail::Trail
- Default finding class: control_gap

### Security rationale

Log file validation stores digest files so a later reader can detect modification or deletion of delivered logs. The setting is about integrity of delivered files, not about whether logging is on.

### Applicability

Applies to each collected trail. When the account list is complete and there are no trails, the rule is not applicable because there is no trail on which to enable validation. Absence is CT-001.

### Required AWS API permissions

- `cloudtrail:ListTrails`
- `cloudtrail:DescribeTrails`
- `cloudtrail:GetTrail`

### Detection logic

PASS when LogFileValidationEnabled is true. FAIL when it is false. UNKNOWN when the field was not returned. NOT_APPLICABLE when a complete list contains no trails. A trail can fail CT-001 and still pass CT-003 when validation is enabled while logging is off.

### Expected compliant configuration

LogFileValidationEnabled is true on the assessed trail.

### Expected non-compliant configuration

LogFileValidationEnabled is false on the assessed trail.

### Limitations

The check does not download digest files or recompute hashes. Validation enabled with logging disabled does not make the trail a useful evidence store; CT-001 covers logging.

### Remediation

Enable log file validation on each trail that delivers evidence, and keep the digest files with the logs.

### Potential security impact

Without validation, deletion or edits of delivered log files are harder to detect from the trail configuration alone.
