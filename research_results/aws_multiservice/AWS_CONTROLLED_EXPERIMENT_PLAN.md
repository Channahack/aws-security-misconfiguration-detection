# Controlled experiment plan

This plan describes a later read-only run. It does not authorise that run. This implementation phase did not call AWS, did not create resources, and did not record live measurements.

A live run needs all of the following before any client is constructed:

1. Explicit operator approval for one named scope.
2. The MFA session for `dissertation-scanner`, or the explicit profile `dissertation-base`, but not both at once.
3. Region `eu-west-2`.
4. A successful STS identity check that returns that user and not root or another principal.
5. Resource names written down before the run. The collector will not discover every user or every bucket by itself.

`open_authorised_session` currently stops before creating a client even if those conditions are typed in. Enabling it is a separate change after approval.

## Runs that do not need an instance, a public workload, or stored sensitive data

These use configuration reads only. They do not start EC2, do not put objects in S3, and do not open a security group.

| Scenario | What is read | What it can show | What it must not be called |
| --- | --- | --- | --- |
| Identity | `sts:GetCallerIdentity` | The session is the scanner user in eu-west-2 | A test of any other principal |
| Named IAM users | Login profile, MFA devices, access-key metadata, attached and inline policies for users named in advance | Console MFA, key age, explicit admin indicators on those users only | An account-wide user census, or a statement about users that were not named |
| Named S3 buckets | Location, Block Public Access, policy status, bucket ACL, encryption configuration, versioning | The 15 S3 checks for those bucket names | A statement that the account has no buckets, and any read of object bodies |
| Named security groups | Inbound rules and VPC id / CIDR | SSH, RDP and all-port world rules on those groups | A finding about outbound rules, which the checks ignore on purpose |
| Account CloudTrail | `DescribeTrails` and `GetTrailStatus` | Whether a logging trail exists, whether one is multi-region, and whether log-file validation is enabled | A claim that CloudTrail event history is empty. Event history is a different control and was not queried |
| Empty authorised lists | No service call for IAM, S3, EC2 or security groups when the name list is omitted | That the scanner refuses to guess | Evidence that the region contains no resources |

The default security group can be read by id if the operator supplies that id. Reading it does not change its rules. A world-inbound rule should not be added to a real group for the sake of a negative test. Negative SSH, RDP, public-ACL and missing-MFA cases are already covered by the synthetic fixtures.

EC2 instance checks are not required for this first live slice. Describing a named instance is a read, but this plan does not ask for an instance to be started. An empty instance-id list does not prove that eu-west-2 has no instances, because the collector does not list the region.

## Runs that should wait

| Idea | Why it waits |
| --- | --- |
| Create an IAM user without MFA, an old key, or an admin policy | That is a write. It also leaves a real identity in the dissertation account. |
| Create an S3 bucket with a public policy or a public ACL | That can expose data if a later step uploads an object. The fixtures already cover the detection logic. |
| Launch an EC2 instance to observe IMDSv1, a public address, or an unencrypted volume | Instance time, EBS storage and public IPv4 addresses can be charged. A public instance is an exposed workload. |
| Open SSH or RDP to `0.0.0.0/0` on a live group | That weakens the account. Do not do it to produce a FAIL row. |
| Deliver CloudTrail logs into a new bucket | The first management trail has an AWS free delivery allowance, but the log objects are stored in S3 and that storage can be billed. Creating the trail is a write. |
| Read object bodies, secrets, or parameter values | Out of scope. The collector allowlist does not include those calls. |

## Charges and free-tier limits

Control-plane reads used here (STS `GetCallerIdentity`, IAM reads, EC2 `Describe*`, S3 bucket-configuration reads, CloudTrail `DescribeTrails` and `GetTrailStatus`) are not the billable part of those services in ordinary use. The billable part is what a later change would create:

- EC2 instance hours. Free tier, where it still applies, is a monthly hour allowance on specific instance families and is not a reason to leave an instance running.
- EBS volume storage, charged by size and time, including after an instance is stopped if the volume remains.
- Public IPv4 addresses. AWS charges for public IPv4 addresses in current commercial regions, including addresses on running instances. A public address is also the exposure EC2-003 only records as context.
- S3 storage and request charges if objects, inventory, or CloudTrail log files are written. Configuration reads of an empty or unused bucket are a different and much smaller question.
- Extra CloudTrail trails, insight events, or data events. Data events are not required for CT-001, CT-002 or CT-003.
- Support-plan upgrades. This work must not move the account onto a paid support plan.

Do not assume the dissertation account still has a promotional free tier. Free tier depends on account age and on the service, and a free-tier allowance does not make a public bucket or an open security group safe.

## How a later run should be reported

Keep the output of any approved read in a new file whose first line says it is a live read-only collection, names the scanner ARN, the region, the resource ids that were authorised, and the UTC time. Do not paste those rows into the IAM evaluation tables. Do not describe a fixture result and a live result as the same evidence. If a call returns `AccessDenied`, record ERROR for that check. Do not fill the gap with a PASS.

Synthetic results from `tests/aws_security/fixtures/` remain the detection-logic evidence for this phase. They are labelled `SYNTHETIC FIXTURES — not live AWS evidence`.
