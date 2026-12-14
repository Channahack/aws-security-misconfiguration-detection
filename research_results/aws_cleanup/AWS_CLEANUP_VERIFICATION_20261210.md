# AWS cleanup verification, 10 December 2026

This note records the operator's cleanup statement and the console screenshots that were available on the same date. It does not report a new AWS API query. No account-wide absence of resources is claimed, and displayed service charges of USD 0.00 are not treated as zero gross AWS usage.

The operator's screenshot folder was left unchanged. Copies used for this record are under `original_screenshots/`. Supervisor-facing copies are under `redacted_screenshots/`. The account menu, security-group and VPC identifiers, and credit identifiers are covered in the redacted copies. Two earlier IAM credential captures, taken at 05:56 and 05:58, show an access key and an account identifier. Those files were not copied into this project. They remain only in the operator's screenshot folder.

## Screenshot-supported observations

| Capture | What the image shows | What it does not show |
| --- | --- | --- |
| Billing dashboard, 07:43 | Page refresh Thursday 10 December 2026, 7:43:02 AM GMT. Current month-to-date balance USD 0.00. Current month forecast USD 0.30. Eight active services, one active account, four active regions. Highest named service: Simple Storage Service, month-to-date balance USD 0.00. | A final invoice. Proof that gross usage was zero. The forecast is not zero. |
| Credits, 07:43 | Total available credit USD 140.00. Total amount used USD 0.00. Total estimated amount remaining USD 139.58. Total estimated amount used USD 0.42. The page states that estimated amounts update about every 24 hours and that totals update when the monthly invoice is finalised. Three active credits are listed. | The later 07:58 estimate. A settled invoice. |
| Budget, 07:44 and 07:58 | One budget named Desertation, amount USD 1.00, health status Healthy, amount used USD 0.00, forecast USD 0.00. | A correction of the budget name spelling. |
| Charges by service, 07:58 | Eight active services. Total pre-tax service charges USD 0.00. Named lines, each USD 0.00: Simple Storage Service, Data Transfer, Glue, Key Management Service, Simple Notification Service, Simple Queue Service, Elastic Compute Cloud, and total tax USD 0.00. The page states that estimated charges can differ from the invoice and that usage after the statement date is not included. | Zero gross usage. An explanation of why Glue, Key Management Service, notification and queue lines are present. |
| Credits, 07:58 | Total available credit USD 140.00. Total amount used USD 0.00. Total estimated amount remaining USD 139.39. Total estimated amount used USD 0.61. The same 24-hour estimate notice is visible. The free-tier credit line shows an estimated used amount of USD 0.61. | A settled credit balance. The 07:43 estimate of USD 0.42 is a different capture, not an error in this one. |
| EC2 instances, 07:46 | The instances table says there are no instances in this region. The region name is not printed in the captured page. | The termination action, the instance identifier, or an account-wide instance inventory. |
| EBS volumes, 07:47 | The volumes table says there are no volumes in this region. The snapshot summary says 0 volumes backed up in the last 24 hours out of 0 volumes. | A snapshots inventory, or proof that a named volume was deleted. |
| Elastic IP addresses, 07:47 | No Elastic IP addresses in this region. | Other regions. |
| NAT gateways, 07:47 | No NAT gateways found. The region label is not printed on the captured page. | Other regions. |
| Load balancers, 07:47 | No load balancers in eu-west-2. | Other regions. |
| S3 buckets, 07:48 | One general-purpose bucket, `dissertation-security-lab-20261207`, in Europe (London), created 7 December 2026, 00:25:53 UTC. | Deletion. The bucket is still listed. |
| S3 objects, 07:49 | That bucket shows Objects (0) with Show versions turned on, and the text that there are no objects. | A completed bucket deletion. |
| S3 properties, 07:50 | Bucket versioning Enabled. MFA delete Disabled. The bucket is still present. | A post-deletion bucket list. |
| Security groups, 07:48 | Two groups in the viewed VPC: the dedicated group `dissertation-vpc-security-lab` and the group `default`. | Deletion of the dedicated group. Both groups are still listed. |

## Operator-confirmed actions

The operator stated that the following actions were completed on 10 December 2026. They are recorded as operator statements. Where a screenshot disagrees, or where no screenshot exists, the statement is not upgraded to screenshot evidence.

- EC2 instance terminated. The 07:46 instances page is consistent with an empty regional list. It does not show the termination action, and it does not name the region.
- EBS volume deleted. The 07:47 volumes page is consistent with an empty regional list. It does not show the delete action.
- No Elastic IP addresses. Supported for the region on the 07:47 page, not as an account-wide statement.
- No NAT gateways. Supported for the page that was captured, which does not print a region name.
- No load balancers. Supported for eu-west-2 only.
- S3 research bucket deleted after confirming zero objects and enabled versioning. The 07:48 to 07:50 captures support the empty object list, Show versions, and versioning Enabled. They still show the bucket. No later screenshot of an empty bucket list was available, so deletion itself remains an operator statement.
- Dedicated dissertation security group deleted, with the default security group and VPC retained. The 07:48 capture shows both the dedicated group and the default group. No later screenshot shows the dedicated group gone. Retention of the default group is consistent with that capture. Deletion of the dedicated group remains an operator statement.
- No owned EBS snapshots. Not shown as a snapshots inventory. The volume page only reports that 0 of 0 volumes were backed up in the last 24 hours.
- No VPC endpoints. No screenshot of the endpoints page was available.
- No CloudTrail trails. No cleanup-time CloudTrail screenshot was available. An earlier London console capture from the controlled experiment shows no trails on that regional page. That image is regional experiment evidence, not an account-wide cleanup inventory, and it is not repeated here as a new observation.
- Dissertation scanner access key deactivated. The 05:56 and 05:58 credential pages show the scanner key status as Active. No later screenshot shows Inactive. Deactivation remains an operator statement. The key identifier is not copied into this record.
- Temporary PowerShell credentials cleared. No screenshot or shell transcript of that action was available.

## Billing, delays and missing evidence

The figures requested for the final note match the 07:58 captures, not the 07:43 credit capture:

- Displayed pre-tax service charges at 07:58: USD 0.00.
- Total available credits: USD 140.00.
- Estimated credits consumed at 07:58: USD 0.61.
- Estimated remaining credits at 07:58: USD 139.39.
- Budget: USD 1.00, status Healthy, amount used USD 0.00.

Fifteen minutes earlier, the credits page showed an estimated used amount of USD 0.42 and an estimated remainder of USD 139.58, while the amount used, as distinct from the estimate, was USD 0.00 in both captures. The billing dashboard at 07:43 also showed a current-month forecast of USD 0.30 and eight active services across four regions. The charges page warns that estimates can change and that later usage is absent. Those notices are the billing delay. This record does not treat USD 0.00 on the charges page as proof that AWS recorded no usage.

Missing from the screenshot set: a post-deletion S3 bucket list, a post-deletion security-group list, an EBS snapshots inventory, a VPC endpoints page, a cleanup-time CloudTrail inventory, an access-key page showing Inactive, and a record of the PowerShell credential cleanup. Regions are unlabelled on the instances, volumes, Elastic IP, and NAT captures, so those empty tables are regional page results rather than an account-wide sweep.
