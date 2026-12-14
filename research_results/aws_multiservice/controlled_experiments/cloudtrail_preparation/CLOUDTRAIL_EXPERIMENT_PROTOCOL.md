# CloudTrail controlled-experiment protocol

The CloudTrail phase uses the existing detector and the existing risk scorer. Expected statuses were assigned from the written rule specifications and the published weight table. They were not taken from a detector run, and a disagreement would stay in the confusion matrix. UNKNOWN, ERROR and NOT_APPLICABLE are excluded with an explicit reason. Live evidence and offline fixture evidence are not pooled, and neither is pooled with IAM, S3, VPC or EC2.

## Evidence classes

Offline fixtures are constructed sections. They do not call AWS. The live case, EXP-CT-LIVE, is a later read-only account list in `eu-west-2` by `dissertation-scanner`. The account list is paginated `ListTrails`. `DescribeTrails` supplies regional configuration, including shadow trails, and is not that list. The read is not authorised by the checked-in scope. Before that read, the operator registers a manual AWS CLI `ListTrails` transcript collected with the same MFA-authenticated `dissertation-scanner` identity. The London console screenshot stays a separate regional record. Expected labels are written from the transcript and the written rules, not from the detector. The CLI transcript and the later Boto3 read share the identity and the API, so the comparison is not fully independent ground-truth validation. The amendment is `CLOUDTRAIL_GROUND_TRUTH_PROTOCOL_AMENDMENT.md`. An empty London console page, or an empty result from an earlier assessment, is not the ground truth for this account.

## Offline cases

| Case | Configuration the specification describes |
| --- | --- |
| EXP-CT-A | No configured trails, account list complete |
| EXP-CT-B | No trails returned, account list incomplete |
| EXP-CT-C | Single-region trail, logging enabled, validation enabled |
| EXP-CT-D | Multi-region trail, logging enabled, validation enabled |
| EXP-CT-E | Logging disabled, validation enabled |
| EXP-CT-F | Logging enabled, validation disabled |
| EXP-CT-G | Logging enabled, validation field missing |
| EXP-CT-H | Two trails, mixed logging states |
| EXP-CT-I | Two trails, mixed validation states |
| EXP-CT-J | Cross-region trail, logging status not read |
| EXP-CT-J2 | Unread cross-region trail beside a local single-region logging trail |
| EXP-CT-K | DescribeTrails AccessDenied |
| EXP-CT-L | GetTrailStatus AccessDenied |
| EXP-CT-M | GetTrailStatus API error |
| EXP-CT-N | Multi-region, logging and validation fields missing |
| EXP-CT-O | Logging disabled, single-region, validation disabled |
| EXP-CT-P | Named scope containing no trails |
| EXP-CT-Q | Trail identity call AccessDenied |
| EXP-CT-R | Collection not authorised |
| EXP-CT-S | Named subset containing one logging multi-region trail |
| EXP-CT-T | Status error outside the API-failure classes |

FAIL is the positive class. A false positive is expected PASS and actual FAIL. A false negative is expected FAIL and actual PASS. Either remains a valid binary assessment. A schema mismatch, or a matching label with a different finding class or score, blocks generation of the timing files. That block is a fixture defect, not a detector error.

## Decision table used to assign expected labels

The table below is the specification. It is not a second detector.

| Evidence | CT-001 | CT-002 | CT-003 |
| --- | --- | --- | --- |
| Complete list, no trails | FAIL | FAIL | NOT_APPLICABLE |
| Incomplete or unauthorised empty scope | UNKNOWN | UNKNOWN | UNKNOWN |
| IsLogging true | PASS for that trail | — | — |
| IsLogging false | FAIL for that trail | — | — |
| Status API failure or identity API failure | ERROR | unresolved | identity failure is ERROR; a collected validation field is still assessed |
| IsLogging missing, or status not an API failure and not a boolean | UNKNOWN | unresolved | — |
| Any trail multi-region and logging | — | PASS | — |
| Complete list, no qualifying trail, nothing unresolved | — | FAIL | — |
| Otherwise for coverage | — | UNKNOWN | — |
| LogFileValidationEnabled true | — | — | PASS |
| LogFileValidationEnabled false | — | — | FAIL |
| Validation field missing | — | — | UNKNOWN |

## Scores

A FAIL uses the unchanged weights. CT-001 is impact 25 plus audit resource 6, score 31, Medium. CT-002 is impact 15 plus 6, score 21, Low. CT-003 is impact 12 plus 6, score 18, Low. The control-gap cap is 49 and does not bind. Other statuses are not scored.

## Local time

The offline timing protocol discards 5 warm-up iterations and records 30 iterations for every fixture. The sample standard deviation uses the n−1 divisor. Those times are local processing times. They are not AWS API collection times.

## What the live read will not do

The live runner defaults to a dry run. A dry run creates no session. A live attempt requires both approval flags, the confirmation phrase, a command-line account id, temporary MFA credentials, the scanner identity, and operator ground truth marked observed. The checked-in files do not meet those conditions. The runner cannot create or modify a trail.
