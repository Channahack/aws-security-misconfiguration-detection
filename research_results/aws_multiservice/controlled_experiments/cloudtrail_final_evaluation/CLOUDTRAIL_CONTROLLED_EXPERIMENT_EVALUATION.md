# Controlled CloudTrail experimental evaluation

EXP-CT-LIVE is one read-only observation of one account in eu-west-2, begun at 2026-12-10T03:48:19Z and finished at 2026-12-10T03:48:20Z. The preserved summary records `valid_for_accuracy` as true, authentication as `dissertation-scanner`, and `account_matched` as true. The account number is not repeated. The home-region restriction recorded on the summary is eu-west-2. The offline results come from 21 constructed fixtures. The two evidence classes are reported separately and are not pooled.

Figure. Corrected collection and evaluation path. The account inventory is a finished ListTrails pagination. DescribeTrails supplies regional configuration. Offline fixtures remain on a separate row and are not pooled with the live observation.

## Registered comparison

The positive class is FAIL, a missing or non-logging control. The manual CLI transcript contained an empty `Trails` array and no `NextToken`. Expected labels were registered from that transcript and the written rules before the Boto3 detector ran. The detector then returned the same three statuses.

| Rule | Registered status | Detector status | Classification | Metrics |
| --- | --- | --- | --- | --- |
| CT-001 | FAIL | FAIL | TP | binary |
| CT-002 | FAIL | FAIL | TP | binary |
| CT-003 | NOT_APPLICABLE | NOT_APPLICABLE | excluded | excluded |

CT-003 has no priority score. Absence of a configured trail is not treated as absence of CloudTrail event history.

## Live classification

Three assessments were produced. Two are binary and one is excluded, so assessment coverage is 0.667 (2/3), reported as 66.67 percent. The binary counts are 2 true positives, 0 true negatives, 0 false positives and 0 false negatives.

| Metric | Value | Status |
| --- | --- | --- |
| Accuracy | 1.000 (2/2) | defined |
| Precision | 1.000 (2/2) | defined |
| Recall | 1.000 (2/2) | defined |
| F1 | 1.000 | defined |
| False-negative rate | 0.000 (0/2) | defined |
| Specificity | undefined | no negative-class denominator |
| False-positive rate | undefined | no negative-class denominator |

Specificity and the false-positive rate need a denominator of true negatives plus false positives. That denominator is zero. The undefined rates are not zero. These figures describe agreement with the registered labels on this account at this time. They do not estimate CloudTrail detection accuracy in general. The CLI transcript and the detector used the same IAM identity and the same `ListTrails` API, so the comparison is not fully independent ground-truth validation.

Figure. Live confusion matrix for EXP-CT-LIVE. Both binary cells that contain a count are true positives. The true-negative cell is empty, so specificity is undefined.

## Offline classification

The preserved offline table contains 69 assessments from 21 fixtures. Thirty-nine are binary and 30 are excluded: 22 UNKNOWN, 7 ERROR and 1 NOT_APPLICABLE. Coverage is 0.565 (39/69), reported as 56.52 percent. The binary counts are 12 true positives, 27 true negatives, 0 false positives and 0 false negatives. Accuracy, precision, recall and specificity are each 1.000 on their applicable denominators. The false-positive rate is 0.000 (0/27) and the false-negative rate is 0.000 (0/12). Per-rule binary counts are CT-001 4/9/0/0, CT-002 4/6/0/0 and CT-003 4/12/0/0 for true positives, true negatives, false positives and false negatives. Fixture agreement shows that the implementation matches the specification on those constructed rows. It does not generalise to another account.

Figure. Offline confusion matrix. Twelve true positives and 27 true negatives form the binary matrix. Thirty non-binary assessments remain outside it.

Figure. Per-rule counts. The left panel is the single live observation. The right panel is the offline fixture corpus. The panels are not added together.

## Detection time

The preserved live stages are authentication 420.008 ms, collection 348.956 ms, configuration verification 0.003 ms, rule evaluation 0.060 ms and risk scoring 0.064 ms. Their sum is 769.091 ms. End-to-end time is 774.088 ms, leaving an unassigned residual of 4.997 ms. Rule evaluation and scoring are local Python time. Authentication and collection include network and service time. One observation cannot support a claim of statistical significance.

The three successful API durations are STS `GetCallerIdentity` 323.936 ms, CloudTrail `ListTrails` 306.036 ms and CloudTrail `DescribeTrails` 42.879 ms. Their sum is 672.851 ms. `GetTrailStatus` was not called. The account inventory contained no trail, so there was no home region for which a logging-status read was required. A trail homed outside eu-west-2 would still have left logging status unread under the existing restriction.

The preserved offline timing file records 5 warm-up iterations and 30 measured iterations for each of the 21 fixtures. Mean local processing time ranges from 0.029 ms to 0.053 ms. Those samples were not rerun. They are not AWS API latency and they are not placed on the same axis as the live collection time.

Figure. Live stage times for the single EXP-CT-LIVE observation, including the 4.997 ms residual.

Figure. Live API durations. The fourth bar is `GetTrailStatus`, which was not called because the inventory was empty.

## Risk prioritisation

A control gap is a missing or weakened control in the recorded configuration. It is not labelled as a confirmed exposure and it is not labelled as an exploitable vulnerability. The finding class `control_gap` adds an impact component and the audit-resource component, then applies the class cap of 49.

| Rule | Evidence | Components | Score | Band |
| --- | --- | --- | --- | --- |
| CT-001 | Live | impact 25 + audit resource 6 | 31 | Medium |
| CT-002 | Live | impact 15 + audit resource 6 | 21 | Low |
| CT-003 | Live | not scored | none | not scored |
| CT-003 | Offline, validation disabled | impact 12 + audit resource 6 | 18 | Low |

Bands on this scale are Informational 0-9, Low 10-24, Medium 25-49, High 50-74 and Critical 75-100. The cap of 49 stops a CloudTrail control gap from entering High or Critical. It does not bind at 31, 21 or 18. These weights are a transparent research proposal for the multi-service rule findings. They are not the dissertation IAM notebook risk engine, they were not fitted to the IAM dataset, and they are not an externally validated severity scale. The notebook IAM engine scores one user profile with weights 30, 25, 20, 20, 10, 10, 10 and 5, and bands Low 0-19, Medium 20-39, High 40-69 and Critical 70-100. The multi-service scale scores a single rule finding from exposure, permission breadth, resource type and impact, then caps the total by finding class: contextual_indicator 24, control_gap 49, permission_indicator 74, misconfiguration 100. Its bands are Informational 0-9, Low 10-24, Medium 25-49, High 50-74 and Critical 75-100. The scales differ because they answer different questions and were not fitted to the same labelled rows. No claim of externally validated severity is made.

Figure. Component scores for the three scored CloudTrail control gaps. Live CT-003 remains unscored.

## Coverage

Figure. Binary and excluded assessments by evidence class, with exclusion reasons shown separately. Live coverage is 66.67 percent. Offline coverage is 56.52 percent.

## Boundary of the claim

The live result supports a narrow statement: on this account, at this time, the corrected collector read a finished empty account inventory, the unchanged rules labelled that absence as specified, and the unchanged scorer produced 31 Medium and 21 Low. It does not support a statement about CloudTrail configurations in general, about a secure trail, or about event history, event selectors, log objects or digest files.
