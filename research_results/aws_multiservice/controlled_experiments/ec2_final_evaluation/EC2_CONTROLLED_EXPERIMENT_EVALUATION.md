# Controlled EC2 experimental evaluation

This evaluation reports the preserved live AWS read EXP-EC2-A and the preserved offline EC2 fixtures as separate evidence classes. The counts below were checked against the saved files before they were copied into this directory. Live and offline rows are not added into one accuracy figure. A rate whose denominator is zero is reported as undefined.

## 1. Evidence and design

EXP-EC2-A is the only live EC2 case. The preserved execution summary records `valid_for_accuracy` as true, six successful AWS API calls, and an end-to-end time of 1633.586 ms. The caller authenticated as `dissertation-scanner` in `eu-west-2`, and the saved summary records that the account matched the account supplied for that run. The account number is not repeated here.

The instance recorded by that read is `i-0e1a4f1e57494a259` (`dissertation-ec2-security-lab`), in VPC `vpc-07a1eb52264a86536`, with security group `sg-02abcab7b91af7dd5`. Metadata tokens were required, the hop limit was 1, public IPv4 was absent, and no IPv6 addresses were recorded. The attached volume `vol-088ff2cfa994d8432` was an 8 GiB gp3 volume with encryption collected as true. The security group had 0 inbound rules and 0 outbound rules.

The subnet condition is an operator-documented deviation, not a scanner observation of the route table: The selected subnet has an internet gateway route. Public IPv4 assignment is disabled at instance launch. The scanner records that route as an operator-documented condition.

The scanner did not independently verify every configuration property named in the protocol. The preserved list is: (1) Amazon Linux 2023 image name. ec2:DescribeImages is not called. (2) CPU credit specification Standard. ec2:DescribeInstanceCreditSpecifications is not called. (3) Absence of user data. ec2:DescribeInstanceAttribute is not called. (4) KMS alias aws/ebs. kms:DescribeKey and kms:ListAliases are not called. DescribeVolumes KmsKeyId is recorded when it is present. (5) The subnet route table. ec2:DescribeRouteTables is not called. The internet-gateway route is operator-documented.

The offline evidence consists of 27 constructed fixtures. Those fixtures produced 82 rule assessments. Fifty-eight assessments have binary ground truth and a binary detector label. Twenty-four assessments are excluded because the stored comparison marks them UNKNOWN (10), ERROR (10), or NOT_APPLICABLE (4). The positive class is FAIL and the negative class is PASS.

## 2. Live classification

The live comparison file contains three true negatives and no other binary outcome.

| Metric | Value | Status |
| --- | --- | --- |
| True positives | 0 | count |
| True negatives | 3 | count |
| False positives | 0 | count |
| False negatives | 0 | count |
| Accuracy | 1.000 (3/3) | defined |
| Specificity | 1.000 (3/3) | defined |
| False-positive rate | 0.000 (0/3) | defined |
| Precision | undefined | no predicted positive |
| Recall | undefined | no ground-truth positive |
| F1 | undefined | precision and recall are undefined |
| False-negative rate | undefined | no ground-truth positive |

Accuracy is defined because every live assessment has a negative ground-truth label and a negative prediction. Recall is undefined because the live experiment contains no positive misconfiguration. Precision is undefined because the live detector produced no positive prediction. Neither undefined rate is replaced by zero or by a percentage.

No positive misconfiguration was deployed for the live read. The three PASS results describe this baseline only. The live risk file contains a header and no scored finding, which is consistent with scoring being applied to FAIL findings.

## 3. Offline classification

The preserved offline metric file records 11 true positives, 47 true negatives, 0 false positives and 0 false negatives. The same counts are obtained by recounting `ec2_expected_vs_actual.csv`. The per-rule file attributes them as EC2-001 (2, 17, 0, 0), EC2-002 (3, 15, 0, 0) and EC2-003 (6, 15, 0, 0).

| Metric | Value | Status |
| --- | --- | --- |
| Fixtures | 27 | constructed |
| Assessments | 82 | all rules |
| Binary assessments | 58 | included |
| Excluded assessments | 24 | non-binary |
| True positives | 11 | count |
| True negatives | 47 | count |
| False positives | 0 | count |
| False negatives | 0 | count |
| Accuracy | 1.000 (58/58) | defined |
| Precision | 1.000 (11/11) | defined |
| Recall | 1.000 (11/11) | defined |
| F1 | 1.000 (11/11) | defined |
| Specificity | 1.000 (47/47) | defined |
| False-positive rate | 0.000 (0/47) | defined |
| False-negative rate | 0.000 (0/11) | defined |

Every offline rate in this table has a non-zero denominator, so a recorded zero is a defined rate on these fixtures. It is not an estimate for another account, another region, or a live positive case. The fixtures are repeated constructed configurations. They are not independent EC2 instances.

The historical comparison file stores the exclusion reason as the status token itself. The corrected classifier now supplies an explicit sentence for a non-binary assessment. The historical file was not regenerated, so this evaluation quotes the stored tokens.

## 4. Risk prioritisation

FAIL findings in the preserved offline risk file take one of three scores. The components were recomputed from the published weight table and matched every stored row.

| Rule | Class | Components | Score | Band | Cap |
| --- | --- | --- | --- | --- | --- |
| EC2-001 | misconfiguration | impact_ec2_imds 25 + resource_compute 8 | 33 | Medium | 100, does not bind |
| EC2-002 | misconfiguration | impact_ec2_ebs 20 + resource_data 10 | 30 | Medium | 100, does not bind |
| EC2-003 | contextual_indicator | impact_ec2_public_ip 5 + resource_compute 8 + internet_exposure_contextual 10 | 23 | Low | 24, does not bind |

The bands are Informational 0–9, Low 10–24, Medium 25–49, High 50–74 and Critical 75–100. EC2-001 and EC2-002 are security misconfigurations: optional instance-metadata tokens, and an unencrypted EBS volume. EC2-003 is a contextual exposure indicator. A public IPv4 or global IPv6 address contributes the contextual exposure weight of 10. The class cap of 24 prevents that indicator from entering the Medium band. The stored score of 23 is below the cap, so the cap does not change the total.

A contextual indicator is not a confirmed exposure path and it is not evidence that an exploit is possible. The live baseline had no public IPv4 address, so EC2-003 was PASS and was not scored. The fixtures do not set a production-context weight. PASS rows are not scored.

These weights are a transparent research proposal for the multi-service rule findings. They are not the dissertation IAM notebook risk engine, they were not fitted to the IAM dataset, and they are not an externally validated severity scale. The notebook IAM engine scores one user profile with weights 30, 25, 20, 20, 10, 10, 10 and 5, and bands Low 0-19, Medium 20-39, High 40-69 and Critical 70-100. The multi-service scale scores a single rule finding from exposure, permission breadth, resource type and impact, then caps the total by finding class: contextual_indicator 24, control_gap 49, permission_indicator 74, misconfiguration 100. Its bands are Informational 0-9, Low 10-24, Medium 25-49, High 50-74 and Critical 75-100. The scales differ because they answer different questions and were not fitted to the same labelled rows. A score of 70 is Critical on the notebook scale and High on this scale. The two numbers are not the same severity. No claim of externally validated severity is made.

The stored offline rows are EXP-EC2-B and the EC2-001 row of EXP-EC2-O at 33 Medium; EXP-EC2-F, EXP-EC2-G and the EC2-002 row of EXP-EC2-O at 30 Medium; and EXP-EC2-L, EXP-EC2-M, EXP-EC2-N, EXP-EC2-U, EXP-EC2-X and the EC2-003 row of EXP-EC2-O at 23 Low. Repeated fixtures that share a score are repeated observations of the same rule and weight, not independent severity estimates.

## 5. Detection time

The live stage times, in milliseconds, are authentication 638.409, collection 588.203, configuration verification 357.179, rule evaluation 0.056 and risk scoring 0.054. Their sum is 1583.901. The recorded end-to-end time is 1633.586. The difference, 49.685 ms, is reported as an unassigned residual. It is not given a new operational name.

The six successful calls are `sts:GetCallerIdentity`, `ec2:DescribeInstances`, `ec2:DescribeVolumes`, `ec2:DescribeSecurityGroups`, `ec2:DescribeVpcs` and `ec2:DescribeNetworkInterfaces`. The sum of their recorded durations is 1336.784 ms. That sum is a different interval from the stage timers. The STS duration in the call table is not the authentication stage time.

Each offline case discarded 5 warm-up iterations and retained 30 measured iterations. The recorded case-mean local times range from 0.029 ms to 0.042 ms. Those means describe local Python evaluation of constructed fixtures. They do not describe AWS API latency, and they are not subtracted from or divided into the live end-to-end time.

The historical timing benchmark was not rerun for this evaluation.

## 6. Corrections retained without rewriting history

An earlier runner treated a detector label other than PASS as a reason to mark a live baseline invalid. That rule is corrected. Validity now depends on authentication, authorisation, collection of the named instance, availability of the ground-truth fields, and agreement between the observed configuration and the registered secure baseline. A binary disagreement on a valid run remains a false positive or a false negative. The preserved EXP-EC2-A files were not rewritten. They remain valid because the three recorded labels are PASS, which satisfies both the retired rule and the corrected rule. The earlier account is `EC2_METHODOLOGICAL_VALIDITY_CORRECTION.md`.

The offline generator previously stopped, before writing aggregate metrics, when any detector outcome disagreed with a fixture label. Binary disagreements are now classified as false positives or false negatives and do not stop generation. A resource-set mismatch remains a schema error. A matching label with a different finding class or priority score remains a configuration error. Either of those errors still stops generation before timing files are written. Non-binary disagreements keep an explicit exclusion reason and stay out of the rates. The generator was not executed against the historical fixtures, because execution would replace the recorded timing samples. Isolated tests inject incorrect predictions and check that those predictions enter the metrics. The saved fixtures still agree with the detector, which is why the preserved counts contain no false positive and no false negative.

## 7. Limits of the claim

One live baseline was evaluated. No positive misconfiguration was deployed in that live experiment, so live recall is undefined. Positive detection evidence comes from the constructed fixtures. Agreement on all 58 comparable fixture assessments does not establish real-world generalisation. The subnet had an internet-gateway route in the operator-documented condition, while public IPv4 assignment was disabled and the security group had no inbound or outbound rules. Several configuration properties were not independently verified by the scanner. The risk scores are a research proposal. Cleanup of the instance and volume is operator-provided evidence, and billing, Elastic IP, NAT gateway and load-balancer absence were not part of that verification.

## 8. Figures

Figure. EC2 experimental methodology. The live AWS path and the offline fixture path stay in separate rows, and the detector label does not decide validity.

Figure. Live baseline confusion matrix for EXP-EC2-A. Three true negatives are shown. Precision, recall, F1 and the false-negative rate are undefined.

Figure. Offline fixture confusion matrix. Eleven true positives and 47 true negatives are shown. Twenty-four non-binary assessments are outside this matrix.

Figure. Per-rule classification performance on the offline fixtures. Live true negatives are not added to the bars.

Figure. Live detection-time processing breakdown. The residual is the difference between the recorded end-to-end time and the five recorded stages.

Figure. Offline processing-time comparison. The bars are recorded local means and are not AWS latency.

Figure. Risk prioritisation comparison. Optional IMDSv2 enforcement scores 33 Medium, an unencrypted EBS volume scores 30 Medium, and the public-address indicator scores 23 Low.

Figure. Assessment coverage and excluded outcomes. Live and offline coverage are shown separately, with the stored exclusion tokens.

PNG files are 300 DPI. Matching SVG files are in the same figures directory.
