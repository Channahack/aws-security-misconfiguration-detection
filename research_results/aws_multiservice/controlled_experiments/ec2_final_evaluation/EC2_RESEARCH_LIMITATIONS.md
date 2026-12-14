# Research limitations of the controlled EC2 evaluation

## One live baseline

Only EXP-EC2-A was executed as a live EC2 read. The result is one authenticated observation of one named instance. No second live instance, no repeat of the same read, and no live variation of the configuration entered the accuracy table.

## No live positive case

No positive misconfiguration was deployed in the live EC2 experiment. EC2-001, EC2-002 and EC2-003 were all PASS. Live precision, recall, F1 and the false-negative rate are undefined. They are not reported as zero and they are not reported as a percentage.

## Positive evidence is offline

The 11 true positives come from constructed offline fixtures. A fixture states the configuration the detector should see. It does not show that an equivalent instance was launched, that the AWS API returned that configuration, or that an attacker could use it.

## Observed agreement is not generalisation

The offline binary matrix contains no false positive and no false negative. Perfect observed classification on these 58 assessments does not establish real-world generalisation. The rows were specified from the same rules that the detector implements. A later instance population could produce disagreements that this design set does not contain.

## Subnet route, address assignment and security-group rules

The selected subnet contained an internet-gateway route. That route is operator-documented. Public IPv4 assignment was disabled, and the recorded public IPv4 value is null. The security group had no inbound rules and no outbound rules. The baseline is therefore not described as an instance with no possible network path. It is described as an instance whose recorded address and recorded group rules matched the secure ground truth, with a route condition the scanner did not collect.

## Properties the scanner did not verify

The preserved evidence lists properties that were not independently verified by the scanner: (1) Amazon Linux 2023 image name. ec2:DescribeImages is not called. (2) CPU credit specification Standard. ec2:DescribeInstanceCreditSpecifications is not called. (3) Absence of user data. ec2:DescribeInstanceAttribute is not called. (4) KMS alias aws/ebs. kms:DescribeKey and kms:ListAliases are not called. DescribeVolumes KmsKeyId is recorded when it is present. (5) The subnet route table. ec2:DescribeRouteTables is not called. The internet-gateway route is operator-documented. Encryption of the attached volume was collected. The KMS alias was not.

## Outcome-dependent validity

The live runner previously could mark a run invalid because a baseline rule was not PASS. That outcome-dependent rule has been corrected. The historical EXP-EC2-A files were not rewritten, because their labels were already PASS. The correction is visible in the current code and in regression tests. It is not visible as a changed historical confusion matrix.

## Offline generator behaviour

The offline generator previously stopped before writing metrics when a detector outcome disagreed with an expected fixture label. Binary disagreements are now retained as false positives or false negatives. Schema errors and invalid configuration comparisons still stop generation, and they are not labelled as false predictions. Non-binary assessments retain explicit exclusion reasons, and coverage is reported. The historical timing files and historical metric files were not regenerated.

## Severity is not externally validated

The scores 33 Medium, 30 Medium and 23 Low follow the published research weights and bands. They were not fitted to the IAM notebook data and they were not checked against an external severity taxonomy. The evaluation does not claim confirmed exploitability for any finding. The public-address result remains a contextual indicator under a cap of 24.

## Live latency and local processing time

The live times include AWS API latency for one run. The offline times are local processing times for constructed fixtures, with no AWS call. The two series answer different questions and are not combined into a speed-up.

## Cleanup and billing

Instance termination, volume absence and the empty network-interface count are operator-provided results. Billing verification remains outstanding. The operator report also does not confirm the absence of an Elastic IP address, a NAT gateway, or a load balancer. The research security group, the research VPC, the research S3 bucket and the read-only scanner identity were retained. The analysis environment made no AWS API call while producing this evaluation, and it did not create, modify or delete an AWS resource.
