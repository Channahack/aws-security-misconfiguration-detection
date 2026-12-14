# Critical analysis of the controlled EC2 evaluation

## Internal and external validity

The live read has a narrow internal claim. The preserved summary records a successful authentication as `dissertation-scanner`, six successful read-only calls, collection of instance `i-0e1a4f1e57494a259`, and agreement between the observed configuration and the registered secure baseline. `valid_for_accuracy` is true on that record. The external claim is much smaller. The read is one instance, in one region, at one time. It cannot support a statement about EC2 configurations in general.

## The corrected validity rule

The retired live rule made validity depend on the detector returning PASS for all three baseline rules. A false positive on an otherwise valid secure baseline would have been excluded from accuracy. That is a selection rule, not a measurement of the detector. The corrected rule keeps identity, authorisation, collection and configuration agreement, and it leaves a binary disagreement inside the confusion matrix. The preserved EXP-EC2-A directory does not demonstrate the defect in its numbers, because its three labels are true negatives. It remains usable as a negative baseline. It does not show how the corrected rule behaves on a live false positive. That behaviour is covered by regression tests, not by another AWS read.

A public address on the live baseline would still make the run invalid, because the registered ground truth for EXP-EC2-A is a secure configuration. That exclusion is a failed experimental condition. It is not a false positive. A counted false positive requires the configuration to match the registered ground truth while the detector returns FAIL.

## The corrected generator

Stopping the offline report because a prediction was wrong would have published metrics only when the detector agreed with the fixtures. The correction removes that stop for binary disagreements and keeps a stop for schema and configuration defects. Those two failures answer different questions. A schema error means the fixture and the detector did not even refer to the same resources. A configuration error means the label matched but the finding class or the score did not match the registered expectation. An incorrect binary label means the experiment ran and the detector was wrong.

The historical metric files were left in place. Regenerating them would have replaced the timing samples even though the current fixtures still agree with the detector. The agreement was checked by evaluating the fixtures in tests, without writing timing files. The published offline counts therefore remain the original counts: 11 true positives, 47 true negatives, and no false result among the 58 binary assessments.

## What the confusion matrices can support

The live matrix supports a statement about three negative assessments on one baseline. It does not support sensitivity, precision, or a false-negative rate. Reporting any of those as zero or as a percentage would invent a positive case that was not deployed.

The offline matrix supports a statement about the hand-specified fixtures. The 11 true positives are the positive detection evidence in this evaluation. They were constructed so that the rule specification would fail. Agreement on the design set is expected to be high. It is evidence that the implementation matches the specification on those rows. It is not evidence that the same rules would separate secure and insecure instances in a population that was not used to write the fixtures.

The 24 excluded rows are part of the method. UNKNOWN, ERROR and NOT_APPLICABLE are not treated as PASS and are not treated as FAIL. Coverage is 58 of 82 binary comparisons. An evaluation that quoted only the binary accuracy and omitted the exclusions would overstate how much of the fixture set entered the matrix.

## Misconfiguration and contextual indication

EC2-001 scores 33 because the impact weight for optional metadata tokens is 25 and the compute-resource weight is 8. EC2-002 scores 30 because the unencrypted-volume impact weight is 20 and the data-resource weight is 10. Both are in the Medium band, which runs from 25 to 49. Both are classed as misconfigurations, with a cap of 100 that does not change either score.

EC2-003 scores 23 because the public-address impact weight is 5, the compute-resource weight is 8, and the contextual exposure weight is 10. The finding class is `contextual_indicator`. The cap of 24 would have reduced a larger total, but 23 is already below it. The Low band runs from 10 to 24. The score says that a public address is worth recording and is not, on this scale, in the same band as optional metadata tokens or an unencrypted volume.

That ordering is a proposal. It was not fitted to incident data, and it was not checked against an external severity taxonomy. The same number must not be read as a probability of compromise. A public address can be unused, restricted somewhere the scanner did not look, or paired with a path the three rules do not test. The live group had no inbound and no outbound rules, which is a different fact from the address indicator. The fixtures that score 23 do so because an address was present in the constructed instance, not because reachability was demonstrated.

## The network condition that the scanner did not collect

The preserved deviation states: The selected subnet has an internet gateway route. Public IPv4 assignment is disabled at instance launch. The scanner records that route as an operator-documented condition. Public IPv4 on the instance was null, and the group rule counts were zero. The route itself is outside the scanner's calls. `ec2:DescribeRouteTables` was not used. The evaluation can say that the recorded instance had no public address and that the recorded group had no rules. It cannot say that the scanner verified the absence of an internet route. The operator-documented route is therefore a limit on the network interpretation of the baseline, not a detected EC2-003 finding.

The same limit applies to the image name, the CPU credit specification, the absence of user data, and the KMS alias. The volume encryption flag and the key identifier returned by `DescribeVolumes` were collected. The alias `aws/ebs` was not resolved, because no KMS call was made.

## Time

The live figure of 1633.586 ms answers how long this one read-only run took, including authentication and EC2 API time. The offline means, all below a tenth of a millisecond, answer how long local evaluation of a fixture took on the machine that recorded them. Putting those numbers on one axis would look like a performance improvement. It would be a change of subject. The residual of 49.685 ms is disclosed so that the stage bars are not mistaken for a partition of the end-to-end time.

## Cleanup evidence

The cleanup document is labelled as operator-provided CLI evidence. It reports the research instance as terminated, the recorded volume as not found, and no network interface left on the research security group. This evaluation does not treat that document as a command log produced by the analysis environment. Billing, Elastic IP addresses, NAT gateways and load balancers were outside the operator's reported checks. The research security group, VPC, S3 bucket and read-only scanner identity were retained. The checked-in scope remains closed.
