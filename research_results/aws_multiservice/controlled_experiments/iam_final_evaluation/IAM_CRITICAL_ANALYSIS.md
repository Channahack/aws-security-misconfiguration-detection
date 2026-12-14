# Critical analysis of the IAM rule evaluation

The live read assessed one existing user, dissertation-scanner. The binary live outcomes are two true negatives. IAM-001 is not a binary result because console access is disabled. A specificity of 1.0 on two negative cases does not estimate performance on misconfigured users. Recall is undefined because the positive count and the false-negative count are both zero. Reporting recall as zero, or as 100 percent, would misstate the arithmetic.

The ten true positives sit entirely in the offline fixtures. Those fixtures were constructed from the written rule conditions and the published score weights. Agreement with that specification shows that the implementation follows the stated decision rules on those cases. It does not show that the same rules would rank or detect an independently sampled set of AWS accounts.

IAM-002 records an explicit indicator: a policy named AdministratorAccess, an ARN ending in /AdministratorAccess, or an Allow of Action * or iam:* on Resource *. The live default policy document has 51 named actions and no such indicator, so the live result is PASS. Resource * with a finite action list is not the indicator. The rule does not evaluate permission boundaries, service-control policies, session policies, Deny precedence beyond the stated ignore rule, or the effective permissions a caller would receive. A PASS is therefore not a least-privilege conclusion.

The manual CLI transcripts used to register the labels were collected with the same scanner identity and the same read APIs the detector calls. The comparison can detect disagreement between two reads, but it is not validation by a second principal or an independent inventory.

The risk scores apply only to offline FAIL rows. The weights are a research heuristic. They were not fitted to external incident labels, and the live result supplies no FAIL against which a live score could be shown. The notebook IAM risk engine remains a separate instrument with a different weight table and different bands.

One end-to-end time of 2226.777 ms, and nine IAM call durations, describe that execution only. Collection accounts for most of the elapsed time. Rule evaluation and risk scoring are fractions of a millisecond. Those local stages are not evidence about AWS latency, and the local fixture means of 0.027 ms to 0.048 ms must not be placed on the same scale as the live collection time.
