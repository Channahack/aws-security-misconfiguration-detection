# Offline IAM rule fixture evaluation

This report describes offline fixtures for IAM-001, IAM-002 and IAM-003. It is not a live AWS accuracy figure. No AWS call was made. `operator_approved` and `live_execution_authorised` remain false.

These rows are not added to the 1,000-profile IAM machine-learning evaluation, and they are not added to the S3, VPC, EC2 or CloudTrail results. The positive class is FAIL. The negative class is PASS. UNKNOWN, ERROR and NOT_APPLICABLE stay out of the rates. An error is not counted as a pass.

The saved fixtures agree with the specifications written from the rule text and the published weight table. That agreement is specification agreement on this fixture cohort. It is not a claim about the live account and it is not a general AWS detection rate.

## Coverage

Fixtures: 19. Assessments: 58. Binary assessments: 30. Excluded assessments: 28.

| | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| Ground truth FAIL | 10 | 0 |
| Ground truth PASS | 0 | 20 |

Accuracy 1.000 (30/30). Precision 1.000 (10/10). Recall 1.000 (10/10). F1 1.000. Specificity 1.000 (20/20). False-positive rate 0.000 (0/20). False-negative rate 0.000 (0/10).

A denominator of zero is reported as undefined. On this cohort every overall rate has a non-zero denominator.

## Per-rule metrics

| Rule | TP | TN | FP | FN | Precision | Recall | F1 |
| --- | --- | --- | --- | --- | --- | --- | --- |
| IAM-001 | 2 | 7 | 0 | 0 | 1.000 (2/2) | 1.000 (2/2) | 1.000 |
| IAM-002 | 4 | 8 | 0 | 0 | 1.000 (4/4) | 1.000 (4/4) | 1.000 |
| IAM-003 | 4 | 5 | 0 | 0 | 1.000 (4/4) | 1.000 (4/4) | 1.000 |

## Risk prioritisation

Scored rows are FAIL findings only. IAM-001 scores 53 High from permission 15, impact 30 and identity 8. IAM-002 scores 63 High from permission 30, impact 25 and identity 8. The permission-indicator cap of 74 does not bind. IAM-003 scores 33 Medium from permission 10, impact 15 and identity 8. No fixture sets a production environment, so the production component of 5 is absent. PASS, UNKNOWN, ERROR and NOT_APPLICABLE rows are not scored. These scores use the multi-service heuristic. They are not the notebook IAM risk engine and they are not an externally validated severity scale.

## Local processing time

Each case discarded 5 warm-up iterations and then recorded 30 iterations. The sample standard deviation uses the n−1 divisor. It describes local Python time. It is not AWS API latency. Recorded case-mean local times range from 0.027 ms to 0.048 ms.

## Integrity checked before generation

Pre-experiment manifest 18 of 18. Approved interface manifest 5 of 5. Combined evaluation manifest 43 of 43.
