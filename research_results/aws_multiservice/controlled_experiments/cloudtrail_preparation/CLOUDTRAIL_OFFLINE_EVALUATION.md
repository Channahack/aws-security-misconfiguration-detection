# Offline CloudTrail fixture evaluation

This report describes offline fixtures only. It is not a live AWS accuracy figure. No AWS call was made. `operator_approved` remains false. Live and offline rows are not added together, and these rows are not added to the IAM, S3, VPC or EC2 results.

The positive class is FAIL and the negative class is PASS. UNKNOWN, ERROR and NOT_APPLICABLE stay out of the rates. An error is not counted as a pass. A binary disagreement would remain in the matrix as a false positive or a false negative. It would not block this report. The saved fixtures agree with the written specifications, so this run records no false positive and no false negative. That agreement does not establish generalisation.

## Coverage

Fixtures: 21. Assessments: 69. Binary assessments: 39. Excluded assessments: 30. Binary prediction disagreements retained: 0.

| | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| Ground truth FAIL | 12 | 0 |
| Ground truth PASS | 0 | 27 |

Accuracy 1.000 (39/39). Precision 1.000 (12/12). Recall 1.000 (12/12). F1 1.000. Specificity 1.000 (27/27). False-positive rate 0.000 (0/27). False-negative rate 0.000 (0/12).

A denominator of zero would be reported as undefined. Every rate in this table has a non-zero denominator on these fixtures.

## Per-rule metrics

| Rule | TP | TN | FP | FN | Recall | Specificity |
| --- | --- | --- | --- | --- | --- | --- |
| CT-001 | 4 | 9 | 0 | 0 | 1.000 (4/4) | 1.000 (9/9) |
| CT-002 | 4 | 6 | 0 | 0 | 1.000 (4/4) | 1.000 (6/6) |
| CT-003 | 4 | 12 | 0 | 0 | 1.000 (4/4) | 1.000 (12/12) |

## Risk prioritisation

Scored rows are FAIL findings only. CT-001 scores 31 Medium from impact 25 and audit-resource 6. CT-002 scores 21 Low from impact 15 and audit-resource 6. CT-003 scores 18 Low from impact 12 and audit-resource 6. The control-gap cap of 49 does not bind. PASS, UNKNOWN, ERROR and NOT_APPLICABLE rows are not scored. The fixtures do not set a production environment. These scores are a research proposal. They are not an externally validated severity scale and they are not evidence of exploitation.

## Local processing time

Each case discarded 5 warm-up iterations and then recorded 30 iterations. The sample standard deviation uses the n−1 divisor across those iterations. It describes local Python time. It is not AWS API latency and it is not a confidence interval. Recorded case-mean local times range from 0.029 ms to 0.053 ms. The values are in `cloudtrail_local_processing_times.csv`.

## Live AWS detection time

No live CloudTrail measurement exists. The London console observation is recorded and is not an account-wide inventory, so it is not combined with these fixture metrics. This section stays empty until a later approval establishes account-wide completeness, authorises the read, and stores the timing separately from these fixture samples.
