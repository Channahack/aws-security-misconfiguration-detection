# Offline EC2 fixture evaluation

This report describes offline fixtures only. It is not a live AWS accuracy figure. No AWS call was made. `operator_approved` remains false.

The positive class is FAIL and the negative class is PASS. UNKNOWN, ERROR and NOT_APPLICABLE rows stay out of the rates. An error is not counted as a pass.

## Offline classification

Comparable assessments: 58. Excluded assessments: 24.

| | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| Ground truth FAIL | 11 | 0 |
| Ground truth PASS | 0 | 47 |

Accuracy 1.000 (58/58). Precision 1.000 (11/11). Recall 1.000 (11/11). These rates describe the hand-specified fixtures. They do not describe the AWS catalogue.

## Per-rule metrics

| Rule | TP | TN | FP | FN | Recall | Specificity |
| --- | --- | --- | --- | --- | --- | --- |
| EC2-001 | 2 | 17 | 0 | 0 | 1.000 (2/2) | 1.000 (17/17) |
| EC2-002 | 3 | 15 | 0 | 0 | 1.000 (3/3) | 1.000 (15/15) |
| EC2-003 | 6 | 15 | 0 | 0 | 1.000 (6/6) | 1.000 (15/15) |

## Risk prioritisation

Scored rows are FAIL findings only. EC2-001 scores 33 Medium, EC2-002 scores 30 Medium, and EC2-003 scores 23 Low. The contextual cap of 24 does not bind at 23. PASS rows are not scored. The fixtures do not set a production environment, so the production-context weight is absent.

## Local processing time

Each case discarded 5 warm-up iterations and then recorded 30 iterations. The same counts were used for every case. The sample standard deviation uses the n−1 divisor across those iterations. It describes local Python time. It is not AWS latency and it is not a confidence interval. The values are in `ec2_local_processing_times.csv`.

## Live AWS detection time

No live EC2 measurement exists. This section stays empty until a later approval names an instance, a read is taken, and the timing is stored separately from these fixture samples.

## Research limitations

The fixtures are not independent instances. Loopback and site-local IPv6 rows test the written prefix heuristic, not global reachability. A public-address FAIL is a contextual indicator, not evidence of exploitation. Collection errors are excluded from the rates and are not treated as compliance. Live and offline rows are not added together.
