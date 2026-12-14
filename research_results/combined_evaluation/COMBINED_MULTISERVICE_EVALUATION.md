# Combined multi-service experimental evaluation

This evaluation consolidates the preserved IAM machine-learning study and the S3, VPC, EC2 and CloudTrail controlled experiments for the dissertation Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments. It calculates nothing from a new AWS call and it does not retrain a model. Each evidence class keeps its own denominator. No pooled AWS detection accuracy is reported.

Figure. Evidence architecture. The synthetic IAM study, the live read-only collections and the constructed fixtures remain separate paths.

## Evidence classes

The IAM study uses 1,000 synthetic profiles, with 800 reserved for training and 200 held out. The held-out partition contains 140 compliant profiles and 60 misconfigured profiles. Four saved classifiers were evaluated at the stored decision threshold of 0.50. Random Forest remains the model selected because its training five-fold mean F1 was the highest. Gradient Boosting recorded the highest held-out accuracy, 0.950, and the highest held-out F1, 0.911. That observation was not used to replace the selected model.

The live AWS evidence is one bucket observed in three versioning states, one closed security group, one secure EC2 baseline, and one CloudTrail account inventory. The offline evidence is a VPC fixture cohort, an EC2 fixture cohort and a CloudTrail fixture cohort. S3 has no separate offline cohort. Regression tests confirm that the implementation still behaves as specified. A passing test is not a detection-accuracy result. The current suite contains 210 collected test functions; that count is an inventory fact, not a performance rate.

Figure. Research methodology. Training selection, live collection and offline fixtures are different designs.

## Rule coverage

All fifteen rules are implemented. IAM-001, IAM-002 and IAM-003 have no live AWS evaluation and no offline fixture cohort. S3-001, S3-002 and S3-003 have live repeated observations and no separate offline cohort. VPC, EC2 and CloudTrail each have a live baseline or account assessment and a separate offline cohort. The machine-learning study is not a sixteenth rule.

Figure. Implementation against live and offline coverage for the fifteen rules.

## IAM held-out comparison

| Model | CV mean F1 | Held-out accuracy | Held-out precision | Held-out recall | Held-out F1 | FP | FN |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 0.864 | 0.945 | 1.000 | 0.817 | 0.899 | 0 | 11 |
| Decision Tree | 0.841 | 0.900 | 0.803 | 0.883 | 0.841 | 13 | 7 |
| Random Forest | 0.893 | 0.930 | 0.897 | 0.867 | 0.881 | 6 | 8 |
| Gradient Boosting | 0.889 | 0.950 | 0.981 | 0.850 | 0.911 | 1 | 9 |
| Feature-flag baseline | not applicable | 0.855 | 1.000 | 0.517 | 0.681 | 0 | 29 |

The feature-flag baseline flags a synthetic profile when full administration, a public principal, a PassRole wildcard or NotAction is present. It is not IAM-001, IAM-002 or IAM-003, and it was not tuned on the held-out partition. Its 29 false negatives show the limits of those four flags. They do not measure live IAM collection.

Figure. Held-out accuracy, precision, recall and F1 for the four saved models.

Figure. Training cross-validation F1 beside held-out F1. Selection stays with the training result.

Figure. Held-out false-positive and false-negative counts. Logistic Regression made no false-positive prediction and missed 11 misconfigured profiles. Decision Tree made 13 false-positive predictions. Random Forest made 6 and missed 8. Gradient Boosting made 1 and missed 9.

On the selected Random Forest, the stored tag analysis records miss rates of 0.400 for missing encryption (4 of 10), 0.050 for wildcard resource (2 of 40), 0.125 for missing MFA on privileged access (1 of 8) and 0.091 for missing condition constraints (1 of 11). Those tags are retrospective labels. They were not model inputs.

## Live AWS classification

The positive class is FAIL. Counts below are repeated or single observations, as the sample note states. Undefined rates are left undefined.

| Service | Binary | TP | TN | FP | FN | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S3 | 9 | 2 | 7 | 0 | 0 | 1.000 (9/9) |
| VPC | 3 | 0 | 3 | 0 | 0 | 1.000 (3/3) |
| EC2 | 3 | 0 | 3 | 0 | 0 | 1.000 (3/3) |
| CloudTrail | 2 | 2 | 0 | 0 | 0 | 0.667 (2/3) |

| Service | Accuracy | Precision | Recall | F1 | Specificity | FPR | FNR |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S3 | 1.000 (9/9) | 1.000 (2/2) | 1.000 (2/2) | 1.000 | 1.000 (7/7) | 0.000 (0/7) | 0.000 (0/2) |
| VPC | 1.000 (3/3) | undefined | undefined | undefined | 1.000 (3/3) | 0.000 (0/3) | undefined |
| EC2 | 1.000 (3/3) | undefined | undefined | undefined | 1.000 (3/3) | 0.000 (0/3) | undefined |
| CloudTrail | 1.000 (2/2) | 1.000 (2/2) | 1.000 (2/2) | 1.000 | undefined | undefined | 0.000 (0/2) |

S3 F1 is 1.000 because both precision and recall are defined. VPC and EC2 F1 values are undefined because no positive prediction and no positive ground-truth case were available. CloudTrail F1 is 1.000 on the two binary rows. The excluded CloudTrail row is NOT_APPLICABLE. S3-001 and S3-002 individually have undefined precision, recall, F1 and false-negative rate because each had three negative cases and no positive case. The service-level S3 rates are defined only because S3-003 supplied the two positive cases. Those nine rows are three reads of one bucket, not nine buckets.

Figure. Live classification counts by service. The chart does not imply a common population.

## Offline rule evaluation

| Cohort | Binary | Excluded | TP | TN | FP | FN | Coverage |
| --- | --- | --- | --- | --- | --- | --- | --- |
| VPC fixtures | 12 | 0 | 5 | 7 | 0 | 0 | 1.000 (12/12) |
| EC2 fixtures | 58 | 24 | 11 | 47 | 0 | 0 | 0.707 (58/82) |
| CloudTrail fixtures | 39 | 30 | 12 | 27 | 0 | 0 | 0.565 (39/69) |

Where a denominator exists, accuracy, precision, recall, specificity and the two error rates agree with those counts, and each defined F1 is 1.000. Agreement with a hand-specified fixture shows that the implementation matches its specification. It does not estimate performance on an unseen account.

The identifier EXP-EC2-A is used twice. The offline fixture uses a constructed resource. The live run uses a different saved instance and was evaluated separately. Adding those rows would mix a constructed case with a live observation. The VPC live summary text refers to fifteen repeated assessments across five states. The saved live comparison contains three rows. The other twelve rows are the four offline fixtures. They were already kept apart and are not repaired here. The historical EC2 offline report still says that no live EC2 measurement exists. A later live run was stored separately. That historical sentence was left unchanged.

Figure. Offline confusion counts for the three fixture cohorts.

Figure. Assessment coverage. Excluded outcomes stay outside the binary rates.

## Detection time

Saved live end-to-end durations are 1528.840 ms, 1473.575 ms and 2909.882 ms for the three S3 versioning states, 1012.274 ms for the VPC baseline, 1633.586 ms for the EC2 baseline, and 774.088 ms for the CloudTrail inventory. Authentication and collection dominate every run. Rule evaluation and risk scoring are each below 0.1 ms. S3 did not record a separate verification stage. VPC recorded isolation verification of 63.452 ms. EC2 recorded configuration verification of 357.179 ms. CloudTrail recorded configuration verification of 0.003 ms. Residuals, after the recorded stages, are 25.906 ms, 27.796 ms and 26.379 ms for S3, 45.327 ms for VPC, 49.685 ms for EC2 and 4.997 ms for CloudTrail.

Local Random Forest inference on one synthetic profile has a saved mean of 8.800 ms. The local feature-flag baseline has a saved mean of 0.394 ms. Offline EC2 fixture means range from 0.029 ms to 0.042 ms, and offline CloudTrail fixture means range from 0.029 ms to 0.053 ms, each after the preserved warm-up protocol. Those local times are not AWS latency. The live durations are not a ranking of service speed, and one observation supports no significance claim.

Figure. Live end-to-end durations in experimental order, not in rank order.

Figure. Dominant live stages. A missing S3 verification segment means the stage was not recorded.

## Risk prioritisation

The IAM notebook heuristic scores one profile from full administration (30), a public principal (25), PassRole wildcard (20), any privilege-escalation action (20), wildcard resource (10), wildcard action (10), MFA disabled (10) and production context (5), with a cap of 100. Bands are Low 0-19, Medium 20-39, High 40-69 and Critical 70-100. On the 200 held-out profiles the bands are Low 93, Medium 81, High 22 and Critical 4. Precision at 10 and at 20 is 1.000 when profiles are ordered by this score. Precision at 50 is 0.680. Remediation text in the engine names the factor that contributed. The score is not a validated severity and it is not the classifier probability.

The multi-service heuristic scores one rule finding from exposure, a permission indicator, resource type and impact. Caps are 24 for a contextual indicator, 49 for a control gap, 74 for a permission indicator and 100 for a misconfiguration. Bands are Informational 0-9, Low 10-24, Medium 25-49, High 50-74 and Critical 75-100. Representative saved scores are S3-003 at 18 Low, CT-002 at 21 Low, CT-001 at 31 Medium, EC2-003 at 23 Low, EC2-001 at 33 Medium, VPC-001 at 73 High and VPC-003 at 83 Critical. The last two are offline fixture findings with confirmed-exposure components. Live VPC and live EC2 produced no scored finding because every assessed rule passed. A control gap is a missing or weakened control. A permission indicator is not an effective-permission decision. A contextual indicator is not confirmed exposure. None of these scores demonstrates exploitability.

Figure. IAM band counts and representative multi-service scores on separate scales.

## What the combined evidence can support

The implementation contains fifteen rules, two documented scoring proposals, a saved four-model IAM study, and a small set of authorised live reads. Detection agreement is complete on the binary rows that were actually assessed. The supported claim stops there. It does not extend to AWS accounts in general, to a secure CloudTrail trail, to live IAM rule collection, or to one number called detection effectiveness.
