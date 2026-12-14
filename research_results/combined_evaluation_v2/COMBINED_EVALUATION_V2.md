# Combined evaluation, version 2

Title: Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments.

This version adds the completed IAM rule-based offline and live results to the preserved S3, VPC, EC2 and CloudTrail evidence and to the original IAM machine-learning study. Version 1 remains in `research_results/combined_evaluation/` and is not replaced.

Three categories stay separate.

| Category | Population | What a rate means |
| --- | --- | --- |
| A. IAM machine learning | 1,000 synthetic profiles; 200 held out | Held-out classification of generated profiles |
| B. Offline rule fixtures | Constructed configurations by service | Behaviour under specified configurations |
| C. Controlled live AWS reads | Named authorised resources | Agreement with pre-registered labels on those reads |

No accuracy, precision, recall or F1 score is pooled across A, B and C. Regression tests are not experimental observations.

## Research question

The approved proposal asks: How effectively can an automated framework detect and prioritise security misconfigurations in AWS cloud environments?

The question is partially addressed. Defined rates exist for named samples. They do not estimate effectiveness for AWS in general.

## Machine-learning results

The shipped dataset has 1,000 synthetic profiles, 700 compliant and 300 misconfigured, with 21 model input features. The stratified split retains 800 training profiles and 200 held-out profiles, of which 140 are compliant and 60 are misconfigured. Four classifiers were compared with five-fold training cross-validation. Random Forest was selected because its training CV mean F1 was 0.893, the highest of the four. Gradient Boosting recorded the highest observed held-out F1, 0.911, against Random Forest at 0.881. Selection used only the pre-specified training criterion. The held-out difference was not used to change the selected model, and it is not reported as statistically significant.

The feature-flag baseline on the same held-out partition has F1 0.681. It is not IAM-001, IAM-002 or IAM-003. The notebook risk heuristic, applied to the 200 held-out profiles, places 93 in Low, 81 in Medium, 22 in High and 4 in Critical. Precision@10 and Precision@20 are 1.000 on that ranking; Precision@50 is 0.680 (34/50). No live AWS inference was run.

## Offline rule results

| Service | Fixtures | Assessments | Binary | Excluded | TP | TN | FP | FN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| IAM | 19 | 58 | 30 | 28 | 10 | 20 | 0 | 0 |
| VPC | 4 | 12 | 12 | 0 | 5 | 7 | 0 | 0 |
| EC2 | 27 | 82 | 58 | 24 | 11 | 47 | 0 | 0 |
| CloudTrail | 21 | 69 | 39 | 30 | 12 | 27 | 0 | 0 |

IAM exclusions are 10 ERROR, 9 NOT_APPLICABLE and 9 UNKNOWN. Where a denominator is non-zero, the preserved fixture tables record accuracy, precision, recall and F1 of 1.000. That agreement shows the implementation follows the stated rules on those configurations. It is not independent real-world generalisation. S3 has no separate offline cohort. The service rows are not averaged.

## Live rule results

| Service | Reads | Assessments | Binary | Excluded | TP | TN | FP | FN | Undefined rates |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| IAM | 1 named user | 3 | 2 | 1 | 0 | 2 | 0 | 0 | Precision, recall, F1, FNR |
| S3 | 3 states, one bucket | 9 | 9 | 0 | 2 | 7 | 0 | 0 | None on the pooled three-state table |
| VPC | 1 security group | 3 | 3 | 0 | 0 | 3 | 0 | 0 | Precision, recall, F1, FNR |
| EC2 | 1 instance | 3 | 3 | 0 | 0 | 3 | 0 | 0 | Precision, recall, F1, FNR |
| CloudTrail | 1 account inventory | 3 | 2 | 1 | 2 | 0 | 0 | 0 | Specificity, FPR |

IAM binary coverage is 2/3 = 66.6667%. The IAM end-to-end duration is 2226.777 ms. Nine IAM operations were timed individually and sum to 1791.875 ms. Authentication, 424.688 ms, is an aggregate stage and does not export an STS duration. S3 end-to-end durations are 1528.840, 1473.575 and 2909.882 ms. VPC is 1012.274 ms, EC2 is 1633.586 ms, and CloudTrail is 774.088 ms. These seven executions are not seven independent samples of one population, and they do not support a claim of general AWS detection accuracy.

The IAM live JSON contains no FAIL and no risk-findings array. No live IAM risk score is reported. EC2 cleanup verification remains in the preserved EC2 evaluation and is not repeated as a new AWS action.

## Objectives

OBJ-1, OBJ-2, OBJ-3 and OBJ-4 remain partially achieved. The IAM rule study removes the version-1 statement that IAM rules had no live evaluation. It does not supply a live positive IAM misconfiguration, an external severity label, or a pooled effectiveness estimate. Technical completion of the five service evaluations is not the same as full achievement of the approved wording.
