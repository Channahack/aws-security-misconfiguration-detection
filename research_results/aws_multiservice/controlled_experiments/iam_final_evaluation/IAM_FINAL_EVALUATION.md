# Final IAM rule-based evaluation

This report closes the controlled IAM rule evaluation for IAM-001, IAM-002 and IAM-003. The live observation and the offline fixture cohort remain separate. Neither result is pooled with the 1,000-profile IAM machine-learning study.

The preserved live result is EXP-IAM-LIVE. Its SHA-256 is `1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2` and its size is 5447 bytes. The detector was not rerun for this report.

## Live outcomes

Validity for accuracy evaluation is true. Agreement between labels and predictions is not the validity condition. The recorded validity flag is true because the protocol completed for the named user.

| Rule | Expected | Actual | Classification |
| --- | --- | --- | --- |
| IAM-001 | NOT_APPLICABLE | NOT_APPLICABLE | Excluded |
| IAM-002 | PASS | PASS | True negative |
| IAM-003 | PASS | PASS | True negative |

| Metric | Value | Status |
| --- | --- | --- |
| True positives | 0 | Count. The positive class is FAIL. |
| True negatives | 2 | Count |
| False positives | 0 | Count |
| False negatives | 0 | Count |
| Accuracy | 1.0 (2/2) | Defined |
| Specificity | 1.0 (2/2) | Defined |
| False-positive rate | 0 (0/2) | Defined |
| Precision | undefined (0/0) | Undefined |
| Recall | undefined (0/0) | Undefined |
| F1 | undefined | Undefined |
| False-negative rate | undefined (0/0) | Undefined |

Assessments: 3. Binary assessments: 2. Excluded assessments: 1. Binary coverage: 2/3 = 66.6667%.

IAM-001 is excluded because console access is disabled, so the console-MFA rule does not apply. The live cohort contains no expected FAIL. Live misconfiguration recall has not been demonstrated.

The preserved JSON contains no risk-findings array. No live rule returned FAIL, so the scoring heuristic had no live FAIL row to score. Those are different statements: the absence of a detected FAIL is an outcome; the absence of an exported risk table is a property of the result file.

## Live timing

End-to-end duration: 2226.777 ms. This is one observation.

| Stage | Duration (ms) | Share of end-to-end |
| --- | --- | --- |
| Authentication | 424.688 | 19.071869 |
| Collection | 1792.063 | 80.477884 |
| Configuration verification | 0.001 | 0.000045 |
| Rule evaluation | 0.079 | 0.003548 |
| Risk scoring | 0.042 | 0.001886 |
| Unallocated overhead | 9.904 | 0.444768 |
| End-to-end | 2226.777 | 100.0000 |

| Order | IAM operation | Duration (ms) |
| --- | --- | --- |
| 1 | get_user | 658.471 |
| 2 | get_login_profile | 145.302 |
| 3 | list_mfa_devices | 162.839 |
| 4 | list_access_keys | 138.694 |
| 5 | list_attached_user_policies | 130.007 |
| 6 | get_policy | 151.984 |
| 7 | get_policy_version | 138.623 |
| 8 | list_user_policies | 128.283 |
| 9 | list_groups_for_user | 137.672 |
|  | Recorded IAM total | 1791.875 |

Nine IAM operations were timed individually. Their sum is 1791.875 ms. The collection stage is 1792.063 ms, leaving 0.188 ms inside that stage outside the nine recorded durations. Authentication is 424.688 ms and includes the STS identity check only as an aggregate. No individual STS duration was recorded. The number of timed IAM operations is not a claim about every AWS request that authentication may have made.

## Offline fixture cohort

Fixtures: 19. Assessments: 58. Binary assessments: 30. Excluded assessments: 28. True positives: 10. True negatives: 20. False positives: 0. False negatives: 0.

Accuracy, precision, recall and F1 are 1.000 on this fixture cohort. Binary coverage is 30/58 = 51.7241%. These figures record specification agreement with the rule text and the published weight table. They are not a live accuracy estimate and they are not a general AWS detection rate.

| Excluded status | Count |
| --- | --- |
| ERROR | 10 |
| NOT_APPLICABLE | 9 |
| UNKNOWN | 9 |

| Case | Rule | Score | Band | Class |
| --- | --- | --- | --- | --- |
| EXP-IAM-B | IAM-002 | 63 | High | permission_indicator |
| EXP-IAM-B | IAM-001 | 53 | High | misconfiguration |
| EXP-IAM-B | IAM-003 | 33 | Medium | misconfiguration |
| EXP-IAM-D | IAM-002 | 63 | High | permission_indicator |
| EXP-IAM-E | IAM-002 | 63 | High | permission_indicator |
| EXP-IAM-F | IAM-003 | 33 | Medium | misconfiguration |
| EXP-IAM-G | IAM-002 | 63 | High | permission_indicator |
| EXP-IAM-G | IAM-003 | 33 | Medium | misconfiguration |
| EXP-IAM-N | IAM-001 | 53 | High | misconfiguration |
| EXP-IAM-Q | IAM-003 | 33 | Medium | misconfiguration |

IAM-001 scores 53 High from permission 15, impact 30 and identity 8. IAM-002 scores 63 High from permission 30, impact 25 and identity 8. The permission-indicator cap of 74 does not bind. IAM-003 scores 33 Medium from permission 10, impact 15 and identity 8. No fixture adds the production component of 5. Local case-mean times range from 0.027 ms to 0.048 ms after 5 warm-up iterations and 30 measured iterations, with the sample standard deviation using n−1. That range is local Python time.

## Separation of evidence

Offline fixture time and live AWS collection time are not compared as the same measurement. The machine-learning study of 1,000 labelled profiles is not an input to these rule metrics.
