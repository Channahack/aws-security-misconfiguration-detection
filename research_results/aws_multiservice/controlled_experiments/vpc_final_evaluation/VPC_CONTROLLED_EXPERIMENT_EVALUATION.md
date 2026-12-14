# Controlled VPC experimental evaluation

## 1. Design and claim boundary

The evaluation covers one security group, `sg-02abcab7b91af7dd5`, named `dissertation-vpc-security-lab`, in VPC `vpc-07a1eb52264a86536`, region `eu-west-2`. Five configuration states were pre-registered. EXP-VPC-A is a preserved live read of the closed group. EXP-VPC-B, EXP-VPC-C, EXP-VPC-D and EXP-VPC-E are offline configuration fixtures. The fixtures were passed to the existing `evaluate_network` and `apply_severity` functions. Those functions were not reimplemented, and their weights were not changed.

FAIL is the positive class and PASS is the negative class. The offline counts describe twelve repeated fixture assessments. The live counts describe three assessments from one read. Neither set establishes a generalisable detection accuracy for Amazon Web Services, for other security groups, or for rule shapes that were not in the registered fixtures.

The permissive fixtures were not installed on the group. No exploitation was performed. This evaluation did not call AWS. `operator_approved` in the checked-in scope file remains `false`.

## 2. Evidence classes

The live baseline and the offline fixtures are separate evidence classes. Their rows share a group identifier and a rule catalogue, and they do not share a measurement procedure. The live directory is `vpc_runs/EXP-VPC-A/20261207T231209Z`. Its evidence label is the controlled-experiment label. The fixture directories are under `vpc_offline_fixtures/`, and their evidence label states that they are offline fixtures. The existing aggregator reads `vpc_runs` and accepts only the live label, so the fixture files do not enter that aggregation.

A fifteen-row total is not reported. Adding three live assessments to twelve fixture assessments would treat two procedures as one sample.

## 3. Preserved live baseline

The seven live files were read and were not rewritten. Identity status was `authenticated` for `dissertation-scanner`, with `account_matched` true. The account identifier is not stored in the evidence. The region was `eu-west-2`. The group id, group name and VPC id matched the authorised resource. Inbound state was `none` on both the expected and observed fields. The outbound rule count was 0. Filtered `DescribeNetworkInterfaces` returned `interface_count` 0 and `verified` true. `valid_for_accuracy` was true.

| Rule | Actual | Classification | Score | Band |
| --- | --- | --- | --- | --- |
| VPC-001 | PASS | TN | none | not scored |
| VPC-002 | PASS | TN | none | not scored |
| VPC-003 | PASS | TN | none | not scored |

All four recorded API calls have outcome `success`: `get_caller_identity`, `describe_security_groups`, `describe_vpcs` and `describe_network_interfaces`. The end-to-end time in the saved summary is 1012.274 ms.

## 4. Offline fixtures

Each fixture is one in-memory rule list. EXP-VPC-B is one TCP 22 rule from `0.0.0.0/0`. EXP-VPC-C is one TCP 3389 rule from `0.0.0.0/0`. EXP-VPC-D is one protocol `-1` rule from `0.0.0.0/0`. EXP-VPC-E is an empty inbound list. Every fixture has an outbound count of 0. The registered alternative source `::/0` was not built as a second fixture. The group id on the fixture is the identifier the rules would assess. It is not a claim that the live group contained those rules.

The recorded local interval excludes one untimed warm-up call of the same two functions and excludes file writing. There is no AWS interval in the fixture timer.

| Experiment | Inbound state | VPC-001 | VPC-002 | VPC-003 | Scored findings |
| --- | --- | --- | --- | --- | --- |
| EXP-VPC-B | ssh_world | FAIL, TP, 73 High | PASS, TN | PASS, TN | VPC-001 |
| EXP-VPC-C | rdp_world | PASS, TN | FAIL, TP, 73 High | PASS, TN | VPC-002 |
| EXP-VPC-D | all_traffic_world | FAIL, TP, 73 High | FAIL, TP, 73 High | FAIL, TP, 83 Critical | VPC-001, VPC-002, VPC-003 |
| EXP-VPC-E | none | PASS, TN | PASS, TN | PASS, TN | none |

Protocol `-1` fails VPC-001 and VPC-002 as well as VPC-003 because the audited port predicates treat protocol `-1` as including port 22 and port 3389. The fixture result matches that audited behaviour. Every fixture row was valid for accuracy. No fixture row was excluded.

## 5. Offline classification

`binary_metrics` counted the twelve fixture comparison rows. An independent count of the same rows produced the same totals. The positive class is FAIL.

| Ground truth | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| FAIL | 5 | 0 |
| PASS | 0 | 7 |

| Metric | Result |
| --- | --- |
| Accuracy | 1.000 (12/12) |
| Precision | 1.000 (5/5) |
| Recall | 1.000 (5/5) |
| F1-score | 1.000 |
| Specificity | 1.000 (7/7) |
| False-positive rate | 0.000 (0/7) |
| False-negative rate | 0.000 (0/5) |
| Assessment coverage | 1.000 (12/12) |

Coverage of 12/12 means that every pre-registered fixture assessment entered the binary matrix. It does not mean that twelve resources, or the wider AWS catalogue, were covered. A within-sample rate of 1 is a point description of these twelve constructed rows.

## 6. Per-rule agreement in the offline sample

| Rule | TP | TN | FP | FN | Recall | Specificity |
| --- | --- | --- | --- | --- | --- | --- |
| VPC-001 | 2 | 2 | 0 | 0 | 1.000 (2/2) | 1.000 (2/2) |
| VPC-002 | 2 | 2 | 0 | 0 | 1.000 (2/2) | 1.000 (2/2) |
| VPC-003 | 1 | 3 | 0 | 0 | 1.000 (1/1) | 1.000 (3/3) |

Each offline rule has at least one positive ground-truth case and at least one negative case, so recall and specificity are both defined. VPC-003 has one positive case, the protocol `-1` fixture, and three negative cases.

## 7. Live baseline classification

The live matrix is reported here and is not folded into section 5.

| Ground truth | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| FAIL | 0 | 0 |
| PASS | 0 | 3 |

| Metric | Result |
| --- | --- |
| Accuracy | 1.000 (3/3) |
| Precision | undefined |
| Recall | undefined |
| F1-score | undefined |
| Specificity | 1.000 (3/3) |
| False-positive rate | 0.000 (0/3) |
| False-negative rate | undefined |
| Assessment coverage | 1.000 (3/3) |

The live state has no positive ground-truth case. Recall, precision, F1-score and the false-negative rate are therefore undefined. Undefined is a different result from zero. Specificity is defined because all three ground-truth cases are negative, and all three were assessed PASS. Accuracy of 3/3 describes those three negative assessments.

The same undefined positive-class result holds for VPC-001, VPC-002 and VPC-003 individually in the live sample. Each live rule has one true negative and no positive case.

## 8. Local processing time

Local time is the fixture interval covering construction of the rule list, `evaluate_network`, and `apply_severity`. The values below are one observation of each of the four fixtures after one untimed warm-up. Sample standard deviation uses the n−1 divisor across those four different fixtures. It describes dispersion in this set of calls. It is not an inferential interval, and it is not a repeated trial of one fixture.

| Experiment | Construction | Rule evaluation | Risk scoring | End-to-end local | Stage sum | Residual |
| --- | --- | --- | --- | --- | --- | --- |
| EXP-VPC-B | 0.003 | 0.022 | 0.026 | 0.057 | 0.051 | 0.006 |
| EXP-VPC-C | 0.001 | 0.020 | 0.021 | 0.045 | 0.042 | 0.003 |
| EXP-VPC-D | 0.001 | 0.015 | 0.022 | 0.040 | 0.038 | 0.002 |
| EXP-VPC-E | 0.001 | 0.012 | 0.018 | 0.033 | 0.031 | 0.002 |

| Measure | Mean | Median | Minimum | Maximum | Range | Sample SD |
| --- | --- | --- | --- | --- | --- | --- |
| End-to-end local | 0.044 | 0.043 | 0.033 | 0.057 | 0.024 | 0.010 |
| Fixture construction | 0.002 | 0.001 | 0.001 | 0.003 | 0.002 | 0.001 |
| Rule evaluation | 0.017 | 0.018 | 0.012 | 0.022 | 0.010 | 0.005 |
| Risk scoring | 0.022 | 0.022 | 0.018 | 0.026 | 0.008 | 0.003 |

These times are local Python observations. A later run of this generator on another machine, or on the same machine under a different load, can change them by a fraction of a millisecond. The classification counts are the stable result.

## 9. Preserved live timing

The live times below are copied from the saved summary. They were not remeasured. End-to-end time is the runner interval from the start of authentication through risk scoring. Writing the result files is outside that interval. The API duration sum adds the four recorded call durations and is a different measurement.

| Measure | Milliseconds |
| --- | --- |
| Authentication | 423.805 |
| Configuration collection | 479.592 |
| Isolation verification | 63.452 |
| Rule evaluation | 0.049 |
| Risk scoring | 0.049 |
| End-to-end | 1012.274 |
| API duration sum | 853.181 |
| End-to-end minus API sum | 159.093 |
| End-to-end minus named stages | 45.327 |

The four API durations are get_caller_identity 310.199 ms, describe_security_groups 355.693 ms, describe_vpcs 123.855 ms, describe_network_interfaces 63.434 ms. Their sum matches the saved API duration sum. No sample standard deviation is reported for the live read because there is one observation.

The live end-to-end figure and the offline local figure use different scales and different procedures. They are not a before-and-after comparison of the same work.

## 10. Risk scores

A FAIL adds `internet_exposure_confirmed` (40), the rule impact, and `resource_compute` (8). The finding class for a FAIL is `misconfiguration`, whose cap is 100. PASS rows are not scored and are not stored as zero. The fixtures do not set an environment, so the production-context weight is not added.

| Rule | Exposure | Arithmetic | Score | Band | Cap applied |
| --- | --- | --- | --- | --- | --- |
| VPC-001 | internet_ssh | 40 + impact_ssh 25 + 8 | 73 | High | no |
| VPC-002 | internet_rdp | 40 + impact_rdp 25 + 8 | 73 | High | no |
| VPC-003 | internet_all_ports | 40 + impact_all_ports 35 + 8 | 83 | Critical | no |

The recorded fixture scores match this arithmetic. EXP-VPC-B scores only VPC-001. EXP-VPC-C scores only VPC-002. EXP-VPC-D scores all three. EXP-VPC-E and the live baseline have no scored finding. The bands belong to the multi-service proposal. They are a different scale from the original IAM notebook engine. Agreement with the formula is a check that the saved score follows the configured weights. It is not an external validation of those weights.

## 11. Integrity

SHA-256 checks were taken before any evaluation file was written and again after the figures and documents were written. All 109 protected research files matched `protected_hashes_before.csv` on both passes. All 61 completed S3 files matched `s3_completed_research_hashes.csv` on both passes. All 7 preserved EXP-VPC-A files matched `vpc_exp_a_evidence_hashes.csv` on both passes. `operator_approved` remained false. Detection rules and risk weights were read and were not edited.

## 12. Figures

Eight figures are stored in `figures/` as 300 DPI PNG files and as SVG files.

1. `fig_vpc_methodology` separates the offline path from the preserved live read.
2. `fig_vpc_outcome_heatmap` shows every rule outcome, with the live column outlined.
3. `fig_vpc_confusion_matrix` draws the live matrix and the offline matrix side by side.
4. `fig_vpc_classification_performance` shows the offline rates only.
5. `fig_vpc_local_processing_time` shows the four local end-to-end observations.
6. `fig_vpc_stage_breakdown` splits those observations into construction, evaluation and scoring.
7. `fig_vpc_live_baseline_timing` shows the preserved live stages and API calls.
8. `fig_vpc_risk_transition` plots scored FAIL findings and leaves PASS states unplotted at zero.
