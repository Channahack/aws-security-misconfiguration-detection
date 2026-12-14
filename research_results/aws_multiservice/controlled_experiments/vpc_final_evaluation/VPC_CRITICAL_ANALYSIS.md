# Critical analysis of the controlled VPC evaluation

## What the agreement shows

The offline sample agrees with the pre-registered labels on all twelve rows: five true positives and seven true negatives, with no false positive and no false negative. That agreement is evidence that `evaluate_network` and `apply_severity`, as implemented, assign the audited labels and the configured scores to these four rule lists. EXP-VPC-D is the sharpest check. One protocol `-1` rule from `0.0.0.0/0` is expected to fail all three rules, at 73, 73 and 83. The implementation does that, which confirms the audit note that protocol `-1` includes port 22 and port 3389 for VPC-001 and VPC-002.

The live baseline agrees with its own pre-registered labels as well: three true negatives, no scored finding, zero inbound rules, zero outbound rules, and zero network interfaces at the time of the read. That result exercises authentication, collection, the isolation filter, and the empty-rule path. It does not exercise a permissive rule on the live group.

## What a within-sample rate of 1 does not show

A precision, recall, specificity and accuracy of 1.000 in the offline table is the rate on the rows that were constructed for this evaluation. The rows are dependent. Four lists were written to match four registered states of one group identifier, and three rules were applied to each list. A binomial interval for twelve independent security groups would describe a different study. This dissertation sample is a repeated-measures fixture check.

The live accuracy of 3/3 is likewise a description of three negative assessments. Because the positive ground-truth count is zero, live recall is undefined. Reporting that undefined rate as zero would invent a false-negative performance that the baseline cannot measure.

## Why the evidence classes stay apart

The live read observed an empty group through AWS APIs. The fixtures supply rule dictionaries to the same detection function without an API. Pooling them would credit the detector with live permissive detections that were not collected, and it would credit the fixtures with API and isolation evidence they do not contain. The aggregator pointed at `vpc_runs` sees the live directory only. Pointed at the fixture directory, it sees no accepted live label. That separation is the reporting rule used here.

## What a FAIL means

VPC-001, VPC-002 and VPC-003 assess inbound rule text. A FAIL is a permissive configuration on the fixture. The preserved isolation result says the live group had no attached network interface when it was closed. It does not say what would be reachable if a world-open rule were later installed, and this evaluation did not install one. A scored finding is not evidence that a workload was scanned, reached, or exploited.

## Risk scores

The scores 73 and 83 are sums of proposal weights. The misconfiguration cap of 100 does not bind. High on this scale is 50–74 and Critical is 75–100. The IAM notebook scale ends its High band at 69 and starts Critical at 70, so a score of 73 is High here and would be Critical on the notebook scale. The two scales answer different questions and are kept apart. These weights are a transparent research proposal for the multi-service rule findings. They are not the dissertation IAM notebook risk engine, they were not fitted to the IAM dataset, and they are not an externally validated severity scale. The notebook IAM engine scores one user profile with weights 30, 25, 20, 20, 10, 10, 10 and 5, and bands Low 0-19, Medium 20-39, High 40-69 and Critical 70-100. The multi-service scale scores a single rule finding from exposure, permission breadth, resource type and impact, then caps the total by finding class: contextual_indicator 24, control_gap 49, permission_indicator 74, misconfiguration 100. Its bands are Informational 0-9, Low 10-24, Medium 25-49, High 50-74 and Critical 75-100. The scales differ because they answer different questions and were not fitted to the same labelled rows. A score of 70 is Critical on the notebook scale and High on this scale. The two numbers are not the same severity.

## Local time

The fixture times sit between a few hundredths of a millisecond. They measure a warm Python call over a handful of rule dictionaries. They do not measure network delay, pagination, or the cost of `DescribeSecurityGroups`. The preserved live end-to-end time of 1012.274 ms is mostly authentication and collection. Placing the two timings on one axis would hide the local calls and would imply that the same work had been timed twice.
