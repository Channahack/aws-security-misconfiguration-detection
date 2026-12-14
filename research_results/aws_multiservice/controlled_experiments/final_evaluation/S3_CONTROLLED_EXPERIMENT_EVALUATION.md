# Controlled S3 experimental evaluation

## 1. Design and claim boundary

The evaluation uses three completed read-only runs against one general-purpose bucket, `dissertation-security-lab-20261207`, in `eu-west-2`. The runs are `EXP-S3-A` (versioning Disabled), `EXP-S3-B` (versioning Enabled) and `EXP-S3-C` (versioning Suspended). Each run assessed S3-001, S3-002 and S3-003. The nine results are repeated assessments of that bucket, not nine independent resources.

FAIL is the positive class and PASS is the negative class. The pooled counts below describe this repeated-measures sample. They do not establish a generalisable detection accuracy for Amazon Web Services, for other buckets, or for rules that were not placed in a failing state.

The scanner remained read-only. No object body was read, and no exploitation was performed. This offline evaluation did not call AWS and did not rerun the experiments. `operator_approved` in the checked-in scope file remains `false`.

## 2. Evidence verification

The source directories are:

- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-A/20261207T004303Z`
- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-B/20261207T005014Z`
- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-C/20261207T010635Z`

Each directory contains six evidence files. Identity status was `authenticated` for `dissertation-scanner`, with `account_matched` true. The account identifier is not stored in the evidence. The region was `eu-west-2`, the bucket name matched the authorised research bucket, the observation status was `observed`, and `valid_for_accuracy` was true with an empty invalid-reason field. Expected versioning matched observed versioning in every run.

Every pre-specified verification check matched the value parsed from the saved evidence. The source files were not altered to produce that agreement.

| Experiment | Versioning | S3-001 | S3-002 | S3-003 | Score | Band | End-to-end (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| EXP-S3-A | Disabled | PASS | PASS | FAIL | 18 | Low | 1528.840 |
| EXP-S3-B | Enabled | PASS | PASS | PASS | none | not scored | 1473.575 |
| EXP-S3-C | Suspended | PASS | PASS | FAIL | 18 | Low | 2909.882 |

SHA-256 hashes of these eighteen files were taken before the tables and figures were written and again after writing. The two sets match. The hash list is in `evidence_inventory.csv`.

## 3. Classification

The existing aggregator was executed without a change to its counting rule. It accepts a row only when the run is marked valid for accuracy and the classification is TP, TN, FP or FN. An independent count of the nine saved comparison rows produced the same pooled counts. No assessment was excluded.

| Ground truth | Scanner FAIL | Scanner PASS |
| --- | --- | --- |
| FAIL | 2 | 0 |
| PASS | 0 | 7 |

The pooled counts are 2 true positives, 7 true negatives, 0 false positives and 0 false negatives.

| Metric | Result |
| --- | --- |
| Accuracy | 1.000 (9/9) |
| Precision | 1.000 (2/2) |
| Recall | 1.000 (2/2) |
| F1-score | 1.000 |
| Specificity | 1.000 (7/7) |
| False-positive rate | 0.000 (0/7) |
| False-negative rate | 0.000 (0/2) |
| Assessment coverage | 9/9 repeated assessments |

Coverage of 9/9 means that every pre-registered repeated assessment entered the binary matrix. It does not mean that nine resources, or the wider AWS catalogue, were covered. A within-sample rate of 1 is a point description of these nine rows. It is not a claim of perfect detection outside this bucket and these three states.

## 4. Per-rule agreement

| Rule | TP | TN | FP | FN | Recall | Specificity | Agreement |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S3-001 | 0 | 3 | 0 | 0 | undefined | 1.000 (3/3) | 3/3 |
| S3-002 | 0 | 3 | 0 | 0 | undefined | 1.000 (3/3) | 3/3 |
| S3-003 | 2 | 1 | 0 | 0 | 1.000 (2/2) | 1.000 (1/1) | 3/3 |

S3-003 was the only rule with positive ground-truth cases: Disabled and Suspended were expected failures, and Enabled was an expected pass. Both failures were detected and the enabled state was cleared, so recall for S3-003 is defined.

S3-001 and S3-002 had no positive ground-truth case. Positive-class recall is therefore undefined for those rules, as are the false-negative rate, precision and F1-score. Undefined is not the same quantity as zero. Specificity is defined for both rules because each had three negative ground-truth cases, and all three were assessed PASS. Agreement between the expected label and the scanner label was complete for every rule in this sample.

## 5. Detection time

End-to-end time is the runner interval from the start of authentication through the end of risk scoring. The saved timer definition states that writing the result files is excluded. The sum of API durations is a different measurement: it adds the elapsed time of the recorded calls and does not include local work between those calls.

For the three runs, end-to-end time minus the API duration sum was EXP-S3-A 135.651 ms, EXP-S3-B 141.170 ms, EXP-S3-C 136.384 ms. That gap is local processing inside the end-to-end interval, not a second copy of the API time.

| Measure | Mean | Median | Minimum | Maximum | Range | Sample SD |
| --- | --- | --- | --- | --- | --- | --- |
| End-to-end | 1970.766 | 1528.840 | 1473.575 | 2909.882 | 1436.307 | 813.768 |
| Authentication | 448.750 | 442.958 | 424.394 | 478.899 | 54.505 | 27.710 |
| Configuration collection | 1495.224 | 1059.878 | 1021.289 | 2404.504 | 1383.215 | 787.696 |
| Rule evaluation | 0.055 | 0.055 | 0.053 | 0.056 | 0.003 | 0.002 |
| Risk scoring | 0.043 | 0.045 | 0.040 | 0.045 | 0.005 | 0.003 |
| Inter-stage residual | 26.694 | 26.379 | 25.906 | 27.796 | 1.890 | 0.984 |
| API duration sum | 1833.031 | 1393.189 | 1332.405 | 2773.498 | 1441.093 | 815.035 |

All values are milliseconds. The sample standard deviation uses the n−1 divisor. With three observations it is a description of dispersion, not evidence of a stable latency distribution and not a significance test.

Configuration collection accounted for EXP-S3-A 69.326%, EXP-S3-B 69.307%, EXP-S3-C 82.632% of end-to-end time. Local rule evaluation and risk scoring remained below one millisecond in every run. The inter-stage residual, which is the part of the end-to-end timer not assigned to the four named stages, was EXP-S3-A 25.906 ms, EXP-S3-B 27.796 ms, EXP-S3-C 26.379 ms. In the runner that residual contains client construction and the versioning-validity check. It is similar across the three runs and does not account for the longer third run.

The measured interval excludes result-file writing, as stated by the saved timer definition. MFA credential acquisition, the manual console changes, and analyst reading time are not fields in the execution summary, so they sit outside the measured interval.

### API durations

| Operation | EXP-S3-A | EXP-S3-B | EXP-S3-C | C minus A | Outcome class |
| --- | --- | --- | --- | --- | --- |
| s3 get_bucket_encryption | 38.980 | 38.147 | 735.575 | 696.595 | success |
| s3 get_bucket_policy_status | 27.874 | 30.258 | 204.422 | 176.548 | error (not_found) |
| s3 get_bucket_acl | 29.878 | 28.434 | 140.026 | 110.148 | success |
| s3 get_public_access_block | 293.760 | 293.298 | 398.549 | 104.789 | success |
| s3 get_bucket_versioning | 31.954 | 31.637 | 125.559 | 93.605 | success |
| s3control get_public_access_block | 298.608 | 289.463 | 380.593 | 81.985 | error (not_found) |
| s3 get_bucket_location | 297.114 | 273.173 | 374.698 | 77.584 | success |
| sts get_caller_identity | 333.437 | 311.255 | 369.150 | 35.713 | success |
| s3 get_bucket_policy | 41.584 | 36.740 | 44.926 | 3.342 | error (not_found) |

The outcome class of each operation was the same in all three runs: successful calls remained successful, and the three `not_found` responses remained `not_found`. There was no `access_denied` outcome and no unexpected error class. The longer Experiment C collection time is therefore visible in the recorded elapsed times, not in a new failure mode.

The largest increase from Experiment A to Experiment C was `get_bucket_encryption` (696.595 ms; 38.980 ms to 735.575 ms). Other S3 reads were also slower in Experiment C, while `get_bucket_policy` stayed close to the earlier runs. No network-level cause is inferred from these durations. Three observations are not sufficient to separate a transient service delay from a stable difference.

`not_found` on `get_bucket_policy_status`, `get_bucket_policy` and the account `get_public_access_block` is the expected sign of a missing configuration. The configuration evidence records `policy_absent` true with a null policy error, and account Block Public Access `absent` true with a null error. Those responses are not permission failures.

## 6. Risk prioritisation

Both versioning failures were recorded as finding class `control_gap`, priority score 18 and band Low. The cap field is blank on both rows, so the class cap was not applied. Experiment B recorded no scored finding: all three rules are PASS and the priority band is `not_scored`. Enabling versioning removed the finding. Suspending versioning caused the same finding to reappear.

The unchanged multi-service configuration assigns `resource_data` = 10 and `impact_s3_versioning` = 8. Their sum is 18. The `control_gap` cap is 49, which is above 18, so the formula score remains 18. That score falls in the Low band (10–24). The recorded scores match this calculation. The calculation was read from the current configuration; the weights were not changed.

A control gap is a missing recovery control. The rule text states that disabled or suspended versioning is not, by itself, an exploitable vulnerability. The score of 18 must not be read as confirmation that the bucket was exploited or exposed.

These weights are a transparent research proposal for the multi-service rule findings. They are not the dissertation IAM notebook risk engine, they were not fitted to the IAM dataset, and they are not an externally validated severity scale.

The notebook IAM engine scores one user profile with weights 30, 25, 20, 20, 10, 10, 10 and 5, and bands Low 0-19, Medium 20-39, High 40-69 and Critical 70-100. The multi-service scale scores a single rule finding from exposure, permission breadth, resource type and impact, then caps the total by finding class: contextual_indicator 24, control_gap 49, permission_indicator 74, misconfiguration 100. Its bands are Informational 0-9, Low 10-24, Medium 25-49, High 50-74 and Critical 75-100. The scales differ because they answer different questions and were not fitted to the same labelled rows. A score of 70 is Critical on the notebook scale and High on this scale. The two numbers are not the same severity.

The weights and bands are a heuristic proposal. This experiment does not externally validate them. The multi-service scale is separate from the original IAM notebook risk engine, and a Low band on one scale is not a Low band on the other.

## 7. Public access, encryption and carried-forward labels

In every run the four bucket Block Public Access flags were true, the bucket policy was absent, no public ACL grant was recorded, and the encryption algorithm was AES256. S3-001 passed because the bucket block was fully enabled and neither a public policy nor a public ACL grant was present. The absent account-level block is consulted by the rule when a public grant exists. No such grant was present, so the pass decision did not depend on an account-level block.

The pre-registered PASS labels for S3-001 and S3-002 in Experiments B and C were assumptions carried forward from Experiment A, and Experiment B had itself carried them forward from the earlier operator review. Those labels were not independently re-verified by the versioning screenshots. The scanner did collect public-access and encryption evidence during each run, and that collected evidence agreed with the carried-forward labels. Agreement on a carried-forward negative label is weaker evidence than agreement on a control that was independently re-observed.

## 8. Later console screenshot

The file `research_results/aws_multiservice/evidence/S3/EXP_S3_04_Secure_Configuration_Restored.png` is present (SHA-256 `56a75f1a62ffaea317beb455d951da23cf64ea5fa0a51fe287d0251e82ebbf65`). Visual inspection of that console screenshot shows: Properties tab for bucket dissertation-security-lab-20261207; AWS Region Europe (London) eu-west-2; Creation date December 7, 2026, 00:25:53 (UTC+00:00); Bucket Versioning Enabled; Multi-factor authentication (MFA) delete Disabled; ABAC status Disabled; User-defined tags (3): Environment = Research, Experiment = S3-Versioning, Project = Dissertation; An informational console note about tagging API actions is visible and is not a recorded permission failure. The same screenshot does not show: Block Public Access; bucket policy; ACL grants; default encryption; Object Lock; stored object count; static website hosting; transfer acceleration; a scanner execution or an AWS API response. Restoration was not verified through an AWS API call, and the screenshot is not a fourth experimental run.

## 9. Figures

The figures are stored in `figures/` as 300 DPI PNG files and as SVG files.

1. `fig_s3_methodology` — experimental method.
2. `fig_s3_outcome_heatmap` — expected and actual outcomes.
3. `fig_s3_confusion_matrix` — pooled confusion matrix.
4. `fig_s3_classification_performance` — counts and within-sample rates.
5. `fig_s3_end_to_end_time` — end-to-end comparison.
6. `fig_s3_stage_breakdown` — stage composition.
7. `fig_s3_api_latency` — API elapsed times.
8. `fig_s3_versioning_risk_transition` — versioning state and finding transition.

Each figure is labelled as a repeated-measures sample of one bucket.
