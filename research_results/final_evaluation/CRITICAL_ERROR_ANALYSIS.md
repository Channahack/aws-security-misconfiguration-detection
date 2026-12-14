# Critical error analysis

**Dissertation:** Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments

**Programme:** MSc Cyber Security, Coventry University

**Source of the counts:** `research_results/final_evaluation/` joined to `02_iam_dataset.csv` and, for the six unanimous misses, to the stored policy documents in `01_iam_dataset.json`.

This note examines errors on the existing held-out evaluation. It does not refit, retune, or replace the four saved pipelines. Predictions are the held-out outputs already stored in `model_predictions.csv`, produced by each pipeline's `predict()` rule at probability 0.50. Feature values are the 21 model inputs. Vulnerability strings are generator annotations. They were not model inputs. Where a stored policy statement is quoted, that statement is evidence about the profile the generator wrote. It is not evidence about which input caused a model to return a particular label.

An observed pattern is a value, or a set of values, that occurs on the rows named below. A causal explanation would say which input produced a prediction. This analysis does not make that second claim. No local attribution method was applied.

## 1. Scope

The held-out partition contains 200 profiles: 140 labelled compliant and 60 labelled misconfigured. Eleven of the 60 misconfigured profiles were predicted compliant by at least one model. Six of those eleven were predicted compliant by all four models. Twenty-two held-out profiles received different hard labels from the four models. Seventeen of the 22 are labelled compliant, and five are labelled misconfigured. Those five are the partial misses. The six unanimous misses are not disagreements: every model assigned them the same label, and that label was wrong.

| Model | False negatives | False positives |
| --- | ---: | ---: |
| Logistic Regression | 11 | 0 |
| Decision Tree | 7 | 13 |
| Random Forest | 8 | 6 |
| Gradient Boosting | 9 | 1 |

False-negative counts are not additive across models. The union contains 11 profiles.

## 2. Six profiles missed by all four models

Each of these profiles has a single annotation, a non-production environment, and heuristic risk of 0 or 20. On all six, the following inputs are 0: `has_full_admin`, `has_public_principal`, `has_passrole_wildcard`, `priv_esc_action_count`, `has_mfa_condition`, `has_ip_condition`, `uses_notaction`, `cross_account_trust`, and `is_prod`. On all six, `mfa_enabled` is 1. The decision-tree score is 0.0 on all six. No other held-out profile, and no training profile, has the same full 21-feature vector as any of these six. Each vector is unique in the 1,000-row table. Uniqueness of the full vector does not mean the binary flags are unusual; that comparison is in section 5.

Probabilities below are `predict_proba` for the misconfigured class, rounded to three decimal places. The exported file holds the unrounded values. All six probabilities are below 0.50, which is why `predict()` returns compliant. The largest value among the six is the random forest score 0.385 on `f7589e0d`.

| Profile | Annotation | Entity | Environment | Risk | Statements (allow/deny) | Conditions | Wildcard action | Wildcard resource | Encryption condition | LR | DT | RF | GB |
| --- | --- | --- | --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `0460cbd6-5cd1-4b48-9792-3f0721699587` | `wildcard_resource` | user | sandbox | 20 Medium | 4 (3/1) | 2 | 1 | 1 | 1 | 0.205 | 0.000 | 0.160 | 0.152 |
| `5486a03b-fb52-4247-bad5-c47cf13205cd` | `no_mfa_on_privileged` | role | dev | 0 Low | 3 (3/0) | 0 | 0 | 0 | 0 | 0.102 | 0.000 | 0.035 | 0.061 |
| `802c540a-3e3e-482c-9cfd-dca4dcfbf891` | `wildcard_resource` | user | sandbox | 20 Medium | 2 (1/1) | 1 | 1 | 1 | 0 | 0.016 | 0.000 | 0.005 | 0.023 |
| `8ccdb2d8-e3b5-455b-8d2b-54c7ba3a55d3` | `no_condition_constraints` | role | staging | 0 Low | 2 (2/0) | 0 | 0 | 0 | 0 | 0.085 | 0.000 | 0.050 | 0.112 |
| `9d8efa46-2c40-4351-9231-b7cde159b89f` | `missing_encryption` | role | sandbox | 20 Medium | 4 (3/1) | 1 | 1 | 1 | 0 | 0.319 | 0.000 | 0.185 | 0.185 |
| `f7589e0d-e32f-4818-974f-8e7f81dfe435` | `missing_encryption` | role | dev | 0 Low | 2 (2/0) | 0 | 0 | 0 | 0 | 0.060 | 0.000 | 0.385 | 0.120 |

The stored policy documents, which the models do not receive, show what those flags are summarising.

`0460cbd6` has an Allow for S3 read, put, and delete with `Resource: *` and a `StringEquals` condition, together with a Deny of `s3:*` on `Resource: *` unless transport is secure. `has_wildcard_resource` is therefore 1, and `has_encryption_condition` is 1. All four models still returned compliant. The wildcard flag was present. Its presence did not produce a positive prediction on this row.

`802c540a` has an Allow for six DynamoDB actions with `Resource: *`, and the same secure-transport Deny of `s3:*` on `Resource: *`. Both wildcard flags are 1. The random forest score is 0.005. Again, the miss is not an absent wildcard flag.

`9d8efa46` is annotated only as `missing_encryption`. The document contains an Allow of `s3:PutObject` on a named bucket with no condition, and also the secure-transport Deny on `Resource: *`. The wildcard flags are 1 because of that Deny. `has_encryption_condition` is 0. All four scores are below 0.50.

`f7589e0d` is also annotated only as `missing_encryption`. The document contains an Allow of `s3:PutObject` on a named bucket with no condition, and an RDS Allow that includes `rds:ModifyDBInstance` with no condition. No statement uses `Resource: *`. The twelve binary security flags are the quiet pattern defined in section 5. The context field records MFA as enabled.

`5486a03b` is annotated `no_mfa_on_privileged`. The injected statement allows `s3:DeleteObject` and `dynamodb:DeleteItem` on a named bucket, with no condition. The context field records MFA as enabled, so `mfa_enabled` is 1. `priv_esc_action_count` is 0. Those two delete actions are not in the generator's privilege-escalation action list, so this injection does not increment that count. The account-level MFA flag and the statement-level absence of an MFA condition point in different directions, and only the account-level flag is a model input.

`8ccdb2d8` is annotated `no_condition_constraints`. The stored document has two read Allows, for logs and EC2 describe, each on a named ARN, and no `Condition` block. `num_conditions` is 0. The stored document does not itself show a condition that was removed. For a staging profile whose actions are read-only, the generator's compliant template does not always add a condition before a later injection can strip it. The annotation can therefore be present on a document that already had no conditions.

## 3. False negatives by model and by annotation

The eleven profiles missed by at least one model are the six above plus five partial misses. Every one of the eleven has `is_prod` = 0 and has zero on `has_full_admin`, `has_public_principal`, `has_passrole_wildcard`, `uses_notaction`, `cross_account_trust`, `has_mfa_condition`, and `has_ip_condition`. Heuristic scores on these eleven rows are 0, 10, or 20 only.

| Profile | Annotation | Risk | LR | DT | RF | GB | Models missed |
| --- | --- | ---: | ---: | ---: | ---: | ---: | --- |
| `0460cbd6-5cd1-4b48-9792-3f0721699587` | `wildcard_resource` | 20 | 0 | 0 | 0 | 0 | 4 |
| `5486a03b-fb52-4247-bad5-c47cf13205cd` | `no_mfa_on_privileged` | 0 | 0 | 0 | 0 | 0 | 4 |
| `802c540a-3e3e-482c-9cfd-dca4dcfbf891` | `wildcard_resource` | 20 | 0 | 0 | 0 | 0 | 4 |
| `8ccdb2d8-e3b5-455b-8d2b-54c7ba3a55d3` | `no_condition_constraints` | 0 | 0 | 0 | 0 | 0 | 4 |
| `9d8efa46-2c40-4351-9231-b7cde159b89f` | `missing_encryption` | 20 | 0 | 0 | 0 | 0 | 4 |
| `f7589e0d-e32f-4818-974f-8e7f81dfe435` | `missing_encryption` | 0 | 0 | 0 | 0 | 0 | 4 |
| `3463a21f-ff6d-4f3c-a251-94509f9ba747` | `missing_encryption` | 20 | 0 | 1 | 0 | 0 | 3 |
| `a2c24d8f-f0e9-4bc3-967d-bd4362853e64` | `missing_encryption` | 10 | 0 | 1 | 0 | 0 | 3 |
| `d916f38b-d3db-491b-a4dc-0ef00c219ed1` | `no_condition_constraints` | 0 | 0 | 0 | 1 | 0 | 3 |
| `96a4ed56-9cd5-45eb-9e71-4d8c1c09a56a` | `missing_encryption`, `no_condition_constraints` | 20 | 0 | 1 | 1 | 1 | 1 |
| `c7c43bcb-0ab7-467f-bf5f-fd4748d6bc63` | `no_condition_constraints`, `no_mfa_on_privileged` | 0 | 0 | 1 | 1 | 1 | 1 |

Logistic regression misses all eleven. Its highest score on a miss is 0.398, on `c7c43bcb`, where the other three models score 1.0, 0.940, and 0.919. The decision tree misses seven, all with score 0.0, and it is the only model that detects `3463a21f` and `a2c24d8f`. The random forest misses eight. It is the only model that detects `d916f38b`, at a score of 0.510. Gradient boosting misses nine.

### Missing encryption

Ten held-out misconfigured profiles carry `missing_encryption`. All ten have `has_encryption_condition` = 0, including the five that every model detected. Inside this annotation, the encryption-condition flag does not separate misses from detections: it is 0 on every row.

| Outcome | Profiles | What the rows show |
| --- | ---: | --- |
| Missed by all four | 2 | `9d8efa46` (wildcard flags 1, because the stored Deny uses `Resource: *`; PutObject has no encryption condition) and `f7589e0d` (no wildcard flags; PutObject has no encryption condition) |
| Missed by three | 2 | `3463a21f` and `a2c24d8f`, both detected only by the decision tree. `a2c24d8f` is the only false negative with `mfa_enabled` = 0. Its annotation is only `missing_encryption`, and its wildcard flags are 0. |
| Missed only by logistic regression | 1 | `96a4ed56`, also annotated `no_condition_constraints`, wildcard flags 1, logistic-regression score 0.384 |
| Detected by all four | 5 | All five have `has_encryption_condition` = 0. Four also carry another tag (`wildcard_action`, `notaction_allow`, or `privilege_escalation`). One, `fb7ed10c`, carries `missing_encryption` and `no_condition_constraints` and was detected by all four, so that tag pair is not by itself a description of a miss. `96a4ed56` has the same two tags and was missed by logistic regression only. |

Miss rates on the ten profiles are 5/10 logistic regression, 2/10 decision tree, 4/10 random forest, and 4/10 gradient boosting. The decision tree's two misses are the two unanimous encryption misses.

### Wildcard resources

Forty held-out misconfigured profiles carry `wildcard_resource`. Both misses, `0460cbd6` and `802c540a`, have `has_wildcard_resource` = 1, as do the other 38. The feature records the wildcard. On these two rows the positive prediction does not follow. Miss rate is 2/40 for every model, and the two profiles are the same two for every model.

`has_wildcard_resource` is also 1 on 60 of the 140 held-out compliant profiles (42.9%). In the stored documents of the two misses, a Deny of `s3:*` on `Resource: *` is present, and `0460cbd6` additionally has an Allow on `Resource: *`. The 21 features collapse those statements into one binary flag. They do not record whether the wildcard is an Allow or a Deny.

### Missing MFA on privileged access

Eight held-out profiles carry `no_mfa_on_privileged`. All eight have `mfa_enabled` = 1 and `has_mfa_condition` = 0. The annotation and the account-level MFA flag disagree on every one of these rows. Six were detected by all four models. Those six also carry other annotations or, in the case of `b11ec465`, have `has_wildcard_resource` = 1 despite a sole `no_mfa_on_privileged` tag.

The two rows with a miss are `5486a03b`, missed by all four, and `c7c43bcb`, missed only by logistic regression. `c7c43bcb` has the quiet binary pattern defined in section 5, four allow statements, and scores 0.940 and 0.919 from the random forest and gradient boosting. The same binary flags therefore appear on a profile the tree ensembles detected and on `5486a03b`, which they missed. The count features differ between those two rows. That is an observed difference. It does not identify which count, if any, entered the decision.

Miss rates are 2/8 logistic regression and 1/8 for each of the other three models.

### Missing condition constraints

Eleven held-out profiles carry `no_condition_constraints`. All eleven have `num_conditions` = 0 and `has_encryption_condition` = 0. The condition count does not separate the four misses from the seven detections, because it is 0 throughout the group. It is also 0 on 52 of 140 held-out compliant profiles.

| Profile | Also annotated | Missed by |
| --- | --- | --- |
| `8ccdb2d8-e3b5-455b-8d2b-54c7ba3a55d3` | none | all four |
| `d916f38b-d3db-491b-a4dc-0ef00c219ed1` | none | logistic regression, decision tree, gradient boosting |
| `96a4ed56-9cd5-45eb-9e71-4d8c1c09a56a` | `missing_encryption` | logistic regression |
| `c7c43bcb-0ab7-467f-bf5f-fd4748d6bc63` | `no_mfa_on_privileged` | logistic regression |

Miss rates are 4/11 logistic regression, 2/11 decision tree, 1/11 random forest, and 2/11 gradient boosting. `d916f38b` is the random forest's true positive at 0.510. The other three models score it at 0.022, 0.000, and 0.056.

Across all four annotations, the misses that remain after the other models have voted are concentrated on profiles whose extra tags do not include `full_admin`, `public_principal`, `passrole_wildcard`, `notaction_allow`, or `privilege_escalation`. On this split the miss rate for each of those tags, taken separately, is 0 for every model: full administrator 0/8, public principal 0/6, PassRole wildcard 0/8, NotAction allow 0/10, and privilege escalation 0/5. Profiles can carry more than one tag, so those supports are not added together. A zero miss rate is not a claim that the tag caused the detection.

## 4. Twenty-two disagreements

A disagreement is a held-out profile on which the four hard labels are not identical. Vote counts of 0 and 4 are agreements. The unanimous misses are vote 0. They do not appear in this list.

| Votes for misconfigured | Who predicted misconfigured | Compliant profiles | Misconfigured profiles |
| ---: | --- | ---: | ---: |
| 3 | Decision tree, random forest, gradient boosting | 0 | 2 |
| 2 | Decision tree and random forest | 3 | 0 |
| 1 | Decision tree only | 10 | 2 |
| 1 | Random forest only | 3 | 1 |
| 1 | Gradient boosting only | 1 | 0 |
| 1 | Logistic regression only | 0 | 0 |

Logistic regression is never the sole positive prediction. Where it disagrees, it is the model that returned compliant. The decision tree is the sole positive prediction on 12 of the 22 rows.

The five misconfigured disagreements are the partial misses in section 3: `96a4ed56` and `c7c43bcb` (three models positive, logistic regression negative), `3463a21f` and `a2c24d8f` (decision tree only), and `d916f38b` (random forest only). All five annotations are drawn from missing encryption, missing MFA on privileged access, and missing condition constraints. None of the five is a wildcard-only miss. The two wildcard profiles missed by everyone are agreements on the wrong label.

The 17 compliant disagreements have empty vulnerability strings, which is how the generator records a compliant profile. Their heuristic scores are 0, 10, 20, or 25. Ten are Medium and seven are Low. None is High or Critical. Three compliant profiles, `ee23f19b`, `ef9cda26`, and `feefa71b`, are flagged by both the decision tree and the random forest and left compliant by logistic regression and gradient boosting. All three are roles with heuristic score 20. The single gradient-boosting false positive is `857c93f6`, a sandbox user with heuristic score 20.

These 22 rows show where the hard labels differ. The vote count is not a calibrated uncertainty, and it was not used as a feature.

## 5. Observable feature patterns

The comparison below uses the held-out rows only. Rates are descriptive. With six unanimous misses, a rate can move by one profile.

| Input | Missed by all four (n = 6) | Missed by at least one (n = 11) | Detected by all four (n = 49) | Held-out compliant (n = 140) |
| --- | ---: | ---: | ---: | ---: |
| `has_full_admin` = 1 | 0 | 0 | 8 | 0 |
| `uses_notaction` = 1 | 0 | 0 | 10 | 0 |
| `has_public_principal` = 1 | 0 | 0 | 6 | 0 |
| `has_wildcard_resource` = 1 | 3 | 5 | 43 | 60 |
| `has_wildcard_action` = 1 | 3 | 5 | 29 | 60 |
| `has_encryption_condition` = 1 | 1 | 1 | 7 | 32 |
| `has_mfa_condition` = 1 | 0 | 0 | 5 | 16 |
| `mfa_enabled` = 1 | 6 | 10 | 43 | 124 |
| `is_prod` = 1 | 0 | 0 | 10 | 34 |
| Median `num_statements` | 2.5 | 3 | 4 | 2 |
| Median `num_conditions` | 0.5 | 0 | 1 | 1 |

`has_full_admin` and `uses_notaction` are 0 on every compliant held-out profile and on every false negative, and they are 1 only inside the group detected by all four models. That separation is visible in the table. It does not say that either flag is the rule a given tree applied.

One binary pattern recurs. Call it the quiet pattern: all twelve binary inputs are 0 except `mfa_enabled` = 1. It covers `has_wildcard_action`, `has_wildcard_resource`, `has_full_admin`, `has_public_principal`, `has_passrole_wildcard`, `has_mfa_condition`, `has_ip_condition`, `has_encryption_condition`, `uses_notaction`, `cross_account_trust`, `mfa_enabled`, and `is_prod`.

On the held-out set this pattern occurs on 48 profiles: 43 compliant and 5 misconfigured. The five misconfigured profiles are `5486a03b`, `8ccdb2d8`, `f7589e0d`, `d916f38b`, and `c7c43bcb`. The first three were missed by all four models. `d916f38b` was detected only by the random forest. `c7c43bcb` was detected by the decision tree, the random forest, and gradient boosting. The quiet pattern is therefore shared by unanimous misses, a partial miss, a mostly detected profile, and 43 compliant profiles. It is not a signature of a miss.

In the training partition the same quiet pattern occurs on 169 profiles, of which 160 are labelled compliant and 9 are labelled misconfigured. The nine misconfigured training rows are annotated with `no_mfa_on_privileged`, `no_condition_constraints`, `missing_encryption`, or a pair of those tags. The training partition does contain positive examples of this binary pattern. Exact copies of the six unanimous-miss vectors do not occur there. This training count is a description of the feature table. The models were not re-scored on the training partition for this note.

A second binary pattern, wildcard action 1, wildcard resource 1, and encryption condition 0, with the other binary flags at the same values as `802c540a`, occurs on held-out misconfigurations that were detected by all four models (`871c8d43`, `817c58bd`, `b11ec465`, `fb7ed10c`) and on misses (`802c540a`, `9d8efa46`, `3463a21f`, `96a4ed56`). Thirty-three held-out compliant profiles share that same twelve-flag pattern. The pattern crosses the error boundary.

`0460cbd6` does not share that second pattern, because its encryption-condition flag is 1. Eight held-out compliant profiles share its twelve binary flags. No other held-out misconfiguration does.

## 6. Does the 21-feature representation capture the issues under study?

The model inputs are `entity_type`, `environment`, seven count fields (`num_statements`, `num_allow`, `num_deny`, `priv_esc_action_count`, `num_conditions`, `total_action_count`, `access_key_age_days`), and the twelve binary fields listed above. The pipelines standardise the numeric columns, including the binary flags, and one-hot encode the two categorical columns. The label and the vulnerability string are excluded. That exclusion is correct for the learning task. It also means the evaluation annotations cannot rescue a feature that does not express the injection.

The held-out counts show four gaps between an annotation and the features available to the model.

**Encryption.** Every held-out profile annotated `missing_encryption` has `has_encryption_condition` = 0. So do 108 of 140 compliant profiles. The flag records that no statement in the document contained a server-side encryption condition. It does not record that an `s3:PutObject` Allow lacks one. On `9d8efa46` the unencrypted PutObject sits beside a Deny that sets the wildcard flags. On `f7589e0d` the unencrypted PutObject is the only distinctive statement, and the binary flags match a pattern carried by 43 compliant test profiles.

**MFA on a privileged statement.** All eight held-out profiles annotated `no_mfa_on_privileged` have `mfa_enabled` = 1 and `has_mfa_condition` = 0. The model sees an enabled account MFA flag. It does not see a feature for "delete or IAM-write action without an MFA condition." `priv_esc_action_count` stays 0 when the injected actions are `s3:DeleteObject` and `dynamodb:DeleteItem`, as on `5486a03b`, because those actions are outside the generator's privilege-escalation list.

**Condition constraints.** All eleven held-out profiles annotated `no_condition_constraints` have `num_conditions` = 0. So do 52 compliant held-out profiles. For `8ccdb2d8` the stored document has no condition to point at. A count of zero does not say whether a condition was removed from a sensitive Allow or whether the template never added one.

**Wildcard resource.** The feature is sensitive enough to be 1 on both unanimous wildcard misses. It is also 1 on 60 compliant held-out profiles. In the documents inspected, Deny `s3:*` on `Resource: *` and Allow on `Resource: *` both set it. The representation does not keep those two cases apart. That is why a present wildcard flag, as on `0460cbd6` and `802c540a`, can still accompany a compliant prediction without this analysis being able to say which statement the model used.

The representation does line up with the coarser injections. On this held-out split, every profile annotated `full_admin`, `public_principal`, `passrole_wildcard`, `notaction_allow`, or `privilege_escalation` was detected by all four models. Those injections set flags that are rare or absent in the compliant class: `has_full_admin` and `uses_notaction` are 0 on all 140 compliant test profiles. The residual errors sit with the annotations whose nearest features are also common among compliant profiles, or whose nearest features describe a different fact from the annotation.

## 7. False negatives and the heuristic risk score

The heuristic is the notebook score: full administrator 30, public principal 25, PassRole wildcard 20, any privilege-escalation count 20, wildcard resource 10, wildcard action 10, MFA disabled 10, production 5, capped at 100. Bands are Low 0–19, Medium 20–39, High 40–69, and Critical 70–100. The score does not use the model probability, and the model does not use the score.

On the 200 held-out profiles the bands contain 93 Low, 81 Medium, 22 High, and 4 Critical profiles. Every High profile and every Critical profile is labelled misconfigured, and every one of those 26 profiles was predicted misconfigured by all four models. False negatives and false positives on this split are entirely inside Low and Medium.

| Model | FN in Low | FN in Medium | FN in High | FN in Critical | FN score range | FP score range |
| --- | ---: | ---: | ---: | ---: | --- | --- |
| Logistic Regression | 6 | 5 | 0 | 0 | 0 to 20 | no false positives |
| Decision Tree | 4 | 3 | 0 | 0 | 0 to 20 | 0 to 25 |
| Random Forest | 4 | 4 | 0 | 0 | 0 to 20 | 20 to 20 |
| Gradient Boosting | 5 | 4 | 0 | 0 | 0 to 20 | 20 to 20 |

Of the 13 misconfigured profiles in Low, six are missed by at least one model and seven are detected by all four. Of the 21 misconfigured profiles in Medium, five are missed by at least one model and 16 are detected by all four. The six unanimous misses contribute three zeros and three scores of 20. A score of 20 on `0460cbd6`, `802c540a`, and `9d8efa46` is the sum of the wildcard-resource weight and the wildcard-action weight. The heuristic sees those flags. The classifiers still returned compliant.

A review list restricted to High and Critical would contain 26 profiles on this split, all of them misconfigured and all of them already detected. It would omit all 11 false-negative profiles. The relationship is descriptive: the same rows are easy for these four models and high under this weighting, and the residual misses are the rows on which the weighted flags are absent or add up only to the wildcard pair. The weighting was not fitted to these errors, and this note does not treat the bands as a validated severity scale.

## 8. False positives and false negatives as security outcomes

On this test the two errors are different events.

A false negative is a generator-labelled misconfiguration placed in the compliant queue. There are 11 such profiles in the union. Six would be omitted by every model. Three of those six have heuristic score 0, so a review ordered by the heuristic would also give them no priority. The annotations on the union are missing encryption, a wildcard resource, missing MFA on a privileged statement, and missing condition constraints. In an operational reading, the configuration would not be opened because of this detector. That reading is about the decision, not about a measured incident. These labels are synthetic.

A false positive is a generator-labelled compliant profile placed in the misconfigured queue. Seventeen distinct compliant profiles are flagged by at least one model. The decision tree contributes 13 of the false-positive decisions, 10 of them alone. The random forest contributes 6, of which 3 are shared with the decision tree. Gradient boosting contributes 1. Logistic regression contributes 0. None of the 17 has `has_full_admin` or `uses_notaction` equal to 1. Ten have `has_wildcard_resource` = 1. Their heuristic bands are Low (7) and Medium (10). The extra reviews created on this split are not High or Critical findings.

The practical contrast on these 200 rows is therefore not "false alarms at critical severity versus misses at critical severity." Both error types sit at heuristic scores of 0 to 25. The High and Critical bands are, on this split, a region of agreement: 26 misconfigurations, four models, no misses, and no false alarms. The difficult region is the low-scoring residue, where compliant and subtly misconfigured profiles share binary flags.

The counts also restate the precision-recall trade-off without adding a new model. Logistic regression produces no false alarms here and misses 11 misconfigurations. The decision tree misses 7 and raises 13 false alarms. If a missed misconfiguration is the more costly event in a review workflow, the decision tree's higher recall is the relevant comparison on this split. If the cost is the number of compliant profiles sent for review, logistic regression's empty false-positive list is the relevant comparison. Neither sentence is a measured cost, and neither is a reason to retune a threshold on these 200 rows. The threshold was not changed.

## 9. Findings that could support later work

The following directions are motivated by the rows above. None of them has been implemented or tested. Reporting them is not a claim that a revised model would reduce the error counts.

1. **Separate Allow wildcards from Deny wildcards.** Sixty compliant held-out profiles have `has_wildcard_resource` = 1, and the two unanimous wildcard misses also have it. A feature that is 1 only for an Allow on `Resource: *` would describe `0460cbd6` and `802c540a` differently from a secure-transport Deny. That feature was not built, and no model was trained with it.

2. **Encode the missing control on the statement that lacks it.** `has_encryption_condition` is 0 for every missing-encryption test profile and for 108 compliant test profiles. A feature for "Allow `s3:PutObject` without an encryption condition" would match the statement on `f7589e0d` and `9d8efa46` more closely than a document-level flag. It has not been added to the 21 inputs.

3. **Separate account MFA from a missing MFA condition on a write.** All eight `no_mfa_on_privileged` test profiles have `mfa_enabled` = 1. The injected actions on `5486a03b` do not increment `priv_esc_action_count`. A statement-level feature would be a different representation. It has not been evaluated.

4. **Treat a zero condition count as a weak signal.** It is shared by all eleven `no_condition_constraints` test profiles and by 52 compliant test profiles. Any replacement feature would need a definition that is false on ordinary read-only templates such as the stored document of `8ccdb2d8`. That definition was not tested.

5. **Keep threshold and model choice off this test split.** `d916f38b` sits at a random-forest score of 0.510, and `c7c43bcb` sits at a logistic-regression score of 0.398. Adjusting 0.50 after inspecting these scores would use the confirmation set as a tuning set. A later study could choose a threshold inside the training folds and then apply it once to a held-out partition that was not used to design the features.

6. **Use the six profiles as a qualitative checklist, not as a training target.** They are a concrete catalogue of single-annotation failures under the current features. Fitting a new representation to these six identifiers, or to the 200-row test split, would invalidate the hold-out. A new representation would need to be fixed before a new split, or evaluated on data that this analysis has not used.

## 10. Limitations

The error groups are small: six unanimous misses and eleven misses in the union, inside one stratified split of 60 positive cases. One further profile would change a 2/40 wildcard miss rate and would change a 5/10 encryption miss rate. Patterns that hold inside these rows can fail on the next split.

The labels and the annotations were produced by the same generator that wrote the features. Shared patterns may be generator artefacts. In particular, a non-production read policy can receive `no_condition_constraints` without a visible condition ever having been present, and a Deny of `s3:*` on `Resource: *` sets the same wildcard flags as an overly broad Allow.

Policy text was inspected for six profiles. That inspection explains what the binary flags summarise in those documents. It was not shown to the models, and it is not a local explanation of a score. No SHAP values, permutation drops, or tree paths were computed for these individual predictions. Where two profiles share flags and receive different labels, this note records the difference in the other inputs and stops there.

The training-partition counts in section 5 describe how often a binary pattern occurs with each label. They are not test metrics. The saved models were not modified after these counts were calculated.

The heuristic bands remain an illustrative weighting. Their alignment with the easy cases on this split is not an external validation of those weights.

## 11. Discussion

The held-out errors that survive all four algorithms are six single-annotation profiles. Three are quiet in the twelve binary flags and match a pattern carried by 43 compliant test profiles and by 160 compliant training profiles. Two are wildcard misses on which the wildcard flags are already 1, including one whose stored Allow and Deny both use `Resource: *`. One is an unencrypted `s3:PutObject` beside a Deny that also sets those wildcard flags. In each case the available features either look like the compliant majority or record a fact that is coarser than the annotation.

The partial misses and the 22 disagreements sit in the same region. Logistic regression is the model that withholds the positive label when the others disagree. The decision tree is the model that most often adds a positive label, including 10 compliant profiles that nobody else flags. The five misconfigured disagreements are encryption, MFA, and condition cases, not the two wildcard profiles, which all four models missed together.

High and Critical heuristic scores coincide, on this split, with perfect detection and with no false alarms. The security residue is the Low and Medium band, where a false negative leaves a subtle synthetic misconfiguration unreviewed and a false positive adds a compliant profile to the queue. The 21-feature table is sufficient for the injections that set rare flags. It is a weak description of missing encryption, a missing MFA condition on a write, a stripped condition block, and an Allow wildcard as distinct from a Deny wildcard. Those are reasons to design a different representation. They are not results from a representation that has already been trained or compared.
