# Risk prioritisation evaluation

This evaluation uses the existing heuristic in `src/risk_engine.py`, the four saved pipelines, and the same 200 held-out profiles as the completed model evaluation. It does not change weights, thresholds, models, the dataset, the notebook, the Streamlit application, or the files in `research_results/final_evaluation/`.

The held-out partition is the stratified 80/20 split already stored for this project: 200 profiles, 60 misconfigured and 140 compliant. The profile-id digest matches `HELDOUT_PROFILE_ID_SHA256`. Classifier decisions are the saved pipelines' `predict()` output, which is the default 0.50 rule. Model scores are `predict_proba` for class 1. Those scores are uncalibrated. A score of 0.80 is not an 80 percent chance of a real incident.

The script `run_risk_evaluation.py` recomputed the band counts and the Precision@K and Recall@K tables and checked them against `risk_prioritisation_results.csv` and `risk_prioritisation_metrics.csv`. The recount matches that export. The new tables add detection rates, tie records, the rule-based baseline, and the weight catalogue.

## Methodology

### Risk-scoring formula

For one profile the raw score is

```
30*A + 25*P + 20*R + 20*I(E > 0) + 10*Wr + 10*Wa + 10*(1 - M) + 5*Prod
```

`A`, `P`, `R`, `Wr`, `Wa`, `M`, and `Prod` are the binary columns `has_full_admin`, `has_public_principal`, `has_passrole_wildcard`, `has_wildcard_resource`, `has_wildcard_action`, `mfa_enabled`, and `is_prod`. `E` is `priv_esc_action_count`. `I(E > 0)` is 1 when that count is positive and 0 otherwise. The recorded score is the raw sum clipped at 100:

```
risk_score = min(100, raw sum)
```

On this held-out set the raw sum never exceeded 100, so the cap did not change any of the 200 scores. The cap still matters as a property of the formula: the eight weights sum to 130, and a profile that triggered every weight would be stored as 100.

### Factors and weights

| Factor | Condition | Points | How often it is applied |
| --- | --- | --- | --- |
| Full administrator access | `has_full_admin = 1` | 30 | once |
| Public principal | `has_public_principal = 1` | 25 | once |
| PassRole wildcard | `has_passrole_wildcard = 1` | 20 | once |
| Privilege escalation actions | `priv_esc_action_count > 0` | 20 | once, not once per action |
| Wildcard resource | `has_wildcard_resource = 1` | 10 | once |
| Wildcard action | `has_wildcard_action = 1` | 10 | once |
| MFA disabled | `mfa_enabled = 0` | 10 | once |
| Production environment | `is_prod = 1` | 5 | once |

The full catalogue, including the cap and the four bands, is in `risk_scoring_weights.csv`.

### Severity bands

| Band | Inclusive range |
| --- | --- |
| Low | 0–19 |
| Medium | 20–39 |
| High | 40–69 |
| Critical | 70–100 |

`risk_level` raises an error for a score outside 0–100. These cut points are the notebook bands. They are not an external severity standard.

### What the weights are, and what they are not

`src/risk_engine.py` states that the weights and thresholds are illustrative and are not a validated AWS severity scale. The factor text explains what each flag means in the synthetic policies. It does not record a fitted coefficient, an expert-elicitation study, or a mapping onto an AWS finding severity. The earlier experimental report describes the same scale as a teaching judgement used to sort a queue. This evaluation keeps that description. It does not supply a new rationale for the numbers 30, 25, 20, 10, or 5.

### How the heuristic sits next to the classifiers

The heuristic does not read a model prediction or a model score. A model prediction does not read the heuristic. They answer different questions:

- The classifier says whether the saved decision rule calls the profile misconfigured.
- The heuristic says how the notebook weights sort that profile for review.

They are not independent evidence. All eight risk inputs are also model inputs. `environment` is a further model input, and `is_prod` is the binary form of the production value of that same field. The model also receives twelve inputs the score ignores, listed in the critical discussion.

## Risk-band results

The 200 held-out profiles fall into Low 93, Medium 81, High 22, and Critical 4. The misconfigured class is not spread evenly.

| Band | Profiles | Actual compliant | Actual misconfigured | Misconfigured share | Score range |
| --- | --- | --- | --- | --- | --- |
| Low | 93 | 80 | 13 | 13 of 93 (14.0%) | 0–15 |
| Medium | 81 | 60 | 21 | 21 of 81 (25.9%) | 20–35 |
| High | 22 | 0 | 22 | 22 of 22 (100%) | 40–65 |
| Critical | 4 | 0 | 4 | 4 of 4 (100%) | 70–95 |

The share uses the profiles in that band as the denominator. Across the whole held-out set the denominator is 60 misconfigured profiles out of 200. Figure `figures/fig01_misconfigurations_by_risk_band.png` shows the same counts.

Detection rate in the next table is true positives divided by the actual misconfigured profiles in the band. It is not the share of every profile in the band that was flagged. Where the band contains no misconfigured profile the rate would be undefined. That does not arise here.

| Band | Misconfigured denominator | Logistic Regression | Decision Tree | Random Forest | Gradient Boosting |
| --- | --- | --- | --- | --- | --- |
| Low | 13 | 7/13 (0.538) | 9/13 (0.692) | 9/13 (0.692) | 8/13 (0.615) |
| Medium | 21 | 16/21 (0.762) | 18/21 (0.857) | 17/21 (0.810) | 17/21 (0.810) |
| High | 22 | 22/22 (1.000) | 22/22 (1.000) | 22/22 (1.000) | 22/22 (1.000) |
| Critical | 4 | 4/4 (1.000) | 4/4 (1.000) | 4/4 (1.000) | 4/4 (1.000) |

False negatives, which are the misses behind those rates, are 6, 5, 0, and 0 for Logistic Regression; 4, 3, 0, and 0 for the Decision Tree; 4, 4, 0, and 0 for Random Forest; and 5, 4, 0, and 0 for Gradient Boosting. Those four sequences sum to the models' overall false-negative counts of 11, 7, 8, and 9. Figure `figures/fig02_false_negatives_by_risk_band.png` shows the counts. Every miss is in Low or Medium.

False positives are also confined to Low and Medium: Decision Tree 7 and 6, Random Forest 0 and 6, Gradient Boosting 0 and 1. Logistic Regression has none. High and Critical contain no compliant profile, so a false positive in those bands is impossible on this split.

`risk_band_analysis.csv` holds the full cross-tabulation, including true negatives.

### Why all 26 High and Critical profiles were detected

All 26 profiles are generator-positive. None is compliant. Every one carries at least one of full administrator access, a public principal, a PassRole wildcard, or a positive privilege-escalation count, and every one has a wildcard resource. The counts inside the 26 are: wildcard resource 26, privilege-escalation count 20, wildcard action 17, PassRole 9, full admin 8, production 5, public principal 3, and account MFA disabled 3.

The lowest uncalibrated score on these 26 profiles is 0.951 for Logistic Regression, 1.000 for the Decision Tree, 0.785 for Random Forest, and 0.744 for Gradient Boosting. All four are above 0.50, so `predict()` flags every one of them.

This is not an independent check of the High and Critical cut points. Three observations explain the perfect detection without validating the scale.

First, no compliant held-out profile scores 40 or more. The highest compliant score is 35. A compliant profile in this generator can pick up wildcard action and wildcard resource from the optional explicit Deny of `s3:*` on `Resource *`, then add 10 for disabled account MFA and 5 for production. That path totals 35, which is still Medium. The heavier flags are injected on misconfigured profiles. On this split the High and Critical bands therefore contain only the positive class. Detecting every profile in those bands is the same statement as detecting every positive profile that the weights have already pushed above 39.

Second, the flags that push a score to 40 or more are columns the classifiers were trained on. The result shows that the saved models fire on profiles with those coarse flags. It does not show that an analyst-assigned severity of High would be recovered.

Third, the four-flag rule baseline flags 19 of the 26, not all 26. The seven it misses still carry a privilege-escalation count or another weighted flag that the models see and the four-flag rule ignores. Universal model detection is therefore broader than the baseline, and it is still a consequence of shared coarse features.

The rule baseline comparison below, and the false negatives in Low and Medium, are the more informative results. A queue that only reviews High and Critical would look perfect on this split and would still miss every one of the 11, 7, 8, or 9 false negatives, all of which sit at 35 points or below.

## Ranking strategies

Three rankings are compared. The order inside a tied score is `profile_id` ascending, using a stable sort. Precision@K divides the number of generator-positive profiles in the first K by K. Recall@K divides that same number by 60. Recall@K does not use the queue length as its denominator. If the queue is shorter than K, both metrics are left undefined.

1. **Heuristic risk score.** Population: all 200 held-out profiles. Order: heuristic score descending. The classifier is not used.
2. **Model misconfiguration score.** Population: all 200. Order: that model's uncalibrated class-1 score descending. The heuristic is not used.
3. **Predicted misconfigurations ranked by the heuristic.** Population: profiles that model's `predict()` called misconfigured. Order: heuristic score descending. The model score is not a sort key.

| Ranking | K | Population | Positives in top K | Precision@K | Recall@K |
| --- | --- | --- | --- | --- | --- |
| Heuristic | 10 | 200 | 10 | 1.000 | 0.167 |
| Heuristic | 20 | 200 | 20 | 1.000 | 0.333 |
| Heuristic | 50 | 200 | 34 | 0.680 | 0.567 |
| Logistic Regression score | 10 | 200 | 10 | 1.000 | 0.167 |
| Logistic Regression score | 20 | 200 | 20 | 1.000 | 0.333 |
| Logistic Regression score | 50 | 200 | 49 | 0.980 | 0.817 |
| Decision Tree score | 10 | 200 | 7 | 0.700 | 0.117 |
| Decision Tree score | 20 | 200 | 16 | 0.800 | 0.267 |
| Decision Tree score | 50 | 200 | 43 | 0.860 | 0.717 |
| Random Forest score | 10 | 200 | 10 | 1.000 | 0.167 |
| Random Forest score | 20 | 200 | 20 | 1.000 | 0.333 |
| Random Forest score | 50 | 200 | 48 | 0.960 | 0.800 |
| Gradient Boosting score | 10 | 200 | 10 | 1.000 | 0.167 |
| Gradient Boosting score | 20 | 200 | 20 | 1.000 | 0.333 |
| Gradient Boosting score | 50 | 200 | 50 | 1.000 | 0.833 |

At K=10 the maximum possible recall is 10/60 = 0.167. Heuristic, Logistic Regression, Random Forest, and Gradient Boosting all reach that ceiling. The Decision Tree does not.

| Model | Queue size | K=10 precision / recall | K=20 precision / recall | K=50 precision / recall |
| --- | --- | --- | --- | --- |
| Logistic Regression | 49 | 1.000 / 0.167 | 1.000 / 0.333 | undefined |
| Decision Tree | 66 | 1.000 / 0.167 | 1.000 / 0.333 | 0.880 / 0.733 |
| Random Forest | 58 | 1.000 / 0.167 | 1.000 / 0.333 | 0.880 / 0.733 |
| Gradient Boosting | 52 | 1.000 / 0.167 | 1.000 / 0.333 | 0.980 / 0.817 |

Logistic Regression predicts 49 misconfigurations. Precision@50 and Recall@50 are undefined for that queue. They are not replaced by a metric at K=49. Figures `figures/fig03_precision_at_k.png` and `figures/fig04_recall_at_k.png` mark that cell as not defined.

### Ties

Several cut points fall inside a tied score. The reported metrics use `profile_id` ascending. Whether a different order inside the tie would change the metric depends on the labels in the tied group.

| Ranking | K | Tied score | Profiles sharing it | Labels in the tie | Does the tie change Precision@K? |
| --- | --- | --- | --- | --- | --- |
| Heuristic | 10 | 50 | 12 | 12 misconfigured, 0 compliant | No. Any 10 of the 12 are positive. |
| Heuristic | 20 | 45 | 2 | 2 misconfigured, 0 compliant | No. |
| Heuristic | 50 | 25 | 15 | 0 misconfigured, 15 compliant | No. Whichever of these 15 fill the rest of the top 50, the hit count stays 34. |
| Decision Tree score | 10, 20, and 50 | 1.0 | 66 | 53 misconfigured, 13 compliant | Yes. The held-out tree scores are only 0 and 1, so profile ID is the entire order among the 66 predicted positives. |
| Random Forest score | 10 | 1.0 | 12 | 12 misconfigured | No. |
| Random Forest score | 20 | 0.99 | 5 | 5 misconfigured | No. |
| Gradient Boosting predicted queue | 50 | 10 | 6 | 6 misconfigured | No. |

For the Decision Tree, a different tie-break can place anywhere from 0 to 10 positives in the top 10, from 7 to 20 in the top 20, and from 37 to 50 in the top 50. Those bounds are the combinations available from 53 positives and 13 negatives. The reported figures, 7, 16, and 43 positives, are one profile-id order inside that range. They should not be read as a stable ranking quality of the tree. The tree has no graded score on this split.

Logistic Regression and Gradient Boosting probability rankings do not cut a tie at K=10, 20, or 50. Each of those cut points has a unique score.

## Rule-based baseline

The existing baseline flags a profile when any of `has_full_admin`, `has_public_principal`, `has_passrole_wildcard`, or `uses_notaction` equals 1. That is the notebook rule exposed by `rule_based_detector`. No flag was added, and the rule was not adjusted on the test profiles.

| Model | Accuracy | Precision | Recall | F1 | TP | FP | TN | FN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 0.9450 | 1.0000 | 0.8167 | 0.8991 | 49 | 0 | 140 | 11 |
| Decision Tree | 0.9000 | 0.8030 | 0.8833 | 0.8413 | 53 | 13 | 127 | 7 |
| Random Forest | 0.9300 | 0.8966 | 0.8667 | 0.8814 | 52 | 6 | 134 | 8 |
| Gradient Boosting | 0.9500 | 0.9808 | 0.8500 | 0.9107 | 51 | 1 | 139 | 9 |
| Rule-based baseline | 0.8550 | 1.0000 | 0.5167 | 0.6813 | 31 | 0 | 140 | 29 |

Precision and recall use the misconfigured class. The support is 60 positives and 140 negatives. Figure `figures/fig05_rule_baseline_versus_ml.png` compares the four rates.

The baseline has the same precision as Logistic Regression and no false positives, and it finds 31 of 60 misconfigurations rather than 49 to 53. Its F1 is 0.681, below the four learned models. The learned models are better detectors on this split. The baseline remains the relevant simple comparator, because several of the flags it uses are also the flags that dominate the heuristic.

## Critical discussion

### Misconfigured profiles with a zero risk score

Five held-out misconfigured profiles score 0. All five have account MFA enabled, and none is production, so neither of those weights fires. Their generator tags are missing condition constraints (3 profiles), missing MFA on privileged access (2), and missing encryption (1). Tag counts overlap, so these five profiles carry six tag occurrences. The score has no term for those three tags.

Logistic Regression detects none of the five. The Decision Tree detects 1, Random Forest 2, and Gradient Boosting 1. The rule baseline detects none. A zero heuristic score is not evidence that the profile is compliant, and on this split it is also a poor guide to which misconfigurations the models will catch.

### Missing encryption

The held-out set has 10 profiles tagged `missing_encryption`. All 10 are misconfigured. Their heuristic scores run from 0 to 40: 5 Low, 4 Medium, and 1 High. None of the 10 still has `has_encryption_condition = 1`. The risk formula has no encryption term, so the tag changes the score only when the injected statement happens to set some other weighted flag.

False negatives among these 10 are 5, 2, 4, and 4 for Logistic Regression, Decision Tree, Random Forest, and Gradient Boosting. The feature the model does see, `has_encryption_condition`, records that some statement mentions server-side encryption. It does not record that a particular `s3:PutObject` statement lacks that condition. A profile can be tagged for a missing encryption constraint and still be difficult to separate from compliant profiles that simply have no encryption condition either.

### Account MFA and statement MFA

The score uses `mfa_enabled`, which the generator draws as account context, independently of the policy, with a probability of about 0.85 of being enabled. The statement feature `has_mfa_condition` is true when a condition mentions `MultiFactorAuthPresent`. The score ignores that feature.

On the 200 held-out profiles, 23 have account MFA disabled and 21 have a statement MFA condition. Only 2 have both. 158 have account MFA enabled and no statement condition. All 8 profiles tagged `no_mfa_on_privileged` still have account MFA enabled, and none of them has a statement MFA condition. Two of those eight score 0. The 10-point MFA weight is therefore answering "is the account-context flag off?", not "does this privileged allow lack an MFA condition?". An analyst who treated the weight as a control finding about the policy would be reading the wrong field.

### Allow and Deny wildcards

`has_full_admin` requires Effect Allow together with Action `*` and Resource `*`. `has_wildcard_action` and `has_wildcard_resource` do not read Effect. A Deny of `s3:*` on `Resource *`, which the compliant generator adds as a transport control, sets both wildcard flags and adds 20 points.

Sixty compliant held-out profiles have a deny statement, a wildcard flag, and no full-admin flag. Their highest heuristic score is 35. The weight cannot tell that wildcard from an Allow of `s3:*`. A defensive deny raises the same 10 + 10 as an over-broad allow, and it can move a compliant profile from Low into Medium when MFA is disabled or the environment is production.

### Subjective weights

The points are fixed constants. Nothing in the project estimates them from incidents, from analyst rankings, or from a severity taxonomy. Privilege escalation adds 20 once, so three dangerous actions score the same as one. Production adds 5 to a compliant profile and to a misconfigured profile alike. On this held-out set the cap never binds, which means the relative order among these 200 profiles is the uncapped weighted sum. A different but still plausible set of points could reorder the Medium band, where 21 misconfigured and 60 compliant profiles share the range 20–35, without changing the code path of the classifiers.

There is a further mismatch between the privilege-escalation weight and the generator tag. Of the 20 High or Critical profiles with a positive privilege-escalation count, 15 do not carry the `privilege_escalation` tag. All 15 have a PassRole wildcard, a cross-account trust tag, or both (8 PassRole, 8 cross-account, 1 both). The extractor counts exact action names, and the generator's privilege-escalation list includes `iam:PassRole` and `sts:AssumeRole`. The 20 points can therefore fire because a PassRole or trust statement was injected, not because the privilege-escalation tag was chosen.

### Overlap with the model inputs

The saved feature list has 21 columns. The risk score uses 8 of them. `environment` is also a model input and is the source of `is_prod`. The model inputs that do not affect the score are `entity_type`, `num_statements`, `num_allow`, `num_deny`, `has_mfa_condition`, `has_ip_condition`, `has_encryption_condition`, `num_conditions`, `uses_notaction`, `total_action_count`, `cross_account_trust`, and `access_key_age_days`.

`uses_notaction` is one of the four baseline flags and is not a risk weight. A NotAction allow does set `has_wildcard_resource` in the generator, so it can still add 10 points through that other flag. `num_deny` would be the natural way to separate a defensive deny from an allow wildcard, and the score does not use it.

Because the score is a hand-written function of a subset of the model's inputs, a high Precision@K for the heuristic is partly a recovery of the generator's own flags. The same generator writes the flags and the label. That circularity is already noted in the experimental report. This evaluation does not remove it.

### Synthetic data, severity labels, and live AWS

The labels are assigned before the policy is written. A misconfigured profile is a compliant policy plus one, two, or three injected tags. There is no separately judged severity label. High and Critical are thresholds on the same flags that help define the positive class. Agreement between the band and the label is therefore not external validation.

Nothing in this evaluation queries a live AWS account. Account identifiers in the synthetic policies are generated strings. The results describe this constructed test partition. They do not estimate a detection rate, a precision, or a severity accuracy for production IAM.

## Practical implications for an analyst

An analyst using this score as a review queue would see the coarsest injected flags first: administrator access, public principals, PassRole, and privilege-escalation action names. On this test set the first 20 profiles in that order are all generator-positive. By K=50 the precision has fallen to 0.68, because the score 25 group is 15 compliant profiles.

The same analyst would not be shown, by the score, a missing encryption condition, a privileged allow without an MFA condition, or a sensitive allow whose conditions were stripped, unless some other weighted flag happened to be present. Five misconfigured profiles score 0. All of the models' false negatives are in Low or Medium. Restricting review to High and Critical would look successful and would drop those misses.

A wildcard flag is not, by itself, an allow of every action. Sixty compliant profiles carry a wildcard flag that the feature extractor can set from an explicit deny. The account MFA flag is not the policy's MFA condition. The model score is not a probability of an incident, and the Decision Tree score on this split is only 0 or 1.

The four learned models detect more of the 60 misconfigurations than the four-flag rule, at a cost of false positives for three of the four. Logistic Regression matches the rule's perfect precision and finds 49 rather than 31. That comparison is the right one to put in front of an analyst: the models improve recall on this synthetic test, and the heuristic is a separate, subjective sort of the same kind of flags. Neither output has been checked against a live account or against a severity judgement made independently of these flags.

## Limitations

- One held-out split of 200 synthetic profiles. No confidence interval and no second split were calculated.
- The positive label and the risk flags come from the same generator.
- The band cut points and the weights were not validated against incidents or against an analyst panel.
- No held-out profile reached the cap, so this split does not show how often clipping would reorder a queue.
- Decision Tree Precision@K and Recall@K depend on the profile-id tie-break.
- Logistic Regression Precision@50 is undefined on the predicted-positive queue because that queue has 49 profiles.
- Encryption, statement-level MFA, and Allow versus Deny are interpreted from the generator and the feature extractor. The evaluation did not re-parse every policy JSON to re-derive those flags.
- There is no live AWS confirmation.

## Future work

Future work should keep this test partition untouched. Weights should not be searched against these 200 profiles.

A useful next measurement is an analyst ranking, or an external severity label, on profiles the generator did not score. That is the missing denominator for any claim that High means high. A second measurement is a feature definition that separates Allow wildcards from Deny wildcards, and that scores statement-level MFA and encryption conditions as their own observations rather than through the account MFA flag. Calibration, or an explicit refusal to treat `predict_proba` as an incident probability, belongs with the model evaluation rather than with a new weight. A read-only sample from a real account would be a different study. It is not a small extension of these synthetic counts.

## Conclusion

The heuristic is a capped weighted sum of eight flags. On the 200 held-out profiles it places 93 profiles in Low, 81 in Medium, 22 in High, and 4 in Critical. All 26 High and Critical profiles are misconfigured, and all four models detect all 26. That result follows from the shared coarse flags and from the absence of any compliant profile at 40 points or above. It does not validate the severity scale. Every false negative is in Low or Medium, and five misconfigured profiles score zero because their tags are outside the formula.

Ranked by the heuristic, Precision@10 and Precision@20 are 1.000 and Precision@50 is 0.680. Gradient Boosting's uncalibrated score has Precision@50 of 1.000. The Decision Tree's score ranking is a tie among 66 profiles with score 1, so its Precision@K is an artefact of sorting by profile ID. Logistic Regression's predicted-positive queue is shorter than 50, so Precision@50 is undefined for that strategy.

The existing four-flag baseline reaches precision 1.000 and recall 0.517 (31 of 60). The four saved models reach recall from 0.817 to 0.883. The heuristic remains a subjective queue on a subset of the same inputs. It is not a second, independent measure of severity.

## Files produced by this evaluation

| File | Contents |
| --- | --- |
| `run_risk_evaluation.py` | Recomputes the tables and figures from the existing engine and saved models |
| `risk_band_analysis.csv` | Band counts, class mix, confusion counts, and detection rates |
| `ranking_strategy_comparison.csv` | Precision@K, Recall@K, populations, denominators, and tie records |
| `rule_based_baseline_comparison.csv` | Baseline and four models on the held-out partition |
| `risk_scoring_weights.csv` | Weights, cap, bands, and the documented status of each weight |
| `evaluation_facts.json` | Numeric trace used for the critical checks |
| `figures/fig01_misconfigurations_by_risk_band.png` | Class mix by band, 300 DPI |
| `figures/fig02_false_negatives_by_risk_band.png` | False negatives by band and model, 300 DPI |
| `figures/fig03_precision_at_k.png` | Precision@K, 300 DPI |
| `figures/fig04_recall_at_k.png` | Recall@K, 300 DPI |
| `figures/fig05_rule_baseline_versus_ml.png` | Baseline against the four models, 300 DPI |
| `figures/fig06_risk_factor_weights.png` | The eight weights, 300 DPI |
