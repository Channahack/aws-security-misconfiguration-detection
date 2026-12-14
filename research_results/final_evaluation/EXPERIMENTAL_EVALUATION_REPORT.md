# Experimental evaluation report

**Dissertation title:** Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments

**Programme:** MSc Cyber Security, Coventry University

**Evaluation run:** 2026-11-21 22:59:22 UTC

**Software:** Python 3.12.10, scikit-learn 1.9.1, pandas 3.1.0, NumPy 2.5.4, matplotlib 3.11.2

This report was written by `research_results/final_evaluation/run_final_evaluation.py` from the CSV files in the same directory. The figures are the PNG files in `figures/`. The numbers are the scores of the four saved pipelines on the reconstructed held-out split, together with the training-set cross-validation summary already stored by the notebook. No performance value in this report was typed in by hand.

## 1. Introduction

The research comparison in this dissertation is between four supervised classifiers of IAM configuration profiles: logistic regression, a decision tree, a random forest, and gradient boosting. Each profile carries a synthetic binary label. The positive class is misconfigured (label = 1). The negative class is compliant (label = 0). A separate heuristic assigns an illustrative risk score and a band (Low, Medium, High, or Critical). That score ranks review urgency. It does not decide the classifier's label.

The purpose of this evaluation is to record, in one reproducible export, the held-out performance of the four saved pipelines, the training-set cross-validation summary, the profiles the models miss or flag in error, the vulnerability annotations attached to those misses, the profiles on which the four hard predictions differ, and the behaviour of the existing risk score beside those predictions. The Streamlit dashboard is a presentation layer and is outside this export.

The labels and the vulnerability annotations were produced by the dataset generator. They support retrospective analysis. They are not features of the fitted pipelines. Nothing in this report treats a held-out metric as a detection rate for a live AWS account, and nothing in it treats disagreement among the four hard labels as a calibrated uncertainty score.

## 2. Experimental setup

The notebook separated `02_iam_dataset.csv` with `train_test_split(test_size=0.20, random_state=42, stratify=label)` before any detector was scored. This script reconstructs that split through the same call. The integrity check reports 800 training profiles (240 misconfigured) and 200 held-out profiles (60 misconfigured), with 0 shared profile IDs. The SHA-256 of the sorted held-out profile IDs is `c3534f3083168bd8bbe0009e090c9db2e5a002569d3ddb9fc9d179f2b033c7e4`, which matches the digest stored for this split.

Every published classifier metric in section 6 uses these 200 held-out profiles only. The decision rule is the saved pipeline's `predict()` method, which applies the default probability threshold of 0.50. The script does not search thresholds on the test set. Precision, recall, and the positive-class F1-score use label 1 as the positive class. Macro F1 is the unweighted mean of the F1-scores of the two classes. Weighted F1 weights each class F1 by its support (140 compliant and 60 misconfigured). ROC-AUC uses `predict_proba` for class 1.

The notebook also defined a rule-based detector on four binary flags. That detector is not one of the four saved pipelines, and it is omitted from these comparison tables so the export stays on the four learning algorithms.

Figures use one colour per model when the chart compares models on a single measure: logistic regression `#0072B2`, decision tree `#E69F00`, random forest `#009E73`, and gradient boosting `#CC79A7`. Where a chart compares two or three measures, colour encodes the measure and the axis encodes the model. Heuristic bands use a separate palette because they are not model outputs.

The script hashed every project file outside `research_results/`, `__pycache__/`, and `.pytest_cache/` before the evaluation and again after the outputs were written. The two inventories matched. The table below records the hashes of the principal research files at the start of the run.

| File | SHA-256 | Bytes |
| --- | --- | --- |
| 01_IAM_Data_Exploration.ipynb | cd97af479fe0073733202ffc7dba600a1168686c97b3b0cd512bbe3db8cf85a9 | 448630 |
| 02_iam_dataset.csv | d887620d29a76c6947bca3f737825f6dc4cd7b32131d4f2db832e11bd00a912c | 127711 |
| models/decision_tree.joblib | 1de94f8e1882668bf8d6516336fc9047a25312aa7727ab980c257fee9f42ab79 | 20619 |
| models/gradient_boosting.joblib | a37357d7128149d56d89363b8d1464f3b9e1fa1fecfe2ea0fe05384bf052a375 | 143108 |
| models/logistic_regression.joblib | d3d48b148c36fc3f4bfd7e11515364ae9602c9c1c34607ca1acb0e6c7921f1d1 | 5121 |
| models/random_forest.joblib | 55c941d2d9021bac31c6d4fc23f9d2954915261df12ad0fa9bde7bdc0667f8f5 | 3549570 |
| results/four_model_cv_comparison.csv | 2c00e523d06570785b10be3996c570c86891be68755003f9a2e60be4e00059e3 | 466 |

Reproduction command, from the project root:

```text
python research_results/final_evaluation/run_final_evaluation.py
```

## 3. Dataset and preprocessing

`03_dataset_summary.json` records 1000 profiles, of which 700 are compliant and 300 are misconfigured. The summary file does not record the random seed used to build the shipped table. The generator's command-line default compliant ratio is 0.5, while the shipped balance is 700 compliant profiles out of 1,000, so this file was not produced by an unmodified default ratio. This evaluation does not regenerate the dataset and does not replace any row.

`04_generate_iam_dataset.py` assigns the binary label before it builds the policy. A compliant draw calls `make_compliant`. A misconfigured draw starts from a compliant policy and then injects one, two, or three vulnerability tags, with selection weights 0.5, 0.35, and 0.15. Some injections append extra tags as well as the tag that was drawn. Full administrator access, for example, also records `wildcard_action` and `wildcard_resource`. Tag counts are therefore overlapping descriptions, not a partition of the 300 misconfigured profiles. Profile identifiers are `uuid.uuid4()` values, which are not drawn from Python's `random` stream, so a seed does not by itself make a regenerated file byte-identical.

The saved pipelines contain the preprocessor fitted in the notebook. Numeric columns, including the binary indicators, are passed through StandardScaler. Categorical columns are passed through OneHotEncoder (handle_unknown=ignore). The numeric columns are: num_statements, num_allow, num_deny, has_wildcard_action, has_wildcard_resource, has_full_admin, has_public_principal, has_passrole_wildcard, priv_esc_action_count, has_mfa_condition, has_ip_condition, has_encryption_condition, num_conditions, uses_notaction, total_action_count, cross_account_trust, mfa_enabled, access_key_age_days, is_prod. The categorical columns are: entity_type, environment. The model matrix excludes `profile_id`, `entity_name`, `vulnerabilities`, and `label`. This script passes the original columns and does not encode them a second time.

Vulnerability strings remain available for the error analysis in sections 8 and 9. A miss rate for a tag is the share of held-out misconfigured profiles that carry that tag and that the model predicted as compliant. A profile with several tags contributes to each of those tags. That calculation happens after prediction.

## 4. Model configurations

The notebook printed scikit-learn 1.9.1 in the cell that saved the four pipelines. This run imported scikit-learn 1.9.1. The evaluation environment matches that recorded version.

Hyperparameters below are `get_params()` on the classifier step of each saved pipeline. The complete parameter dictionaries are in `model_hyperparameters.csv`. `max_depth=None` is the saved value and means the tree estimator was stored without a depth cap. No pipeline was refitted for this table.

| Model | Estimator | Parameter | Saved value |
| --- | --- | --- | --- |
| Logistic Regression | LogisticRegression | solver | lbfgs |
| Logistic Regression | LogisticRegression | penalty | deprecated |
| Logistic Regression | LogisticRegression | C | 1.0 |
| Logistic Regression | LogisticRegression | max_iter | 1000 |
| Logistic Regression | LogisticRegression | class_weight | None |
| Logistic Regression | LogisticRegression | random_state | 42 |
| Decision Tree | DecisionTreeClassifier | class_weight | balanced |
| Decision Tree | DecisionTreeClassifier | criterion | gini |
| Decision Tree | DecisionTreeClassifier | splitter | best |
| Decision Tree | DecisionTreeClassifier | max_depth | None |
| Decision Tree | DecisionTreeClassifier | min_samples_split | 2 |
| Decision Tree | DecisionTreeClassifier | min_samples_leaf | 1 |
| Decision Tree | DecisionTreeClassifier | max_features | None |
| Decision Tree | DecisionTreeClassifier | random_state | 42 |
| Random Forest | RandomForestClassifier | class_weight | balanced |
| Random Forest | RandomForestClassifier | criterion | gini |
| Random Forest | RandomForestClassifier | max_depth | None |
| Random Forest | RandomForestClassifier | min_samples_split | 2 |
| Random Forest | RandomForestClassifier | min_samples_leaf | 1 |
| Random Forest | RandomForestClassifier | max_features | sqrt |
| Random Forest | RandomForestClassifier | n_estimators | 200 |
| Random Forest | RandomForestClassifier | bootstrap | True |
| Random Forest | RandomForestClassifier | random_state | 42 |
| Gradient Boosting | GradientBoostingClassifier | criterion | deprecated |
| Gradient Boosting | GradientBoostingClassifier | max_depth | 3 |
| Gradient Boosting | GradientBoostingClassifier | min_samples_split | 2 |
| Gradient Boosting | GradientBoostingClassifier | min_samples_leaf | 1 |
| Gradient Boosting | GradientBoostingClassifier | max_features | None |
| Gradient Boosting | GradientBoostingClassifier | n_estimators | 100 |
| Gradient Boosting | GradientBoostingClassifier | learning_rate | 0.1 |
| Gradient Boosting | GradientBoostingClassifier | subsample | 1.0 |
| Gradient Boosting | GradientBoostingClassifier | loss | log_loss |
| Gradient Boosting | GradientBoostingClassifier | random_state | 42 |

Every value in the table is read from the saved estimator. A parameter that an estimator does not implement is omitted for that model. A stored value of None is the value on the object, which leaves scikit-learn's default in place for that parameter. These are the configurations that produced the exported predictions. No pipeline was refitted to fill a missing setting.

The saved value `deprecated` appears for Logistic Regression `penalty`; Gradient Boosting `criterion`. Scikit-learn 1.9 returns that sentinel from `get_params()` for arguments the installed library no longer treats as an active setting. It is not a penalty or a splitting rule that was chosen by name. The solver, `C`, tree count, learning rate, and `random_state` in the same table are the values stored on the objects.

## 5. Cross-validation results

The notebook's four-model comparison used `StratifiedKFold(n_splits=5, shuffle=True, random_state=42)` on the training partition only, with accuracy, precision, recall, and F1 as the scorers. Precision, recall, and F1 in that scoring map are the binary scores for the positive class. The notebook wrote the mean of each score and the standard deviation of the five F1 scores to `results/four_model_cv_comparison.csv`. It did not write the five fold scores.

The means and the F1 standard deviation in the table below are copied from that file. They were checked by repeating the same five-fold procedure on clones of the saved pipelines, using the 800 training profiles and `n_jobs=1`. Clones are temporary. The check compared each saved mean with the recomputed mean, and it compared the saved F1 standard deviation with NumPy's population standard deviation of the five fold F1 scores (divisor 5), which is what `ndarray.std()` returns and what the notebook cell called. The maximum absolute gap was 0. The saved summary matched the recomputation, including the population standard deviation. Fold-level scores were not in the original file. They are exported from this matching recomputation and are labelled as such.

| Model | Mean accuracy | Mean precision | Mean recall | Mean F1 | F1 standard deviation | Absolute gap vs recompute |
| --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 0.927500 | 0.984338 | 0.770833 | 0.864256 | 0.021637 | 0.000e+00 |
| Decision Tree | 0.906250 | 0.858779 | 0.825000 | 0.840535 | 0.018975 | 0.000e+00 |
| Random Forest | 0.938750 | 0.932235 | 0.858333 | 0.893468 | 0.018796 | 0.000e+00 |
| Gradient Boosting | 0.938750 | 0.972344 | 0.820833 | 0.889447 | 0.006948 | 0.000e+00 |

Ordered by mean F1, Random Forest is first at 0.893468 and Gradient Boosting is second at 0.889447. The difference is 0.004022. The leading model's F1 standard deviation is 0.018796.

Because the recomputation matched the saved summary, the five fold scores from that check are stored in `cross_validation_fold_scores.csv`. Their origin column states that they were recomputed and were not in the original export. The fold index follows `StratifiedKFold` order. The saved model files were not opened for writing; their hashes after the fold loop matched the hashes taken before it.

Figure `figures/fig04_cv_f1_comparison.png` shows the saved mean F1 values with the saved F1 standard deviation as the error bar. The vertical axis starts at zero.

## 6. Held-out test performance

The held-out set contains 200 profiles, 60 misconfigured and 140 compliant. A classifier that always predicted compliant would score an accuracy of 0.700000. Accuracy on this split should be read against that base rate. One additional correct profile changes accuracy by 0.005000. One additional true positive changes recall by 0.016667.

| Model | Accuracy | Precision | Recall | F1-score | Macro F1 | Weighted F1 | ROC-AUC | TP | TN | FP | FN |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 0.945000 | 1.000000 | 0.816667 | 0.899083 | 0.930641 | 0.943264 | 0.946786 | 49 | 140 | 0 | 11 |
| Decision Tree | 0.900000 | 0.803030 | 0.883333 | 0.841270 | 0.884139 | 0.901286 | 0.895238 | 53 | 127 | 13 | 7 |
| Random Forest | 0.930000 | 0.896552 | 0.866667 | 0.881356 | 0.915855 | 0.929655 | 0.947143 | 52 | 134 | 6 | 8 |
| Gradient Boosting | 0.950000 | 0.980769 | 0.850000 | 0.910714 | 0.937996 | 0.948909 | 0.956429 | 51 | 139 | 1 | 9 |

On positive-class F1, Gradient Boosting ranks first at 0.910714. On recall, Decision Tree ranks first at 0.883333 (7 false negatives). On precision, Logistic Regression ranks first at 1.000000 (0 false positives). These ranks describe this 200-row split. Section 12 explains why they are not used to replace the training-set selection rule.

ROC-AUC is reported because every saved pipeline implements `predict_proba`. The score is the model's own estimate of P(misconfigured). The project has no calibration curve, Platt scaling, or isotonic regression for these scores, so the AUC is a ranking summary and not evidence that a score of 0.80 is an 80 percent chance of a real misconfiguration.

On this held-out set, Decision Tree produced scores of only 0 and 1. Its ROC-AUC therefore summarises a hard classification, and any top-K list sorted by that score breaks ties by profile ID.

Figure `figures/fig01_accuracy_comparison.png` shows accuracy. Figure `figures/fig02_precision_recall_f1.png` shows precision, recall, and positive-class F1.

## 7. Confusion matrix analysis

Each confusion matrix uses the row as the generator label and the column as the prediction. The cell order in `confusion_matrices.csv` is true negative (actual 0, predicted 0), false positive (actual 0, predicted 1), false negative (actual 1, predicted 0), and true positive (actual 1, predicted 1). The four matrices are drawn with a shared colour scale in `figures/fig03_confusion_matrices.png`.

| Model | Correctly detected misconfigurations (TP) | Missed misconfigurations (FN) | False alarms (FP) | Correctly classified compliant profiles (TN) |
| --- | --- | --- | --- | --- |
| Logistic Regression | 49 | 11 | 0 | 140 |
| Decision Tree | 53 | 7 | 13 | 127 |
| Random Forest | 52 | 8 | 6 | 134 |
| Gradient Boosting | 51 | 9 | 1 | 139 |

Logistic Regression correctly detected 49 of 60 misconfigured profiles and missed 11. It raised 0 false alarms and correctly left 140 of 140 compliant profiles unflagged.

Decision Tree correctly detected 53 of 60 misconfigured profiles and missed 7. It raised 13 false alarms and correctly left 127 of 140 compliant profiles unflagged.

Random Forest correctly detected 52 of 60 misconfigured profiles and missed 8. It raised 6 false alarms and correctly left 134 of 140 compliant profiles unflagged.

Gradient Boosting correctly detected 51 of 60 misconfigured profiles and missed 9. It raised 1 false alarms and correctly left 139 of 140 compliant profiles unflagged.

The compliant class is the majority, so a low false-positive count and a high accuracy can coexist with a material number of misses. Logistic Regression recorded precision of 1 on this split, so every profile flagged by that model was labelled misconfigured. The largest false-negative count is 11 for Logistic Regression. The highest recall is 0.883333 for Decision Tree, with 13 false positives. The largest false-positive count is 13 for Decision Tree. These pairings describe this table. They are not a claim that one error pattern is acceptable in every deployment.

## 8. False-positive and false-negative analysis

`false_negative_analysis.csv` lists all 60 held-out misconfigured profiles, the four predictions, and a flag for each model that predicted compliant. That wide layout is what makes a missed profile comparable across the four algorithms. `false_positive_analysis.csv` lists held-out compliant profiles that at least one model flagged, again with all four predictions. Correctly classified compliant profiles that no model flagged are the true negatives in section 7; they are omitted from the false-positive file because they are not false alarms.

A false negative is a synthetic misconfiguration that this detector would not place in a review queue. In an operational reading, the configuration would remain unexamined by the detector. That is why a security evaluation keeps recall beside precision: the two errors load different costs. This study does not measure those costs in incidents or analyst hours. The labels are generator labels, so the false-negative count is a count of missed synthetic cases.

The next table counts, for the 60 misconfigured profiles, how many of the four models missed each profile. Zero means every model detected it.

| Models missing the profile | Misconfigured profiles |
| --- | --- |
| 0 | 49 |
| 1 | 2 |
| 2 | 0 |
| 3 | 3 |
| 4 | 6 |

49 misconfigured profiles were detected by all four models, and 6 were missed by all four. The false-positive file contains 17 compliant profiles flagged by at least one model.

Profile IDs missed by all four models (up to eight shown; the CSV lists every one): `0460cbd6-5cd1-4b48-9792-3f0721699587`, `5486a03b-fb52-4247-bad5-c47cf13205cd`, `802c540a-3e3e-482c-9cfd-dca4dcfbf891`, `8ccdb2d8-e3b5-455b-8d2b-54c7ba3a55d3`, `9d8efa46-2c40-4351-9231-b7cde159b89f`, `f7589e0d-e32f-4818-974f-8e7f81dfe435`.

| Models raising a false alarm | Compliant profiles |
| --- | --- |
| 1 | 14 |
| 2 | 3 |

Figure `figures/fig05_false_positive_false_negative.png` compares the false-positive and false-negative counts.

## 9. Vulnerability-specific analysis

The generator stores a pipe-separated annotation string on each misconfigured profile. The fitted pipelines never receive that string. The rates below are therefore a retrospective slice of the false negatives, grouped by an annotation the model did not see. They are not feature importances, and they are not proof that the model failed a particular AWS control in production.

The four categories requested for the dissertation map onto the generator tags `missing_encryption`, `wildcard_resource`, `no_mfa_on_privileged`, and `no_condition_constraints`. Every other tag present on a held-out misconfigured profile is reported on its own row under the group Other. A cell is `missed/support (miss rate)`. The support is the number of held-out misconfigured profiles carrying the tag, and it does not depend on the model. Where several tags were injected together, the same profile is in more than one row.

| Vulnerability annotation | Held-out misconfigured profiles | Logistic Regression | Decision Tree | Random Forest | Gradient Boosting |
| --- | --- | --- | --- | --- | --- |
| Missing encryption | 10 | 5/10 (0.500) | 2/10 (0.200) | 4/10 (0.400) | 4/10 (0.400) |
| Wildcard resources | 40 | 2/40 (0.050) | 2/40 (0.050) | 2/40 (0.050) | 2/40 (0.050) |
| Missing MFA on privileged access | 8 | 2/8 (0.250) | 1/8 (0.125) | 1/8 (0.125) | 1/8 (0.125) |
| Missing condition constraints | 11 | 4/11 (0.364) | 2/11 (0.182) | 1/11 (0.091) | 2/11 (0.182) |
| Cross-account trust without external ID | 11 | 0/11 (0.000) | 0/11 (0.000) | 0/11 (0.000) | 0/11 (0.000) |
| Full administrator | 8 | 0/8 (0.000) | 0/8 (0.000) | 0/8 (0.000) | 0/8 (0.000) |
| NotAction allow | 10 | 0/10 (0.000) | 0/10 (0.000) | 0/10 (0.000) | 0/10 (0.000) |
| PassRole wildcard | 8 | 0/8 (0.000) | 0/8 (0.000) | 0/8 (0.000) | 0/8 (0.000) |
| Privilege escalation | 5 | 0/5 (0.000) | 0/5 (0.000) | 0/5 (0.000) | 0/5 (0.000) |
| Public principal | 6 | 0/6 (0.000) | 0/6 (0.000) | 0/6 (0.000) | 0/6 (0.000) |
| Wildcard action | 19 | 0/19 (0.000) | 0/19 (0.000) | 0/19 (0.000) | 0/19 (0.000) |

The following union counts a profile once if it carries at least one tag outside those four named categories. It overlaps the tag rows above, because a profile can carry both a named tag and another tag. It is included so the residual annotations are visible without adding the tag rows together.

| Model | Profiles with any other tag | Missed | Miss rate |
| --- | --- | --- | --- |
| Logistic Regression | 47 | 0 | 0.000 |
| Decision Tree | 47 | 0 | 0.000 |
| Random Forest | 47 | 0 | 0.000 |
| Gradient Boosting | 47 | 0 | 0.000 |

The union miss count is 0 for every model. Every false negative therefore sits among the 13 misconfigured profiles whose annotations come only from the four named categories. The other 47 misconfigured profiles, each of which carries at least one further tag, were detected by all four models. A displayed rate of 0.000 is that measured result. It is not a missing value.

Figure `figures/fig07_vulnerability_miss_rates.png` plots the per-tag miss rates. Tags with no held-out support are omitted from the figure, and their rate is left undefined in the table rather than entered as zero.

Two coverage limits follow from the generator and should be kept next to these rates. The tag `no_mfa_on_privileged` adds an allow statement without an MFA condition; the numeric feature `mfa_enabled` is copied from the surrounding context and is not set by that tag. The tag `missing_encryption` adds an `s3:PutObject` statement without a server-side encryption condition, and it does not strip encryption conditions from statements already on the policy. A missed profile annotated with one of those tags can therefore still look ordinary on the corresponding binary feature. The annotation describes the generator's injection. It does not guarantee a unique feature pattern.

## 10. Model disagreement analysis

`model_disagreement_analysis.csv` contains the held-out profiles for which the four hard predictions are not identical. `model_predictions.csv` contains all 200 profiles and is the source of the distribution chart. Predictions agree when all four labels are equal, which is a vote count of 0 or of 4. Vote counts of 1, 2, and 3 are disagreements. The vote count is a description of four binary decisions. It was not calibrated, it was not turned into a probability, and it was not used as an input feature.

The four models agree on 178 of 200 held-out profiles and disagree on 22. The vote distribution, from zero models predicting misconfigured through to four, is 129, 17, 3, 2, 49.

| Ground truth | profiles |
| --- | --- |
| Compliant | 17 |
| Misconfigured | 5 |

| Entity type | profiles |
| --- | --- |
| role | 14 |
| user | 8 |

| Environment | profiles |
| --- | --- |
| sandbox | 10 |
| staging | 6 |
| dev | 4 |
| prod | 2 |

| Heuristic band | profiles |
| --- | --- |
| Medium | 12 |
| Low | 10 |

Of the 22 disagreements, 5 profiles carry at least one vulnerability annotation and 17 carry none. Empty annotations are expected on many compliant profiles, because the generator stores vulnerability tags for the misconfigured class.

Annotation counts below are profile counts, so a profile with two tags appears in two rows. They describe the disagreements. They do not rank real-world risk.

| Vulnerability annotation | Disagreeing profiles |
| --- | --- |
| Missing encryption | 3 |
| Missing condition constraints | 3 |
| Missing MFA on privileged access | 1 |

Figure `figures/fig08_model_disagreement_distribution.png` shows the vote distribution for all 200 profiles.

## 11. Risk prioritisation results

The heuristic is the notebook function. On a blank profile the probed weights are: full administrator access 30.0, public principal 25.0, PassRole wildcard 20.0, any positive privilege-escalation count 20.0, wildcard resource 10.0, wildcard action 10.0, MFA disabled 10.0, and production 5.0. A privilege-escalation count of 3 scores the same 20.0 points as a count of 1, so the weight is applied once. The sum of the separate weights exceeds 100, and the function caps a fully loaded profile at 100.0. Bands are Low for 0–19, Medium for 20–39, High for 40–69, and Critical for 70–100. On this held-out set the engine's bands match `pandas.cut` with edges at 19, 39, 69, and 100.

These bands are the dissertation's illustrative scale. This evaluation does not treat them as an independently validated AWS severity standard. A high band means the weighted flags on that synthetic profile add up to a high score. A model prediction of misconfigured means the classifier's decision rule fired. The two answers are stored in different columns.

| Heuristic band | Profiles | Minimum score | Maximum score |
| --- | --- | --- | --- |
| Low | 93 | 0.0 | 15.0 |
| Medium | 81 | 20.0 | 35.0 |
| High | 22 | 40.0 | 65.0 |
| Critical | 4 | 70.0 | 95.0 |

Figure `figures/fig06_risk_severity_distribution.png` shows those four counts. The next table crosses each band with each model's held-out decisions. True positives are misconfigured profiles the model flagged. False positives are compliant profiles the model flagged. False negatives are misconfigured profiles the model called compliant. The profile count in a band is the same for every model because the heuristic does not read the prediction.

| Model | Heuristic band | Profiles | TP | FP | FN | TN |
| --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | Low | 93 | 7 | 0 | 6 | 80 |
| Logistic Regression | Medium | 81 | 16 | 0 | 5 | 60 |
| Logistic Regression | High | 22 | 22 | 0 | 0 | 0 |
| Logistic Regression | Critical | 4 | 4 | 0 | 0 | 0 |
| Decision Tree | Low | 93 | 9 | 7 | 4 | 73 |
| Decision Tree | Medium | 81 | 18 | 6 | 3 | 54 |
| Decision Tree | High | 22 | 22 | 0 | 0 | 0 |
| Decision Tree | Critical | 4 | 4 | 0 | 0 | 0 |
| Random Forest | Low | 93 | 9 | 0 | 4 | 80 |
| Random Forest | Medium | 81 | 17 | 6 | 4 | 54 |
| Random Forest | High | 22 | 22 | 0 | 0 | 0 |
| Random Forest | Critical | 4 | 4 | 0 | 0 | 0 |
| Gradient Boosting | Low | 93 | 8 | 0 | 5 | 80 |
| Gradient Boosting | Medium | 81 | 17 | 1 | 4 | 59 |
| Gradient Boosting | High | 22 | 22 | 0 | 0 | 0 |
| Gradient Boosting | Critical | 4 | 4 | 0 | 0 | 0 |

Precision@K and Recall@K are reported for K = 10, 20, and 50 under three rankings. The population and the denominators are fixed in `risk_prioritisation_metrics.csv`.

1. **Heuristic risk score.** The population is all 200 held-out profiles. The order is the heuristic score descending, with `profile_id` ascending as the tie-break. The classifier is not consulted. Precision@K divides the number of generator-positive profiles in the first K by K. Recall@K divides that same number by 60, the number of misconfigured profiles in the held-out set.
2. **Model misconfiguration probability.** The population is again all 200 held-out profiles. The order is that model's `predict_proba` for class 1, descending, with `profile_id` ascending as the tie-break. The heuristic is not consulted. The denominators are the same as in the heuristic ranking. This is a property of the model score, not of the risk band.
3. **Predicted positives ranked by the heuristic.** The population is the subset the model predicted as misconfigured. The order is the heuristic score descending, with `profile_id` ascending as the tie-break. The model probability is not a sort key. Precision@K uses denominator K. Recall@K uses denominator 60, so it answers how much of the held-out misconfigured class sits inside the K highest-scoring flagged profiles. If the flagged queue is shorter than K, both metrics are left undefined and the queue length is reported. They are not replaced by a metric at a smaller K.

### Heuristic ranking

| Ranking | K | Population size | Positives in top K | Precision@K | Recall@K |
| --- | --- | --- | --- | --- | --- |
| Heuristic risk score (not a classifier) | 10 | 200 | 10 | 1.0000 | 0.1667 |
| Heuristic risk score (not a classifier) | 20 | 200 | 20 | 1.0000 | 0.3333 |
| Heuristic risk score (not a classifier) | 50 | 200 | 34 | 0.6800 | 0.5667 |

### Model-probability ranking

| Ranking | K | Population size | Positives in top K | Precision@K | Recall@K |
| --- | --- | --- | --- | --- | --- |
| Logistic Regression | 10 | 200 | 10 | 1.0000 | 0.1667 |
| Logistic Regression | 20 | 200 | 20 | 1.0000 | 0.3333 |
| Logistic Regression | 50 | 200 | 49 | 0.9800 | 0.8167 |
| Decision Tree | 10 | 200 | 7 | 0.7000 | 0.1167 |
| Decision Tree | 20 | 200 | 16 | 0.8000 | 0.2667 |
| Decision Tree | 50 | 200 | 43 | 0.8600 | 0.7167 |
| Random Forest | 10 | 200 | 10 | 1.0000 | 0.1667 |
| Random Forest | 20 | 200 | 20 | 1.0000 | 0.3333 |
| Random Forest | 50 | 200 | 48 | 0.9600 | 0.8000 |
| Gradient Boosting | 10 | 200 | 10 | 1.0000 | 0.1667 |
| Gradient Boosting | 20 | 200 | 20 | 1.0000 | 0.3333 |
| Gradient Boosting | 50 | 200 | 50 | 1.0000 | 0.8333 |

### Flagged profiles ranked by the heuristic

| Ranking | K | Population size | Positives in top K | Precision@K | Recall@K |
| --- | --- | --- | --- | --- | --- |
| Logistic Regression | 10 | 49 | 10 | 1.0000 | 0.1667 |
| Logistic Regression | 20 | 49 | 20 | 1.0000 | 0.3333 |
| Logistic Regression | 50 | 49 | not defined | not defined | not defined |
| Decision Tree | 10 | 66 | 10 | 1.0000 | 0.1667 |
| Decision Tree | 20 | 66 | 20 | 1.0000 | 0.3333 |
| Decision Tree | 50 | 66 | 44 | 0.8800 | 0.7333 |
| Random Forest | 10 | 58 | 10 | 1.0000 | 0.1667 |
| Random Forest | 20 | 58 | 20 | 1.0000 | 0.3333 |
| Random Forest | 50 | 58 | 44 | 0.8800 | 0.7333 |
| Gradient Boosting | 10 | 52 | 10 | 1.0000 | 0.1667 |
| Gradient Boosting | 20 | 52 | 20 | 1.0000 | 0.3333 |
| Gradient Boosting | 50 | 52 | 49 | 0.9800 | 0.8167 |

## 12. Model-selection justification

The selection rule already implemented for balanced performance ranks the four models by mean cross-validation F1 on the training partition and, in a tie, prefers the smaller F1 standard deviation. Under that rule the first model is Random Forest. The project's recommendation helper returns the same model and marks the basis as measured cross-validation. This export does not introduce a different rule after seeing the test table.

The held-out positive-class F1 ranks Gradient Boosting first. That fact is a property of one stratified split of 200 profiles. Using it, or using it repeatedly while adjusting the choice, would turn the confirmation partition into a tuning set. The test metrics stay in section 6 as a report of generalisation on this split. They do not overwrite the cross-validation order and they do not change the saved files.

The cross-validation gap between Random Forest and Gradient Boosting is 0.004022. The leading F1 standard deviation is 0.018796. The gap is smaller than that standard deviation. Five folds of one synthetic training partition do not establish that the same order would appear in a new sample. This evaluation does not add a paired significance test that the notebook did not run, and it does not describe the leader as statistically superior.

Precision and recall pull in different directions on these estimates. On the training-set cross-validation means, Logistic Regression has the highest precision (0.984338) and Random Forest has the highest recall (0.858333). On the held-out split, Logistic Regression has the highest precision (1.000000, 0 false positives) and Decision Tree has the highest recall (0.883333, 7 false negatives). A deployment that treats a missed misconfiguration as the more serious error has a reason to look at recall. A deployment that treats analyst workload from false alarms as the tighter constraint has a reason to look at precision. Those are different objectives. The balanced-performance rule used here is mean F1, which trades the two off inside a single score and still leaves the small cross-validation gap unresolved.

No model in this comparison is universally superior. Each ranking above names the partition and the measure that produced it. A change of measure, or a move from the training folds to this held-out split, changes which algorithm is first.

## 13. Limitations and threats to validity

**Synthetic profiles.** The 1,000 rows were assembled by a generator from service templates, random context fields, and injected statements. They are not a sample of a production AWS organisation. Class balance, 700 compliant and 300 misconfigured, is a property of the generated file. External validity to a live account is unmeasured.

**Generator procedure.** The label is chosen first. The policy is then written to match that label. A misconfigured policy is a compliant policy plus one to three injected tags, with the weights stated in section 3. Several injections also force `Resource *` or a wildcard action, and a compliant policy can itself contain an explicit deny of `s3:*` on `Resource *`. Binary wildcard features are therefore not pure indicators of the positive class. A model can do well by recovering these construction rules.

**Generator-induced patterns.** Tag co-occurrence is structural: full administrator access, PassRole wildcard, privilege escalation, cross-account trust, and NotAction allow all record `wildcard_resource` in the generator. Metrics that slice false negatives by tag inherit that overlap. `uuid.uuid4()` sits outside the seeded `random` stream, so the generator is not fully deterministic even when a seed is supplied. The shipped summary does not record the seed, and this study did not attempt to regenerate the file.

**Small held-out sample.** The confirmation set has 200 profiles and 60 positive labels, from a single `random_state=42` split. Moving one profile changes accuracy by 0.005000 and recall by 0.016667. Model order on this split is a noisy observation. Cross-validation reduces that dependence for selection, and it remains five folds of the same synthetic training partition.

**No independent AWS validation.** The pipelines were not run against a live account export, a customer policy set, or an expert-labelled sample drawn independently of this generator. The study does not call AWS and does not require credentials. A result here is a result on this table.

**Heuristic risk score.** The weights and the four bands are the notebook scale probed in section 11. They encode a teaching judgement about which flags should sort a queue. They were not fitted to incident outcomes, and this evaluation does not validate them against an external severity standard. Precision@K for the heuristic ranking measures recovery of the generator label, which is a circular check when the same generator wrote both the flags and the label.

**Uncalibrated scores.** `predict_proba` is used for ROC-AUC and for the probability ranking. No reliability diagram or calibration model is part of the saved artefacts or of this export. Decision-tree scores that take only the values 0 and 1, where that is what the held-out output shows, are hard labels stored as probabilities. They should not be read as graded confidence.

**Annotations and features.** Section 9 uses annotations the model never saw. Miss rates can stay high for a tag whose intended weakness is only partly reflected in the 21 input columns, as with privileged access lacking an MFA condition versus the separate `mfa_enabled` context flag. Global feature rankings and local explanations are outside this export. The held-out permutation file already in `results/` was not recomputed and is not a substitute for a local explanation.

**Statistical comparison.** The cross-validation standard deviation quantifies fold-to-fold movement. It is not a confidence interval for a deployment, and no hypothesis test was added in this script. Small differences in mean F1 are reported as small differences.

## 14. Conclusion

On the training-set cross-validation summary stored with the project, Random Forest has the highest mean F1 (0.893468), ahead of Gradient Boosting by 0.004022, which sits against a fold standard deviation of 0.018796. On the 200 held-out profiles, Gradient Boosting has the highest positive-class F1 (0.910714). Logistic Regression has the highest held-out precision, and Decision Tree has the highest held-out recall. The balanced-performance choice remains the cross-validation leader, with the explicit limit that this evidence does not establish statistical or universal superiority.

The error files show which misconfigured profiles each algorithm misses and which compliant profiles each one flags, including the profiles missed by every model and the profiles on which the four predictions differ. The vulnerability rates describe those misses after the fact. The risk tables keep the heuristic band separate from the classifier decision and define Precision@K and Recall@K with their populations and denominators. Together these outputs are the experimental record for the dissertation's comparison, error analysis, and risk-prioritisation discussion.

## Output files

| File | Role |
| --- | --- |
| `model_performance_comparison.csv` | Held-out metrics, confusion counts, hyperparameters, scikit-learn version |
| `confusion_matrices.csv` | Four confusion matrices in long form |
| `model_predictions.csv` | Held-out predictions and scores for all four models |
| `cross_validation_comparison.csv` | Saved training-set cross-validation means and the recompute gap |
| `cross_validation_fold_scores.csv` | Fold scores, only if the recompute matched the saved means |
| `false_negative_analysis.csv` | All 60 held-out misconfigurations, with each model's miss flag |
| `false_positive_analysis.csv` | Compliant profiles flagged by at least one model |
| `vulnerability_miss_rates.csv` | Retrospective miss rates by annotation |
| `model_disagreement_analysis.csv` | Profiles where the four hard predictions differ |
| `risk_prioritisation_results.csv` | Heuristic bands crossed with each model's errors |
| `risk_prioritisation_metrics.csv` | Precision@K and Recall@K with populations and denominators |
| `model_hyperparameters.csv` | Full `get_params()` of each saved classifier |
| `run_metadata.csv` | Split check, versions, probed risk weights |
| `protected_file_hashes.csv` | SHA-256 inventory of files this script must not change |
| `figures/fig01_accuracy_comparison.png` | Held-out accuracy |
| `figures/fig02_precision_recall_f1.png` | Held-out precision, recall, and F1 |
| `figures/fig03_confusion_matrices.png` | Four confusion matrices |
| `figures/fig04_cv_f1_comparison.png` | Cross-validation F1 with standard deviation |
| `figures/fig05_false_positive_false_negative.png` | False positives and false negatives |
| `figures/fig06_risk_severity_distribution.png` | Heuristic band counts |
| `figures/fig07_vulnerability_miss_rates.png` | Annotation-specific miss rates |
| `figures/fig08_model_disagreement_distribution.png` | Vote distribution across the four models |

