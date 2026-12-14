# Research integrity verification

This note records the comparison behind the stored-hash difference for `src/risk_engine.py` that `DETECTION_TIME_EVALUATION.md` reported, and the review of three unsupported claims in that same report. The risk engine was not edited to restore the historical hash. No model was retrained, and no published metric table was replaced.

## 1. What was compared

Git is not available for this project. `git` is not on the command path, and the project directory has no `.git` folder, so there is no commit history to walk.

The historical copy used here is the earliest file whose bytes match the protected manifest. `research_results/final_evaluation/protected_file_hashes.csv` records `src/risk_engine.py` as SHA-256 `748effb822d960aee71dfb9c3d937005dd59095b5e29bab3d548c337b0f0041f` and 8,120 bytes. That digest and size match the archive member `desertation'/src/risk_engine.py` inside `E:\desertation' (2).zip`. The archive stores that member's timestamp as 2026-11-21 21:24:38. That timestamp is the value written into the zip. It is not a verified commit time.

The current file, left unchanged by this check, is SHA-256 `feb6886b585f392f01665049a60199e9aceb1be357e5f6561a83af7948f99be4` and 8,152 bytes.

Later supervisor archives already contain the current file, not the protected one. Each of `E:\dashboard.zip`, `E:\dashboard_previous.zip`, and `E:\dashboard_before_detection_time_evaluation.zip` has `dashboard/05_Complete_Project/src/risk_engine.py` at the current digest and 8,152 bytes, with a stored member timestamp of 2026-11-27 23:50:52. Those packages are later copies. They are not an earlier protected version.

The notebook `01_IAM_Data_Exploration.ipynb` still matches its stored manifest hash. It was not re-executed for this check. Its Step 12 function uses the same arithmetic as both copies of `calculate_iam_risk`: full administrator access 30, public principal 25, PassRole wildcard 20, privilege-escalation count greater than zero adds 20 once, wildcard resource 10, wildcard action 10, MFA disabled 10, production 5, then `clip(upper=100)`. The notebook then assigns bands with `pd.cut` bins `[-1, 19, 39, 69, 100]` and labels Low, Medium, High, Critical. For scores from 0 to 100 those edges match `risk_level`, which uses `<= 19`, `<= 39`, `<= 69`, and otherwise Critical, with scores above 100 rejected before banding and with the score function capping at 100.

## 2. The only source difference

Both files are 186 lines. A unified diff of the archived bytes against the current file has one changed line, inside `RISK_WEIGHTS`:

- Archived detail: `A statement allows an action of * or a service-wide :* action.`
- Current detail: `A statement uses * or a service-wide :* action. Effect is not read, so Deny can set this flag.`

The column name stays `has_wildcard_action`, the weight stays 10, and the factor title stays `Wildcard action`. `calculate_iam_risk`, `risk_level`, `risk_levels`, the numeric weights, the privilege-escalation term, the MFA term, the production term, `clip(upper=100)`, and the `LEVELS` edges are the same text in both files. The changed string is the `detail` field that `explain_risk_factors` returns for display. It is not an input to the score.

On all 1,000 profiles, the list of contributing factor titles and point values is identical between the two implementations. The detail text differs for 466 profiles, which is exactly the number of profiles with `has_wildcard_action` equal to 1. Those 466 profiles still receive 10 points for that factor.

## 3. Weights, thresholds, and the score cap

| Term | Archived | Current |
| --- | --- | --- |
| Full administrator access | 30 | 30 |
| Public principal | 25 | 25 |
| PassRole wildcard | 20 | 20 |
| Privilege-escalation count greater than zero | 20, added once | 20, added once |
| Wildcard resource | 10 | 10 |
| Wildcard action | 10 | 10 |
| MFA disabled | 10 | 10 |
| Production | 5 | 5 |
| Score cap | 100 | 100 |
| Low | 0 to 19 | 0 to 19 |
| Medium | 20 to 39 | 20 to 39 |
| High | 40 to 69 | 40 to 69 |
| Critical | 70 to 100 | 70 to 100 |

## 4. Held-out scores, bands, and ranking

There is no saved per-profile risk-score table from the original evaluation. The profile-level comparison is therefore the archived function against the current function, on the same held-out rows. The published comparison is the aggregate tables that were exported.

On the 200 held-out profiles:

- Every score matches. The maximum absolute difference is 0.0.
- Every band matches.
- Both implementations give Low 93, Medium 81, High 22, and Critical 4.
- The score ranges inside those bands are Low 0 to 15, Medium 20 to 35, High 40 to 65, and Critical 70 to 95. Those ranges match `research_results/risk_evaluation/risk_band_analysis.csv`.

Ordering by `risk_score` descending and `profile_id` ascending is identical between the two implementations. Recomputing the heuristic ranking from the current scores reproduces `research_results/final_evaluation/risk_prioritisation_metrics.csv` and the heuristic rows of `research_results/risk_evaluation/ranking_strategy_comparison.csv`:

| K | Positives in top K | Precision@K | Recall@K | Score at K | Profiles sharing that score |
| --- | --- | --- | --- | --- | --- |
| 10 | 10 | 1.00 | 0.1667 | 50 | 12 |
| 20 | 20 | 1.00 | 0.3333 | 45 | 2 |
| 50 | 34 | 0.68 | 0.5667 | 25 | 15 |

The same order equality holds for the predicted-positive queues, which use the saved models at threshold 0.50 and then the heuristic score. Queue sizes are Logistic Regression 49, Decision Tree 66, Random Forest 58, and Gradient Boosting 52. Where the exported table defines Precision@K, the recomputed positives, precision, and recall match. Logistic Regression at K=50 remains undefined because that queue has 49 profiles, which is what the export already records.

## 5. All 1,000 profiles

The same two functions were applied to the full 1,000-row table. Every score matches, the maximum absolute difference is 0.0, every band matches, and the `profile_id` order under the same tie-break matches.

The shared full-table band counts are Low 474, Medium 380, High 122, and Critical 24. These counts compare the two implementations. They are not the held-out result, and they were not previously published as the held-out distribution. The held-out distribution remains Low 93, Medium 81, High 22, and Critical 4.

## 6. Review of the detection-time report

`DETECTION_TIME_EVALUATION.md` was checked for claims about perceived waiting time, real-world AWS collection latency, and statistical significance. The measured tables and figures were not changed. The generator `run_detection_time_evaluation.py` was edited in the same places so a later prose regeneration would not restore the withdrawn sentences. The benchmark was not re-run.

Withdrawn statements:

- An analyst "spends far longer" reading a policy, and the choice among detectors "will not be noticed as waiting time." Reading time and perceived waiting were not measured.
- A real account review "would be dominated by collection" through authentication, pagination, download, and simulation. Those steps were not timed, so the report cannot say that they would dominate.
- Local model waiting is "negligible beside the collection work a live account would require." Collection latency was not measured, so that comparison is unsupported.
- Adding DNS, TLS, IAM API latency, throttling, and pagination "would change both the magnitude and the ranking" of an end-to-end scan. Those times were not measured, and the report does not claim that they would reorder the detectors.

Statements that remain, because they do not assert those conclusions:

- The report already said that no AWS API was called and that local assessment latency and live AWS scanning latency are different measurements.
- Section 6 still reports that the mean plus or minus one sample standard deviation for the rule and the decision tree did not overlap on this run. That sentence now states that the observation is a description of this run, not a hypothesis test and not a claim of statistical significance.
- The comparison of the Random Forest and Gradient Boosting cross-validation F1 gap with the forest's standard deviation of 0.0188 remains a description of the published cross-validation figures. It is not a significance test.
- Section 14 still says that no paired statistical test was added. It now also says that the report does not claim a statistically significant difference between detectors.

## 7. Unresolved limitations

- There is no Git history. The archived zip member is the earliest located byte-for-byte match to the protected hash, not a commit that can be dated independently of the zip timestamp.
- The current supervisor zip and the pre-detection-time backup already store the current risk engine. They cannot supply an older copy.
- No original per-profile score export was found. Profile-level equality is against the archived implementation. Agreement with the original evaluation is through the published band counts, score ranges, and ranking tables.
- The wildcard-action detail string does change the explanation text shown for 466 profiles. Restoring the historical hash would also restore that older sentence. That edit was not made, because the scoring results do not depend on it.
- The notebook's `pd.cut` bands were checked against the function edges and against the published held-out counts. The notebook was not executed again.
- The full-table band counts in section 5 exist only as this comparison. They must not be substituted for the held-out distribution.
