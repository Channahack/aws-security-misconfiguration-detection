# Final application validation

Validation of the Streamlit research prototype for the dissertation *Automated Detection and Risk Prioritisation of Security Misconfigurations in AWS Cloud Environments*. The dashboard was not changed in order to improve a metric. The recorded research results were recomputed from the saved models and compared with the published tables.

## Application testing

The application was launched with:

```text
python -m streamlit run app.py --server.headless true --server.port 8501
```

Python 3.12.10, Streamlit 1.67.0, scikit-learn 1.9.1.

All eight pages loaded in the browser with no Streamlit exception:

1. Security Overview
2. Model Evaluation
3. Model Comparison
4. IAM Scanner
5. Risk Prioritisation
6. Policy Explorer
7. Explainable AI
8. Methodology

## Resolution testing

Page-level horizontal scrolling means `documentElement.scrollWidth` greater than `clientWidth`.

| Page | 1366 × 768 | 1920 × 1080 | 2560 × 1440 |
| --- | --- | --- | --- |
| Security Overview | No horizontal scroll. First eight KPI labels not clipped. | No horizontal scroll. Main column 1610 px. KPI labels not clipped. | No horizontal scroll. Main column 2250 px. KPI labels not clipped. |
| Model Evaluation | No horizontal scroll. No exception. | Not measured at this exact size. | No horizontal scroll. No exception. |
| Model Comparison | No horizontal scroll. No exception. | No horizontal scroll. No exception. | No horizontal scroll. No exception. |
| IAM Scanner | Loaded at the 1150 px panel with no horizontal scroll. | Not measured at this exact size. | No horizontal scroll. No exception. |
| Risk Prioritisation | Loaded at the 1150 px panel with no horizontal scroll. | Not measured at this exact size. | No horizontal scroll. No exception. |
| Policy Explorer | Loaded at the 1150 px panel with no horizontal scroll. | Not measured at this exact size. | No horizontal scroll. No exception. |
| Explainable AI | Loaded at the 1150 px panel with no horizontal scroll. | Not measured at this exact size. | No horizontal scroll. No exception. |
| Methodology | No horizontal scroll. No clipped metric. | Not measured at this exact size. | No horizontal scroll. Gradient Boosting wording rendered. |

Every page was also opened at the browser panel size of 1150 × 1322. At that width `scrollWidth` equalled `clientWidth` and no page raised an exception. Screenshots in `screenshots/final/` were taken at that panel size so the bitmap matches the layout. An emulated 1920-pixel capture from the embedded browser duplicated the page and was discarded.

No presentation bug that required a layout redesign was found at the sizes that were measured. One wording correction was made: wildcard action and resource flags are described as not reading Allow versus Deny. The risk weights were not changed.

## Functional validation

These interactions were performed in the running application.

| Interaction | Result |
| --- | --- |
| Random Forest at threshold 0.50 | Benchmark mode. Accuracy 0.9300, precision 0.8966, recall 0.8667, F1 0.8814, TP 52, FP 6, TN 134, FN 8. Overview shows the same rates rounded to three decimals, with 200 profiles, 58 predicted misconfigured and 26 High or Critical. |
| Gradient Boosting at 0.50 | Accuracy 0.9500, precision 0.9808, recall 0.8500, F1 0.9107, TP 51, FP 1, TN 139, FN 9. The same profile scored 0.115 under Gradient Boosting and 0.000 under Decision Tree. |
| Logistic Regression at 0.50 | Accuracy 0.9450, precision 1.0000, recall 0.8167, F1 0.8991, TP 49, FP 0, TN 140, FN 11. |
| Decision Tree at 0.50 | Accuracy 0.9000, precision 0.8030, recall 0.8833, F1 0.8413, TP 53, FP 13, TN 127, FN 7. |
| Threshold | Moving Random Forest from 0.50 to 0.55 switched the banner to exploratory mode. False positives changed from 6 to 5. Returning the slider restored benchmark mode at 0.50. |
| Findings search | Searching `ml-prod-user-2681` reduced the table to 1 of 200. Accuracy stayed 0.930 and false positives stayed 6. |
| IAM Scanner detail | A held-out profile showed the prediction, uncalibrated score, heuristic points, feature table and remediation. The original policy JSON was shown on Policy Explorer. |
| Methodology wording | The page states that Random Forest is selected from cross-validation F1 and that Gradient Boosting has the highest observed held-out F1. |
| Navigation | All eight sidebar links opened the matching page. The selected model persisted across pages until a full reload, which restores the default Random Forest. |

The overview findings-row click focused the table. The inline selected-profile panel did not open on that click, so that one panel is not marked as passed in the browser. The same profile's score, risk breakdown and remediation were read on the IAM Scanner.

## CSV upload and download

Not verified in the browser. The browser tools cannot complete a file-input upload, and the download button was not opened as a saved file. The buttons are present: "Batch CSV assessment" on the IAM Scanner and "Download matching profiles" on the overview.

Pytest does exercise the validators: missing columns, an invalid file, an empty upload and rejection of pickle or joblib. Those tests passed. They are not a substitute for a manual browser upload.

Manual check:

1. Launch the dashboard and open IAM Scanner, then Batch CSV assessment.
2. Upload `02_iam_dataset.csv`. The page should score the rows. Accuracy may appear because that file has labels. It is not the held-out benchmark.
3. Upload a CSV that omits a feature column. The page should name the missing column and not score the file.
4. Upload an empty file and a `.joblib` file. Both should be rejected.
5. On Security Overview, click Download matching profiles and open the CSV. The header should include `profile_id` and `risk_score`.

## Automated tests

```text
32 passed in 1.48s
```

0 failed. 0 skipped. The suite was run after the wording edits. No test was removed or weakened.

## Research integrity

Recomputed from the saved models on the original split:

- 200 held-out profiles, 60 misconfigured, 140 compliant
- Profile-ID digest matches `c3534f3083168bd8bbe0009e090c9db2e5a002569d3ddb9fc9d179f2b033c7e4`
- The five published metric rows match the expected table to four decimal places
- Heuristic bands: Low 93, Medium 81, High 22, Critical 4

No discrepancy was found. Models, datasets, the notebook and the published result tables were not edited.

Protected-file comparison against `research_results/final_evaluation/protected_file_hashes.csv`: 37 matched, 14 differed, 0 missing. The differences are presentation and documentation files, plus two wording-only edits in `src/explanations.py` and `src/risk_engine.py`. The risk weights, cap and band edges in `src/risk_engine.py` were not changed. The models, both dataset copies, the notebook, `src/evaluation.py` and the final-evaluation CSV outputs still match.

## Remaining limitations

- Synthetic policies only. There is no live AWS validation.
- Model scores are uncalibrated. Heuristic bands are not an independently validated severity scale.
- Detecting all 26 High and Critical profiles does not validate those bands.
- CSV upload and download were not completed through the browser.
- No demonstration video was recorded. `DEMONSTRATION_SCRIPT.md` is the recording script.
- IAM Scanner, Risk Prioritisation, Policy Explorer and Explainable AI were not remeasured at exactly 1366 × 768 or 1920 × 1080. They had no page-level horizontal scroll at 1150 × 1322 or at 2560 × 1440.

## Files modified in this validation pass

- `views/methodology.py` — states the selection rule and the held-out F1 observation separately.
- `src/explanations.py`, `src/findings.py`, `src/risk_engine.py` — wildcard flags are described as not reading Effect. Weights unchanged.
- `README.md` — virtual-environment steps and pointers to the new guides.
- `REPRODUCIBILITY_GUIDE.md`, `PROJECT_FILE_INVENTORY.md`, `FINAL_APPLICATION_VALIDATION.md`, `DEMONSTRATION_SCRIPT.md` — new documents.
- `screenshots/final/` — captures of the running dashboard.

## SOC presentation redesign

The presentation layer was redesigned after the research results were already recorded. Models, datasets, the notebook, the risk formula, thresholds and published tables were not edited. The application still launches with `python -m streamlit run app.py`.

Screenshots of the running application are in `screenshots/soc_redesign/`. The earlier captures in `screenshots/final/` are the previous presentation.

Browser checks on the redesigned application:

| Check | Result |
| --- | --- |
| Eight pages | Edge captured each page at 1920 by 1080. The first risk-page capture was a loading skeleton and was replaced by a completed capture. No Streamlit traceback was shown. |
| Random Forest at 0.50 | Benchmark mode. Overview: 200 assessed, 58 predicted misconfigured, accuracy 0.930, F1 0.881, false negatives 8, High and Critical 26. |
| Logistic Regression at 0.50 | The sidebar model change kept benchmark mode. Overview updated to 49 predicted misconfigured, accuracy 0.945, F1 0.899, false negatives 11, and 0 false alarms. High and Critical stayed 26. |
| Findings search | Searching `ml-prod-user-2681` reduced the table to 1 of 200. The row showed Misconfigured, heuristic score 95 and Critical. Accuracy stayed 0.945. |
| Findings detail click | The canvas row did not open the inline detail panel in this browser session. The IAM Scanner and Policy Explorer screenshots show the same kind of profile detail, including the stored JSON. |
| Risk bands | The risk page showed Low 93, Medium 81, High 22 and Critical 4. |
| Responsive captures | Security Overview was captured at 1366 by 768, 1920 by 1080 and 2560 by 1440. 3840 by 2160 was not available. |
| CSV upload and download | The upload tab and the download button are present. A file was not sent through the browser. Pytest still covers invalid uploads. |

Recomputed after the redesign: held-out heuristic bands remain Low 93, Medium 81, High 22 and Critical 4. The maximum absolute difference against the archived risk function on those 200 profiles is 0. Held-out F1 for the four saved models matches `model_performance_comparison.csv` with a difference of 0.

Pytest after the presentation edits: 32 passed, 0 failed, 0 skipped, in 1.47 seconds. No test was removed or weakened.

## Readiness

The research results and the runnable prototype are ready for supervisor review. The dashboard is a way to inspect those results. It is not the primary research contribution. CSV upload and download still need the manual check above before they are described as browser-verified.
