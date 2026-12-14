# Dashboard functional test report

Acceptance run on 10 December 2026. The complete pytest suite reported **219 passed in 3.74s**. That count includes the earlier dashboard regressions and the acceptance additions: resource-qualified CloudTrail scores, exact hashes for the four updated interface files, archived pre-integration copies, and missing-file handling. The Security Intelligence page counts `def test_` functions at runtime, so its regression-test figure follows the suite. That figure is a test count, not a detection rate.

Streamlit was `python -m streamlit run app.py` on port 8501. The server log for that process contains the local URL and no traceback. It does not mention boto3. No AWS API call was made.

## Browser interactions

Uploads, the unreadable file, the findings export, and the 16-page sweep used Playwright with Microsoft Edge against `http://127.0.0.1:8501`, through the page file input. The threshold, scope, and risk-heuristic checks used the Cursor browser on the same application. Screenshots are in `research_results/dashboard_integration/screenshots/acceptance/`.

| Check | Result |
| --- | --- |
| Valid synthetic IAM CSV | Pass. `valid_heldout_sample.csv` (three held-out rows) was submitted on Batch CSV assessment at threshold 0.50. The page showed 3 rows assessed, 1 predicted misconfigured, and 1 High or Critical. Grid cells: `2d4c44b5-a152-41de-971d-e968dacfd3e0` Compliant, score 0.065, Low; `570da35e-9912-48da-b86d-96f57115f219` Compliant, score 0.26, Medium; `567b42bd-4c3b-4101-81c6-1a279def0caf` Misconfigured, score 1, risk 50, High. File-only accuracy, precision, recall, and F1 were 1.000. The page states those metrics are for this file only and are not the dissertation benchmark. |
| Missing required column | Pass. The same rows without `has_full_admin` produced: "The table is missing columns the model was trained with: has_full_admin." |
| Unreadable CSV | Pass. `unreadable.csv` produced: "The file could not be read as a CSV. Export a plain comma-separated table and try again." |
| Findings export | Pass. Service CloudTrail and status FAIL. The downloaded `filtered_experimental_findings.csv` has 14 data rows. Every row is CloudTrail and FAIL. Twelve are `offline_fixture` and two are `live_aws` (`EXP-CT-LIVE`, observation `2026-12-10T03:48:19Z`). Source identifiers are unique. No 12-digit account identifier is present. `EXP-CT-H` / `CT-001` / `beta` is `control_gap`, score 31, Medium. |
| IAM threshold | Pass for the numbers. Held-out Random Forest at 0.95: 200 assessed, 35 predicted misconfigured, 165 compliant, detection rate 17.5%, accuracy 0.875, F1 0.737, High or Critical 26, false negatives 25. The badge reads Held-out test set, threshold 0.95, Exploratory mode. The orange banner says the threshold is 0.95 rather than 0.50. |
| Held-out and full-dataset scope | Pass. With the threshold left at 0.95, All labelled profiles showed 1,000 assessed, 222 predicted misconfigured, 778 compliant, detection rate 22.2%, accuracy 0.922, F1 0.851, High or Critical 146, false negatives 78. The banner says the scope includes the 800 training profiles. |
| Risk heuristics | Pass. The multi-service radio was selected in the browser and showed bands Informational 0–9, Low 10–24, Medium 25–49, High 50–74, Critical 75–100, with the saved component weights. Switching back selected the IAM notebook heuristic and showed weights 30, 25, 20, 20, 10, 10, 10, and 5. The page says the two scales are not ranked against each other. |
| Control overlay | Resolved. The full-viewport browser overlay does not receive clicks. The controls that intercepted the click were Streamlit's inner radio and slider elements. `assets/styles.css` now leaves the radio label and the range input as the hit targets. Both heuristic radios and the threshold control then changed the session. |
| Missing file | Pass. `COMBINED_RESEARCH_LIMITATIONS.md` was not deleted. `require_file` on the absent fixture path raises `FileNotFoundError`. An AppTest of the objective page, with only that filename hidden, shows "No limitation text was invented." An isolated probe on port 8502 showed the same missing-path error and that the original limitations file was still present. |
| All 16 pages | Pass. `/`, `/service-assessment`, `/rule-catalogue`, `/experimental-findings`, `/risk-heuristics`, `/combined-evaluation`, `/detection-time`, `/iam-overview`, `/model-evaluation`, `/model-comparison`, `/iam-scanner`, `/iam-risk`, `/policy-explorer`, `/explainable-ai`, `/methodology`, and `/objective-traceability` loaded with research mode visible and no traceback. |

## Defect corrected during this audit

The findings loader keyed a risk score by evidence, experiment, and rule only. For `EXP-CT-H`, a later PASS outcome on the same rule replaced the FAIL score for resource `beta`. The first filtered export therefore showed that FAIL as unscored. The key now includes the resource identifier. After a server restart, the retained export shows `control_gap`, 31, Medium, and every FAIL row in the 181-row table has a score. Pytest covers the `EXP-CT-H` beta row.

## Scope sentence

The held-out explanation no longer says that training profiles are included when only the threshold changes. At held-out and 0.95 the paragraph says the view uses the 200 held-out profiles and that those profiles were excluded from model training. The counts stay 200 assessed, 35 predicted misconfigured, accuracy 0.875, and F1 0.737. At all labelled profiles the paragraph says the view uses all 1,000 labelled profiles, including the 800 training profiles and the 200 held-out profiles, and that the figures are not independent held-out performance. The same scope sentence is used at 0.50 and 0.95. `src/explanations.py` was not edited. The presentation is `present_security_summary` in the dashboard layer, called from `views/overview.py`. That page is pinned in the approved interface manifest.

## Screenshots

`research_results/dashboard_integration/screenshots/acceptance/` contains the upload, missing-column, unreadable-file, filtered-findings, threshold, all-profiles, both risk-heuristic, and missing-file captures, plus `browser_check_report.json` and `filtered_experimental_findings.csv`.
