# Final technical acceptance report

AWS Cloud Security Intelligence dashboard, 16 pages. Acceptance audit on 10 December 2026. No AWS API call was made. The supervisor package was not overwritten. No detection rule, risk weight, model, or historical experimental file was retrained or regenerated.

## Actual test results

`python -m pytest -q` reported **223 passed in 3.84s** after the scope-wording correction. The preceding acceptance run was 219 passed in 3.74s.

Browser checks against `http://127.0.0.1:8501`:

- A three-row held-out synthetic CSV, submitted through the scanner file input at threshold 0.50, produced Compliant 0.065 Low, Compliant 0.26 Medium, and Misconfigured score 1 / risk 50 High. File-only accuracy, precision, recall, and F1 were 1.000. The page labels those figures as file-only and not the dissertation benchmark.
- A CSV missing `has_full_admin` was rejected with the missing-column error that names `has_full_admin`.
- An unreadable CSV was rejected with "The file could not be read as a CSV."
- The CloudTrail plus FAIL export contains 14 rows, all CloudTrail FAIL, 12 offline and 2 live (`2026-12-10T03:48:19Z`). Identifiers are unique. `EXP-CT-H` resource `beta` is `control_gap`, score 31, Medium.
- Held-out Random Forest at threshold 0.95: 200 assessed, 35 predicted misconfigured, 165 compliant, detection rate 17.5%, accuracy 0.875, F1 0.737, High or Critical 26, false negatives 25.
- All labelled profiles at the same threshold: 1,000 assessed, 222 predicted misconfigured, 778 compliant, detection rate 22.2%, accuracy 0.922, F1 0.851, High or Critical 146, false negatives 78.
- Both risk heuristics were selected in the browser. IAM weights are 30, 25, 20, 20, 10, 10, 10, and 5, with bands ending at 19, 39, 69, and 100. Multi-service bands are 0–9, 10–24, 25–49, 50–74, and 75–100. The page does not rank the scales against each other.
- All 16 pages loaded in research mode with no traceback.
- Missing-file behaviour was tested with an absent fixture path and a hidden-file AppTest. `research_results/combined_evaluation/COMBINED_RESEARCH_LIMITATIONS.md` is still present.
- Held-out Random Forest at threshold 0.95 now says: "This view uses the 200 held-out profiles. Those profiles were excluded from model training." The same sentence appears at threshold 0.50. The page still shows 200 assessed, 35 predicted misconfigured, 165 compliant, detection rate 17.5%, accuracy 0.875, F1 0.737, High or Critical 26, and 25 false negatives.
- All labelled profiles, at both 0.50 and 0.95, says: "This view uses all 1,000 labelled profiles, including the 800 training profiles and the 200 held-out profiles. These figures are not independent held-out performance." At 0.95 the counts remain 1,000 assessed, 222 predicted misconfigured, 778 compliant, detection rate 22.2%, accuracy 0.922, F1 0.851, High or Critical 146, and 78 false negatives. At 0.50 the same model reports 298 predicted misconfigured, 702 compliant, accuracy 0.986, and F1 0.977.

Screenshots and the downloaded CSV are in `research_results/dashboard_integration/screenshots/acceptance/`. The functional narrative is `research_results/dashboard_integration/DASHBOARD_FUNCTIONAL_TEST_REPORT.md`.

## Passed and failed acceptance checks

Passed:

- Valid CSV upload and the three predictions above.
- Invalid CSV and missing required column.
- Filtered findings download and its contents, after the resource-qualified score correction.
- IAM threshold change and the held-out metrics above.
- Switch between held-out and all labelled profiles, and the metrics above.
- Switch between the two risk heuristics by a browser click.
- The click interception on the radio and slider. Stylesheet hit targets were corrected, and both controls then changed the displayed heuristic or threshold.
- Missing-file handling without deleting research evidence.
- All 16 pages.
- Complete pytest suite, 219 passed.
- Original dataset, notebook, and model files against the publication manifest.
- Both risk engines, through the existing engine tests and the unchanged full-administrator IAM score of 30.
- Historical experimental evidence in `pre_consolidation_sha256.csv`: 398 of 403 rows match. The five that differ are the approved interface files, and their archived copies match that snapshot.
- Combined evaluation outputs: `combined_evaluation_sha256.csv`, 43 matched, 0 failed.
- Live approval flags: `approval_flags_are_false()` is true.
- No automatic AWS calls: the dashboard loader and `app.py` do not reference boto3, and the acceptance server log does not mention boto3.
- Evidence labels checked in the browser and the export, including S3 versioning text from the earlier functional pass, source-qualified live and offline rows, and undefined metrics left undefined.
- Scope wording. A threshold change no longer describes the held-out set as including training profiles. The all-labelled view is explicitly not independent held-out performance. `src/explanations.py` was not modified.

Failed:

- None remain from this correction. The earlier plain-English scope sentence was the only failed check, and the browser now shows the corrected sentences above.

## Remaining limitations

- Ten older publication files still cannot be recovered for an exact historical byte comparison: `.streamlit/config.toml`, `assets/styles.css`, `src/charts.py`, `src/ui.py`, `views/iam_scanner.py`, `views/model_comparison.py`, `views/model_evaluation.py`, `views/overview.py`, `views/policy_explorer.py`, and `views/risk_prioritisation.py`. They are documented interface changes. They are not treated as harmless by assumption. `assets/styles.css` and `src/ui.py` have since been pinned to the post-integration manifest. Their pre-integration bytes are in the dashboard backup and match the later locks.
- The IAM held-out band chart draws Critical, High, Low, Medium in alphabetical axis order. The band edges shown in the caption are Low 0–19, Medium 20–39, High 40–69, Critical 70–100. `src/charts.py` was not edited.
- The ethics approval document was not found and was not inspected. No ethics identifier is claimed.
- IAM-001, IAM-002, and IAM-003 have no live evaluation. The dashboard does not state a live IAM rule-detection accuracy.
- Undefined metrics stay undefined. CloudTrail live specificity and false-positive rate are undefined. S3-001 and S3-002 have no positive case, so their precision, recall, F1, and false-negative rate are undefined. There is no separate S3 offline cohort. There is no S3 verification timing measurement.
- Live and offline cohorts are not pooled. `EXP-EC2-A` offline and `EXP-EC2-A` live remain separate evidence.
- Preserved IAM scanner and policy-explorer pages can still show synthetic policy JSON that contains 12-digit identifiers from the synthetic dataset. The new research pages redact 12-digit sequences. Those synthetic numbers are not the live account.

## Integrity verification

Historical manifests were not rewritten. Verification does not skip the approved interface paths.

Approved post-integration manifest: `research_results/dashboard_integration/approved_post_integration_interface_manifest.csv`.

| Path | SHA-256 | Bytes |
| --- | --- | --- |
| `README.md` | `e1643ded0ce7706fe14de2a2cd8f2a40b24a2a289bd3f83a9f646ce3491df290` | 12904 |
| `app.py` | `84b9af8761262d7c1fdc83d586d147cd5d6af700b77b905b5c0ae5f1af8bdfb0` | 3114 |
| `assets/styles.css` | `f8ad1fe1a0913bdd06a07cd69bc4b27e22083bf3e8bf2e00baa34b80d50b8fd0` | 5716 |
| `src/ui.py` | `b02abed13e0574620797cd7d7e784123114a3b891e50eead2a179d39fd4f67fb` | 7121 |
| `views/overview.py` | `4ae56d3ff3da75025636fcbaaff89cd6dd86725fcb498eced8956342cefafd3c` | 9786 |

`assert_locked_row` requires those exact digests and sizes. Every other protected row must still match the historical manifest under test.

Archived pre-integration copies in `backups/dashboard_before_multiservice_20261210T041500Z/` match `pre_integration_sha256.csv`. The four interface copies also match the later locks and the combined-evaluation pre-consolidation snapshot. Those original digests include `app.py` `5c54a15eaf0cc1f2b1ea8e7c2047450d7e6c37ad2909cce9ace7ccd3738b24c2` (1927 bytes), `assets/styles.css` `0556e669c972adf999c665d80b993561ef72323ce9e5d369e9ee7bb91d0a5a07` (4979 bytes), `README.md` `6c4f0d7fbf29e327310fcd73ed744945878961a3d7c2f0774b8cf2b8e337acf9` (11973 bytes), and `src/ui.py` `fc6fc72972a012899c75026a4c927e61ce57dcac52dee1456d6bd9c21d5c5407` (7047 bytes).

The publication manifest `research_results/final_evaluation/protected_file_hashes.csv` has 51 rows: 34 match, 17 differ, 0 are missing. The 17 are the historical 16 plus `app.py`. The dataset JSON and CSV, the exploration notebook, the dataset summary, the generator, the documentation PDF, the four model files, the feature-column file, and the saved comparison tables in that manifest match.

`research_results/combined_evaluation/combined_evaluation_sha256.csv`: 43 matched, 0 failed, 0 missing. `pre_consolidation_sha256.csv`: 403 rows, 398 matched, 5 mismatched, 0 missing. The mismatched paths are the five approved interface files above. The archived `views/overview.py` still matches its pre-integration hash `6d84c3909561583074ac92ea9d6899c247a18f224a7a721adfa2345607e04f26`, 9901 bytes. `src/explanations.py` still matches the later lock `50753cdcb36f390a503b3214dbbe7a7862e078742e7f83924e4571fe77f42f19`, 17538 bytes.

`approval_flags_are_false()` is true. `research_calculation_unchanged()` is true, including the full-administrator-only IAM score of 30.

## Application launch instructions

From the project root:

```text
streamlit run app.py
```

The application serves the local machine and reads saved research files. Leave every `operator_approved` flag false, and leave `live_execution_authorised` false wherever that flag is present. Do not use "Measure prediction latency" on the model-comparison page when the saved timing sample must stay unchanged. That control times the local machine and is not the historical timing table.

The default IAM model is Random Forest, the default threshold is 0.50, and the default scope is the held-out test set. Those settings are the published comparison point. Changing the threshold or the scope recalculates the IAM pages only. It does not call AWS.

Sidebar groups: Security Intelligence at `/`; Service Assessment, Rule Catalogue, Experimental Findings, and Risk Heuristics; Combined Evaluation and Detection Time; the IAM study pages; IAM Methodology and Objective Traceability. "View 6 more" reveals the remaining sidebar links. Each page also has its own path.

## Final technical readiness decision

Technically accepted for local demonstration of the saved research.

The 16-page dashboard loads, the completed browser checks match the saved predictions and experimental rows, the pytest suite passes, and the protected research artefacts match their historical hashes except for the interface files pinned to the approved manifest. The held-out plain-English sentence now follows the selected dataset scope. Live execution remains unauthorised. The application does not call AWS. It is serving at `http://localhost:8501`.

This acceptance does not extend to a live multi-service detection-accuracy claim. The unrecovered publication bytes, the alphabetical IAM band chart, the undefined metrics, the absent ethics file, and the lack of a live IAM rule evaluation remain limitations of the research record.
