# Historical hash discrepancy audit

The older IAM publication manifest is `research_results/final_evaluation/protected_file_hashes.csv` (51 rows). It was not overwritten. Before this dashboard integration, 16 of those rows did not match the current files. The other 35 rows matched, including the dataset, the exploration notebook, the four saved model files, and `tests/test_risk_engine.py`.

None of the 16 discrepancies changes a research calculation. The full-administrator-only sample still scores 30 under `calculate_iam_risk`, and the multi-service methodology note is unchanged. The integration was allowed to continue on that basis.

The later locks (`backups/pre_aws_multiservice_20261206/protected_hashes_before.csv`, the 330-row EC2 integrity manifest, and both organisation manifests) matched the tree immediately before the dashboard edits, including the 16 files that already differed from the older publication list. Those later locks were not rewritten. After the dashboard edits, exactly four paths differ from them: `README.md`, `app.py`, `assets/styles.css`, and `src/ui.py`.

## Classification of the 16 publication discrepancies

| Path | Class | Basis |
| --- | --- | --- |
| `src/risk_engine.py` | Documented helper change | The only unified-diff hunk is the `has_wildcard_action` description. The weight remains 10. `calculate_iam_risk` was not in the diff. Exact previous bytes were recovered from the backup zip. |
| `src/data_loader.py` | Documented helper change | The diff adds readers for saved metric tables. Those readers do not rescore profiles. Exact previous bytes were recovered. |
| `src/explanations.py` | Documented helper change | The wording now says the wildcard flags do not read `Effect`, so a `Deny` statement can set them. No weight change. Exact previous bytes were recovered. |
| `README.md` | Documented interface change | Documentation text. Exact previous bytes were recovered. This dashboard then edited the file again to record the new navigation. |
| `views/explainable_ai.py` | Documented interface change | Page text from the earlier SOC redesign. Exact previous bytes were recovered. |
| `views/methodology.py` | Documented interface change | Page text from the earlier SOC redesign. Exact previous bytes were recovered. |
| `.streamlit/config.toml` | Documented interface change | SOC redesign configuration. The exact publication bytes were not recovered from the backup zip. The file matched the later 109-row lock before this task and was not edited here. |
| `assets/styles.css` | Documented interface change | SOC redesign stylesheet. The exact publication bytes were not recovered. This dashboard then added the research-mode banner and compact navigation spacing. |
| `src/charts.py` | Documented interface change | Chart presentation. The exact publication bytes were not recovered. The file was not edited in this task and still matches the later lock. |
| `src/ui.py` | Documented interface change | Sidebar presentation. The exact publication bytes were not recovered. This dashboard changed the sidebar label to historical experimental evidence and kept the model, threshold, and scope controls. |
| `views/iam_scanner.py` | Documented interface change | SOC redesign page. Exact publication bytes were not recovered. Not edited in this task. Still matches the later lock. |
| `views/model_comparison.py` | Documented interface change | Same limit as the scanner page. Not edited in this task. |
| `views/model_evaluation.py` | Documented interface change | Same limit. Not edited in this task. |
| `views/overview.py` | Documented interface change | Same limit. Not edited in this task. The navigation title is now "IAM Study Overview". |
| `views/policy_explorer.py` | Documented interface change | Same limit. Not edited in this task. |
| `views/risk_prioritisation.py` | Documented interface change | Same limit. Not edited in this task. |

No row is classified as an unexplained change, and none is classified as research-affecting. The ten files whose exact publication bytes were not recovered are still not treated as harmless by assumption: they are view, style, chart, and configuration files, they do not own the numeric weights, and their bytes matched the later research lock before this task except where this task intentionally edited `assets/styles.css` and `src/ui.py`.

## Additional change caused by this dashboard

`app.py` matched both the publication manifest and the later lock before this task. It now differs because the navigation was grouped. That is a documented interface change from this integration, separate from the historical 16. The historical manifest row was left as it was.

## What was not done

Historical manifests were not regenerated. Unexplained differences were not assumed to be harmless. No model was retrained, and neither risk engine's weights were edited.

## Acceptance pin for the four interface files

The acceptance audit did not leave those four paths as an allowed difference. Their current bytes are pinned in `research_results/dashboard_integration/approved_post_integration_interface_manifest.csv`. Integrity checks now require those exact SHA-256 digests and sizes. Every other protected row still has to match the historical manifest that names it.

The archived copies in `backups/dashboard_before_multiservice_20261210T041500Z/` still match `pre_integration_sha256.csv` and the later locks, including the four interface files before this dashboard edited them. The ten publication files whose exact older bytes were not recovered remain unrecovered. That limitation is unchanged.

`assets/styles.css` was edited once more during acceptance so the risk-heuristic radio and the IAM threshold slider receive the click. That stylesheet is one of the pinned files. `src/explanations.py` was not edited.

The scope-wording correction then changed `views/overview.py`. That page was added to the same approved manifest. Its archived pre-integration copy still matches the later lock, `6d84c3909561583074ac92ea9d6899c247a18f224a7a721adfa2345607e04f26`, 9901 bytes. The current page is pinned separately and is not treated as an allowed unmatched difference.
