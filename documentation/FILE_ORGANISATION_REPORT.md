# File organisation

The working project remains `E:\desertation'`. Application paths, datasets, the notebook, the saved models, the risk engine, and the research outputs were left in place. The only items sent to the Recycle Bin are the two approved leftovers listed at the end.

## What was moved

Each file below was copied, checked with SHA-256, checked as a readable zip where it is an archive, and only then removed from the old path.

| Original path | New path | Bytes | SHA-256 | Why |
| --- | --- | --- | --- | --- |
| `E:\dashboard.zip` | `supervisor_package/dashboard.zip` | 14,737,512 | `180eea8c9116dedaa7e32577a4631b6b032285ce7baf2dd8348cdcce1cb58189` | Latest supervisor package. Same hash before and after the move. |
| `E:\dashboard_before_soc_redesign.zip` | `backups/dashboard_before_soc_redesign.zip` | 12,961,649 | `4b4f47ce3d267c082704b08bc0c576cd98c92d8981cba4c8ac491f01abb3ce57` | Package from immediately before the SOC redesign. |
| `E:\dashboard_before_detection_time_evaluation.zip` | `backups/dashboard_before_detection_time_evaluation.zip` | 10,731,255 | `81c526392fb646c9831731b1c0f8b749e0609a3c87a97377fd3fa550940bc912` | Earlier supervisor package, kept as its own historical version. |
| `E:\desertation' (2).zip` | `backups/desertation' (2).zip` | 5,604,613 | `ea1ae9878db123ecf5764e517b7b9efad48e7d838f70af62ec43ad096115ef2a` | Earlier snapshot of this project. The original filename was kept. |
| `E:\soc_ui_backup_before` | `backups/soc_ui_backup_before` | 370,900 | tree digest recorded in the inventory | Presentation files saved before the SOC redesign. 45 files, hashes matched after the copy. |
| `E:\dashboard_build` | `documentation/package_tools` | 7,437,697 | tree digest recorded in the inventory | Package builder, generated PDFs, and the extracted historical risk engine. 40 files, hashes matched after the copy. |

The machine-readable list is `documentation/migration_inventory.csv`.

## Duplicates

`E:\dashboard_previous.zip` is 10,731,255 bytes and SHA-256 `81c526392fb646c9831731b1c0f8b749e0609a3c87a97377fd3fa550940bc912`. That is the same digest as `backups/dashboard_before_detection_time_evaluation.zip`. One copy is enough. The copy inside `backups/` was kept because the filename says which historical version it is. `E:\dashboard_previous.zip` is still on the drive and is on the approval list below.

The nested dataset bundle and `05_DATASET_DOCUMENTATION.pdf` match the root dataset files in the protected hash manifest. Both copies stay. The project inventory already says to keep the bundle.

## Historical risk engine

`documentation/package_tools/historical_risk_engine.py` is 8,120 bytes and SHA-256 `748effb822d960aee71dfb9c3d937005dd59095b5e29bab3d548c337b0f0041f`. That is the protected manifest digest.

The same digest is inside `backups/desertation' (2).zip` at `desertation'/src/risk_engine.py`. That archive is the historical copy used to check the later explanation-text change. It was kept.

`backups/dashboard_before_detection_time_evaluation.zip` contains the later 8,152-byte engine, digest `feb6886b585f392f01665049a60199e9aceb1be357e5f6561a83af7948f99be4`. It is a later package, not a second copy of the original engine. It was kept because it is a different supervisor package.

The current `src/risk_engine.py` was not edited.

## Files left where the application expects them

These are in `research_results/final_evaluation/protected_file_hashes.csv`. Moving them would leave the manifest pointing at a missing path. They were not relocated:

- `01_IAM_Data_Exploration.ipynb` and the checkpoint notebook
- `01_iam_dataset.json`, `02_iam_dataset.csv`, `03_dataset_summary.json`, `04_generate_iam_dataset.py`
- `05_DATASET_DOCUMENTATION.pdf`
- `7005SCN_CW1 proposal one.docx`
- `AWS IAM Policy Configuration Profiles Dataset for.zip`
- `AWS IAM Policy Configuration Profiles Dataset for/AWS IAM Policy Configuration Profiles Dataset for/`
- `models/*.joblib`
- `src/risk_engine.py` and the rest of the application tree recorded in that manifest
- `research_results/`

`academic_documents/` explains where the proposal, dataset note, ethics, brief, rubric, and feedback folders sit. No ethics form, assessment brief, marking rubric, or supervisor-feedback file was found in the dissertation locations. `dissertation_report/` points at the research reports, which stay in `research_results/`.

## Left outside the project

These are different pieces of work. They were not opened beyond a directory listing or a checksum, and they were not moved:

- `E:\final one` and `E:\final one.zip` (31,076,196 bytes, SHA-256 `9277fca6284e933eeb99135d92359e2ec3e92046da6c71417d534a664f3246ac`). The folder contains a hospital readmission analysis and `diabetic_data.csv`.
- `E:\ai\7CS133_ProblemA_code_FINAL.zip` and `E:\ai\ai.zip`. The module code is not this dissertation.
- Other personal folders on E: were not entered.
- One unrelated document at the root of E: was not opened.

## Package builder

`documentation/package_tools/stage_package.py` now writes `supervisor_package/dashboard.zip`. A rebuild first copies that zip to `backups/dashboard_before_rebuild.zip`. Staging uses a temporary directory and removes it when the script finishes. The copy of the project excludes `backups/`, `supervisor_package/`, `academic_documents/`, `documentation/package_tools/`, virtual environments, `__pycache__/`, `.pytest_cache/`, `.ipynb_checkpoints/`, and every `.zip`. The script stops if the finished archive still contains one of those.

The proposal remains at the project root, so a future package still includes it in the same way as the current zip. Ethics documents placed in `academic_documents/` are excluded.

`SOC_UI_REDESIGN_REPORT.md` and `RESEARCH_INTEGRITY_VERIFICATION.md` still mention the old absolute paths. Those sentences describe where the files were at the time. They were not rewritten.

## Application checks

After the moves:

- Pytest: 32 passed, 0 failed, in 1.54 seconds.
- All five saved model files loaded with joblib.
- All eight page modules imported: Security Overview, Model Evaluation, Model Comparison, IAM Scanner, Risk Prioritisation, Policy Explorer, Explainable AI, and Methodology.
- `python -m streamlit run app.py` started on 127.0.0.1:8523 and returned HTTP 200. That check server was then stopped.
- The 51 protected-manifest paths had the same SHA-256 before and after the moves. `src/risk_engine.py` is still the 8,152-byte file, digest `feb6886b585f392f01665049a60199e9aceb1be357e5f6561a83af7948f99be4`.

## Protected hashes

`documentation/protected_hashes_before_organisation.csv` and `documentation/protected_hashes_after_organisation.csv` record all 51 paths in the protected manifest. None were missing. No path changed digest or size during the move.

## Approved cleanup

Both leftovers were checked again, then sent to the Recycle Bin. They were not permanently deleted.

| Path | Bytes | Result |
| --- | --- | --- |
| `E:\dashboard_previous.zip` | 10,731,255 | Same SHA-256 as `backups/dashboard_before_detection_time_evaluation.zip` (`81c526392fb646c9831731b1c0f8b749e0609a3c87a97377fd3fa550940bc912`). Recycled. |
| `E:\dashboard_stage` | 25,900,370 | Temporary package-build folder. Recycled. |

The retained detection-time archive is still in `backups/`. Disk space recovered: 36,631,625 bytes, recoverable from the Recycle Bin until it is emptied.

## Directory map

```text
E:\desertation'
  app.py, src\, views\, models\, tests\, assets\, .streamlit\
  01_iam_dataset.json, 02_iam_dataset.csv, and the other protected data files
  research_results\
  academic_documents\
  supervisor_package\dashboard.zip
  backups\
  documentation\
  dissertation_report\
```

The moves themselves stayed on E:. The Recycle Bin cleanup above is the space that was released.
