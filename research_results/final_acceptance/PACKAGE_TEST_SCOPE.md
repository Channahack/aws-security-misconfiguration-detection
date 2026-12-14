# Distribution test scope, 10 December 2026

The full project command is:

```bash
python -m pytest
```

After the six saved-result tests in `tests/test_distribution_saved_research.py` were added, that command passed **276** tests. The previous 270 tests are unchanged and still run. The distribution configuration does not remove them from the project suite.

The distribution command, from the extracted archive, is:

```bash
python -m pytest -c pytest.distribution.ini
```

On the project tree that command passed **261** tests, deselected **15**, and failed **0**. The clean extract must match that result. Deselection is listed below, one test at a time. No functional failure is suppressed: where a failing test also contained a check the archive can run, that check is in `tests/test_distribution_saved_research.py`.

`pytest.ini` is not changed. Using `-c pytest.distribution.ini` is the only way to apply the deselection list.

## Classification of the 15 deselected tests

| Test | Class | Why it is deselected | What still runs in the distribution |
| --- | --- | --- | --- |
| `test_cloudtrail_account_inventory.py::test_manual_cli_registration_rejects_partial_pagination_and_detector_labels` | Sensitive evidence verification. The same function also contains core registration checks. | The function ends by opening the unredacted CloudTrail capture and comparing pixels with the redacted copy. The unredacted capture is omitted. | `test_cloudtrail_registration_rejects_partial_inventory_without_private_screenshots` repeats the pagination, detector-label, identity, and execution-blocker checks. `test_checked_in_ground_truth_is_not_detector_output_and_blocks_execution` also still runs. |
| `test_cloudtrail_experiment.py::test_checked_in_scope_and_ground_truth_stay_closed` | Sensitive evidence verification, after research-reproducibility assertions. | It requires the unredacted screenshot path stored in the ground-truth file. | `test_cloudtrail_saved_scope_stays_closed_without_opening_the_unredacted_capture` checks the closed scope, the FAIL / FAIL / NOT_APPLICABLE expectations, and the redacted capture. |
| `test_cloudtrail_experiment.py::test_protected_manifests_still_match_after_cloudtrail_preparation` | Development-environment integrity | The first manifest is `backups/pre_aws_multiservice_20261206/protected_hashes_before.csv`. Later rows include the 330-file EC2 integrity manifest, which names the notebook checkpoint, the duplicate dataset, and `dashboard.zip`. | Saved S3 rows other than the four redacted console captures, the seven VPC-A evidence files, the VPC completed-evaluation manifest, and the EC2 completed-evaluation manifest are checked by `test_saved_service_evaluations_match_where_the_distribution_keeps_the_original_bytes`. |
| `test_combined_evaluation_v2.py::test_source_integrity_and_historical_packages` | Historical archive verification and sensitive evidence verification | `verify_all()` reads the IAM pre-experiment backup manifest and the original 11 IAM evidence hashes. Those originals are redacted or omitted here. | The IAM live-result hash is checked by `test_saved_models_dataset_and_iam_live_result_load` and by the existing IAM final-evaluation tests. Saved Combined Evaluation V2 metrics remain covered by `test_metrics_are_reconciled_and_undefined_rates_stay_undefined` and `test_cohorts_stay_separate_and_include_iam_rule_results`. |
| `test_combined_evaluation_v2.py::test_outputs_figures_and_second_run_are_reproducible` | Research reproducibility, blocked by the historical regeneration step | The file and figure checks are required. The function then calls `main()`, and `main()` calls `verify_all()`, which needs the backup manifest and the original IAM evidence. | `test_saved_combined_evaluation_files_match_their_completed_hashes` checks the saved V2 files, figures, completed-hash manifest, the 43 Combined Evaluation V1 files, and the five approved interface files. It does not regenerate them. |
| `test_combined_evaluation_v2.py::test_protected_dashboard_and_supervisor_package_remain_unchanged` | Historical archive verification | It hashes `supervisor_package/dashboard.zip`, which is not nested in this archive. | The approved interface manifest and `SUPERVISOR_READINESS_AUDIT.md` are checked by `test_saved_combined_evaluation_files_match_their_completed_hashes`. |
| `test_ec2_experiment.py::test_protected_research_and_completed_vpc_evaluation_hashes_match` | Development-environment integrity | It starts from the same 109-row backup manifest. The VPC and S3 output checks never start once that file is absent. | The VPC-A evidence hashes, VPC completed-evaluation hashes, and S3 hashes except the four redacted console captures are in the distribution-safe service test. |
| `test_ec2_experiment.py::test_ec2_completed_evaluation_preserves_evidence_and_stays_closed` | Development-environment integrity. The same function later reads saved EC2 facts. | The 330-row integrity manifest names `.ipynb_checkpoints`, the duplicate dataset folder, `dashboard.zip`, the backup manifest, and the original S3 console captures. | `test_saved_service_evaluations_match_where_the_distribution_keeps_the_original_bytes` reads `evaluation_facts.json`, including the undefined live rates, the offline counts, and the EC2-002 score of 30 Medium. `test_checked_in_scope_stays_closed` still checks the EC2 scope flags. |
| `test_iam_experiment.py::test_pre_experiment_hashes_still_match` | Historical archive verification | The only input is `backups/iam_rule_preparation_20261210T054301Z/pre_experiment_sha256.csv`. | IAM offline behaviour remains covered by the other tests in `test_iam_experiment.py`. |
| `test_iam_live_runner.py::test_original_evidence_hashes_are_unchanged` | Sensitive evidence verification | It hashes the 11 original IAM evidence files. The archive stores redacted copies of the files that show an account or access-key identifier. | The IAM live result JSON hash, which does not contain that key material, remains checked. |
| `test_iam_live_runner.py::test_protected_manifests_still_match` | Historical archive verification, after two research-integrity checks | The approved-interface and Combined Evaluation V1 manifests match. The function then opens the IAM pre-experiment backup manifest. | Those two in-package manifests are checked by `test_saved_combined_evaluation_files_match_their_completed_hashes`. |
| `test_rule_engine.py::test_protected_research_hashes_are_unchanged` | Development-environment integrity | It reads only the 109-row pre-multiservice backup manifest. | Rule behaviour remains covered by the other tests in `test_rule_engine.py`. |
| `test_vpc_experiment.py::test_original_research_and_completed_s3_outputs_are_unchanged` | Development-environment integrity | It starts from the 109-row backup manifest, then hashes S3 outputs including the original console captures. | Non-screenshot S3 rows and the seven VPC-A evidence files are checked by the distribution-safe service test. `test_checked_in_scope_is_not_approved_and_only_baseline_is_observed` still runs. |
| `test_research_dashboard.py::test_only_the_dashboard_interface_files_differ_from_the_locked_manifests` | Development-environment integrity | It compares the tree with the pre-multiservice backup manifest and expects only the five approved interface files to differ. | The current approved interface hashes are checked directly. |
| `test_research_dashboard.py::test_archived_pre_integration_copies_match_their_original_hashes` | Historical archive verification | It reads `backups/dashboard_before_multiservice_20261210T041500Z` and compares those archived copies with later lock files. | Dashboard behaviour remains covered by `test_research_dashboard.py` aside from this archive comparison. |

## Not a reason to put excluded material back

The archive does not gain unredacted console screenshots, credential material, backup trees, the notebook checkpoint, the duplicate dataset folder, or `dashboard.zip` in order to turn the 15 deselected tests green. Those tests remain in the project suite.
