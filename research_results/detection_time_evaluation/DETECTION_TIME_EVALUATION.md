# Detection-time and computational performance evaluation

## 1. Introduction

The dissertation proposal included detection time among the evaluation metrics for automated identification of IAM misconfigurations. The machine-learning models, the held-out comparison, the heuristic risk score, and the local Streamlit application were already complete before this experiment. This study measures how long those existing artefacts take to load and to score profiles on the computer that ran the benchmark. It does not train a new model and it does not replace the earlier accuracy results.

Detection time is operationalised here as local elapsed time. For the four saved pipelines, the detection decision is `pipeline.predict()`, which is the same decision the notebook used at the default 0.50 rule. The four-flag rule is timed as the existing `rule_based_detector` call. A separate end-to-end measurement follows the application's assessment path, including the probability score, the heuristic risk score, the severity band, and the text of the contributing factors. None of these timers include a live AWS API call. A short local time is evidence about this prototype on this computer. It is not evidence about the time required to scan an AWS account.

## 2. Research objective

The objective is to measure, under a fixed and repeatable procedure, the loading time, single-profile decision latency, batch decision latency, throughput, heuristic risk-calculation time, and end-to-end local assessment time of Logistic Regression, Decision Tree, Random Forest, Gradient Boosting, and the existing four-flag rule. The same profiles are used for every detector. The measurements are then set beside the published held-out accuracy, precision, recall, F1, false positives, and false negatives.

Random Forest remains the selected model because it has the highest training-set cross-validation F1 in `results/four_model_cv_comparison.csv`. Its cross-validation F1 is 0.8935. This experiment does not reopen that choice. Held-out F1 and the new timings are reported as observations. They are not used to nominate a different model.

## 3. Experimental environment

The processor name returned by Win32_Processor was AMD Ryzen 9 7900X 12-Core Processor. That query reported 12 physical cores and 24 logical processors. Python's `os.cpu_count()` returned 24. Win32_Processor MaxClockSpeed was 4701 MHz. That property is the CIM value. The benchmark did not measure the clock frequency while the timers were running.

Win32_PhysicalMemory reported these installed modules: DIMM 1 Lexar Co Limited LD5BU016G-6000LA 17,179,869,184 bytes (16384.00 MiB), rated 5600 MHz, configured 6000 MHz; DIMM 1 Lexar Co Limited LD5BU016G-6000LA 17,179,869,184 bytes (16384.00 MiB), rated 5600 MHz, configured 6000 MHz. Their capacities sum to 34,359,738,368 bytes (32.00 GiB, using 1 GiB = 1,024^3 bytes). Win32_ComputerSystem.TotalPhysicalMemory, the memory visible to the operating system, was 33,461,366,784 bytes. At the same stage, GlobalMemoryStatusEx reported 33,461,366,784 bytes total. Available memory during the run is the GlobalMemoryStatusEx available-byte sample below. These are point samples taken between phases, not inside a timed call, and they are not a continuous memory trace.

| Sample | Available bytes | Available MiB | Load percent |
| --- | --- | --- | --- |
| during_specification_collection | 19,597,725,696 | 18689.8 | 41 |
| after_pre_hash | 19,580,223,488 | 18673.2 | 41 |
| after_model_loading | 19,592,724,480 | 18685.1 | 41 |
| after_single_profile | 19,617,628,160 | 18708.8 | 41 |
| after_batch | 19,292,426,240 | 18398.7 | 42 |
| after_risk | 19,310,895,104 | 18416.3 | 42 |
| after_end_to_end | 19,268,173,824 | 18375.6 | 42 |
| after_post_hash | 19,268,370,432 | 18375.8 | 42 |

The operating system was Microsoft Windows 11 Home, version 10.0.26300, 64-bit. `platform.platform()` returned `Windows-11-10.0.26300-SP0`. Python was 3.12.10. Package versions were scikit-learn 1.9.1, pandas 3.1.0, NumPy 2.5.4, joblib 1.6.0, Matplotlib 3.11.2, and Streamlit 1.67.0. The published evaluation recorded scikit-learn 1.9.1. The version in this process matches that record.

Saved pipeline sizes, from the file system metadata, were Logistic Regression 5,121 bytes (5.0 KiB); Decision Tree 20,619 bytes (20.1 KiB); Random Forest 3,549,570 bytes (3.39 MiB); Gradient Boosting 143,108 bytes (139.8 KiB).

The monotonic timer was `time.perf_counter_ns`. Its clock information named the implementation `QueryPerformanceCounter()`, monotonic=True, adjustable=False, and resolution 1e-07 seconds. The timer measures elapsed time, so an operating-system pause is included. It is not process CPU time. Process affinity was not pinned. Garbage collection was left enabled. Numeric-library thread variables were left as found: {'OMP_NUM_THREADS': None, 'MKL_NUM_THREADS': None, 'OPENBLAS_NUM_THREADS': None, 'NUMEXPR_NUM_THREADS': None}.

The reconstructed held-out partition contained 200 profiles and its profile-ID SHA-256 was `c3534f3083168bd8bbe0009e090c9db2e5a002569d3ddb9fc9d179f2b033c7e4`. That digest matches the project constant. The risk-engine guard vector, scored by the live `calculate_iam_risk` function, returned 75 and the band Critical. The script did not reimplement the formula.

No protected file changed between the hash taken before the timings and the hash taken after the timings. The comparison covered 91 files, including the notebook, both dataset files, the saved models, the risk engine, and the earlier research outputs. 14 paths in the earlier protected-file manifest do not have the stored hash. Several project files were edited in later application work, before this timing study. The critical research inputs compared with that manifest were:

- `01_IAM_Data_Exploration.ipynb`: matches stored manifest.
- `01_iam_dataset.json`: matches stored manifest.
- `02_iam_dataset.csv`: matches stored manifest.
- `03_dataset_summary.json`: matches stored manifest.
- `models/logistic_regression.joblib`: matches stored manifest.
- `models/decision_tree.joblib`: matches stored manifest.
- `models/random_forest.joblib`: matches stored manifest.
- `models/gradient_boosting.joblib`: matches stored manifest.
- `models/feature_columns.joblib`: matches stored manifest.
- `src/risk_engine.py`: differs_from_stored_manifest.

The stored-hash difference for `src/risk_engine.py` is examined in `RESEARCH_INTEGRITY_VERIFICATION.md`. The file was not edited to restore the historical hash, and the scoring weights, thresholds, and cap were left as they are.

## 4. Benchmark methodology

The script `research_results/detection_time_evaluation/run_detection_time_evaluation.py` is the procedure. It writes this directory and does not overwrite the notebook, the datasets, the model files, the earlier result tables, or the risk engine. Console printing, figure drawing, and CSV writing happen outside the timed sections. scikit-learn user warnings and pandas future warnings were filtered so a warning could not print during a timed call.

Model loading was measured with `joblib.load` on each saved pipeline. Before those calls, the integrity hash read every model file in full. The operating-system file cache was not flushed. The largest model file is under 4 MiB and the machine has the installed memory reported above, so those pages are expected to remain resident, but this experiment did not read cache-miss counters. Every loading time, including the first load inside this process, is therefore reported as warm-cache deserialisation. It is not a cold-start measurement and it is not a reboot measurement. Ten loads were then discarded and 30 loads were summarised. Each loaded object was deleted after its own timer stopped. Loading time is not added to inference latency. Inference used one later load that stayed in memory.

Single-profile detection used 20 held-out profiles drawn with `random_state=42` and stratified by the synthetic label. The draw contained 14 compliant profiles and 6 misconfigured profiles, then sorted them by `profile_id`. Their ID digest is `d2120f9dcb0fde415993311c6465b96f75018364f43926fb238c5e43f73eda30`. The profile IDs were 0460cbd6-5cd1-4b48-9792-3f0721699587, 1b1384b1-eb55-4bf3-aa31-1cd5a7b530f8, 26dd6d03-d262-44da-bdd7-24c115bcffbc, 27a5a743-eb06-4ba8-9fe3-3f50522938c8, 3cf7d6a0-6c35-476c-9636-daa7e7b95d5d, 4488b5e4-18f2-4337-b2ba-bf1cece9e08a, 65a91e83-f077-4720-8254-7e94c8607f68, 78962c99-42ab-423d-95d2-15e9ffb6b078, 87f22b1e-497d-4707-badd-b38b6b65f97d, 88dcb6a5-ad98-45ea-8b38-0eccdf33cf43, 8bd4ae0b-a95c-440c-82ba-1aee2572e084, 91d8cde4-0d9b-4388-9306-3f8eaeec3f4c, a51106c9-e914-4de1-9dd5-13dc2278ec34, b40ed0d5-83df-4352-b831-6de23de364e4, cd364e29-176c-46e7-846c-d3c8614b38ab, d20bdd94-4f8d-4e67-a9e9-5f4d3c7c089c, d31c4de1-daf5-4e02-937e-caacc9986b3f, d9eb631d-048c-4420-acad-266957e5349b, e0bc9aa4-91b0-43e2-849b-c6073bfdd348, e3c8ae49-47a3-46c2-9deb-43a857c99992. Each detector received that same sequence. The warm-up was one call on each of the 20 profiles, which is more than the required 10 warm-up runs, so every selected profile had been scored once before measurement. The measured series was 100 calls: five passes over the same 20 profiles. Repeating one profile 100 times was deliberately avoided.

The single-profile and batch detection timers call `pipeline.predict()` for a saved model and `rule_based_detector()` for the rule. Column selection, the fitted preprocessor, and the classifier step were also timed in separate loops. Those component times are not subtracted from `pipeline.predict()`, and they are not expected to add up to it, because each loop includes its own call overhead and cache state. The application's stored probability is not part of this detection timer. `predict_proba` is included in the end-to-end inference stage, because `assess_profiles` stores a score as well as a label.

Batch sizes were 1, 10, 50, 100, 200, 500, and 1,000. For sizes up to 200, the rows are the `profile_id` sorted prefix of the held-out partition. Size 200 is the whole held-out partition. Sizes 500 and 1,000 are `profile_id` sorted prefixes of the full 1,000-row table, which includes training rows. Those two sizes are used only for computational timing. Accuracy and F1 were not calculated on them, and the 500-row prefix is not an extension of the held-out 200-row prefix. Within each source, the prefixes nest. Every detector received the same rows. Each batch series discarded 10 warm-up calls and recorded 30 calls. The input frame was built before the timer started.

The risk benchmark calls the existing `calculate_iam_risk` and `risk_levels` on those same batches. Score time, severity time, and the two calls together were timed separately. Weights and band edges were not edited. Building the factor sentences is not included here. That work belongs to result preparation, which is where the application attaches the explanation.

End-to-end timing has two documented boundaries. The upload path, which is the headline combined time, is one timer around five steps: `validate_feature_frame` and, for a pipeline, `model_feature_frame`; pipeline `predict_proba` plus `predict`, or the rule; `calculate_iam_risk`; `risk_levels`; and assembly of the assessment table, including `factor_summary`. The in-memory path omits the validator. That is the closer description of the scanner page when it scores a profile that is already in the project table. The project CSV was read before any timed section. The CSV text parser and the upload byte-limit checks were not inside the timer. Raw IAM JSON was not parsed. The current scoring path consumes the flattened feature table, so JSON feature extraction was not benchmarked and is not claimed as part of these times. No AWS API was called.

Summary statistics use the sample standard deviation with one degree of freedom. The 95th percentile uses NumPy's linear percentile method. Throughput is the batch size divided by the mean elapsed seconds. Average time per profile is the mean batch time divided by the batch size. Figures were drawn after the timers, at 300 DPI, from these measurements.

## 5. Model loading results

The loading figures below are warm-cache deserialisation times. They stay separate from detection latency.

| Model | File size | Mean (ms) | Median (ms) | SD (ms) | Min (ms) | Max (ms) | First observed (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 5,121 bytes (5.0 KiB) | 0.6336 | 0.5972 | 0.1178 | 0.5126 | 0.9343 | 24.245 |
| Decision Tree | 20,619 bytes (20.1 KiB) | 0.7363 | 0.6834 | 0.1412 | 0.5837 | 1.198 | 24.248 |
| Random Forest | 3,549,570 bytes (3.39 MiB) | 23.412 | 23.413 | 1.341 | 20.841 | 26.902 | 39.112 |
| Gradient Boosting | 143,108 bytes (139.8 KiB) | 5.307 | 5.147 | 0.6314 | 4.343 | 6.500 | 5.216 |

figures/fig01_model_loading_time.png

Logistic Regression had the lowest median deserialisation time, 0.5972 ms, and Random Forest had the highest, 23.413 ms. The first in-process observation is reported beside the 30-call summary and is still a warm-cache observation, because the file had already been read by the integrity hash. Loading a Random Forest of 3,549,570 bytes (3.39 MiB) is a different cost from loading Logistic Regression at 5,121 bytes (5.0 KiB). An analyst who opens the dashboard pays this cost when the process first constructs the pipeline, not on every subsequent profile in that process.

## 6. Single-profile inference results

Each value summarises 100 measured decision calls spread across the same 20 held-out profiles. The machine-learning rows are `pipeline.predict()`. The rule row is the four-flag detector.

| Detector | Mean (ms) | Median (ms) | SD (ms) | Min (ms) | Max (ms) | P95 (ms) |
| --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 2.109 | 2.037 | 0.3653 | 1.681 | 3.709 | 2.827 |
| Decision Tree | 2.030 | 1.973 | 0.2736 | 1.666 | 3.058 | 2.480 |
| Random Forest | 8.800 | 8.596 | 1.008 | 7.421 | 12.712 | 10.633 |
| Gradient Boosting | 2.270 | 2.203 | 0.3608 | 1.775 | 3.286 | 2.992 |
| Rule-based detector | 0.3941 | 0.3696 | 0.0773 | 0.3144 | 0.8395 | 0.5245 |

figures/fig02_single_profile_latency.png

Figure 2 uses a logarithmic axis. Rule-based detector had the lowest median single-profile decision time, 0.3696 ms. Random Forest had the highest median, 8.596 ms. The mean plus or minus one sample standard deviation for Rule-based detector and Decision Tree did not overlap on this run. That observation describes the spreads on this run. It is not a hypothesis test and it is not a claim of statistical significance. The spread includes both repeat-to-repeat noise and differences among the 20 profiles. Per-profile summaries, with five measured calls each, are in `single_profile_latency.csv`.

The component medians below were timed in separate loops. They explain where the pipeline call spends time. They are not an additive decomposition of the decision latency in the table above.

| Model | Column selection median (ms) | Preprocessor median (ms) | Classifier median (ms) | pipeline.predict median (ms) |
| --- | --- | --- | --- | --- |
| Logistic Regression | 0.2592 | 1.816 | 0.0750 | 2.037 |
| Decision Tree | 0.2679 | 1.843 | 0.0416 | 1.973 |
| Random Forest | 0.2601 | 1.841 | 6.081 | 8.596 |
| Gradient Boosting | 0.2722 | 1.848 | 0.1179 | 2.203 |

## 7. Batch processing results

The headline batch time is `pipeline.predict()` or the rule. Mean, median, sample standard deviation, 95th percentile, average milliseconds per profile, and throughput are stored for every detector and size in `batch_inference_times.csv` and `throughput_comparison.csv`. The tables below give the median and the mean. Sizes 500 and 1,000 are timing-only runs on the full table.

### Logistic Regression

| Batch | Data | Mean (ms) | Median (ms) | SD (ms) | P95 (ms) | ms/profile | profiles/s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Held-out | 2.109 | 2.071 | 0.2869 | 2.447 | 2.109 | 474 |
| 10 | Held-out | 1.995 | 1.981 | 0.2588 | 2.265 | 0.1995 | 5,013 |
| 50 | Held-out | 2.042 | 2.015 | 0.2192 | 2.428 | 0.0408 | 24,491 |
| 100 | Held-out | 2.428 | 2.351 | 0.4533 | 3.303 | 0.0243 | 41,193 |
| 200 | Held-out | 2.424 | 2.354 | 0.4702 | 3.407 | 0.0121 | 82,510 |
| 500 | Full table, timing only | 2.203 | 2.175 | 0.2296 | 2.638 | 0.0044 | 226,964 |
| 1000 | Full table, timing only | 2.414 | 2.347 | 0.3308 | 2.836 | 0.0024 | 414,282 |

### Decision Tree

| Batch | Data | Mean (ms) | Median (ms) | SD (ms) | P95 (ms) | ms/profile | profiles/s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Held-out | 1.974 | 1.923 | 0.1779 | 2.258 | 1.974 | 507 |
| 10 | Held-out | 2.312 | 2.374 | 0.2407 | 2.638 | 0.2312 | 4,325 |
| 50 | Held-out | 2.287 | 2.214 | 0.4022 | 2.938 | 0.0457 | 21,865 |
| 100 | Held-out | 2.284 | 2.277 | 0.3504 | 2.867 | 0.0228 | 43,785 |
| 200 | Held-out | 2.534 | 2.450 | 0.4883 | 3.514 | 0.0127 | 78,911 |
| 500 | Full table, timing only | 2.265 | 2.144 | 0.2746 | 2.830 | 0.0045 | 220,753 |
| 1000 | Full table, timing only | 2.414 | 2.318 | 0.3057 | 3.018 | 0.0024 | 414,236 |

### Random Forest

| Batch | Data | Mean (ms) | Median (ms) | SD (ms) | P95 (ms) | ms/profile | profiles/s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Held-out | 8.248 | 8.036 | 0.6300 | 9.270 | 8.248 | 121 |
| 10 | Held-out | 9.177 | 8.717 | 1.153 | 11.186 | 0.9177 | 1,090 |
| 50 | Held-out | 9.864 | 9.652 | 1.304 | 11.964 | 0.1973 | 5,069 |
| 100 | Held-out | 11.692 | 11.528 | 0.9392 | 13.120 | 0.1169 | 8,553 |
| 200 | Held-out | 10.627 | 10.588 | 0.5243 | 11.458 | 0.0531 | 18,820 |
| 500 | Full table, timing only | 14.640 | 14.335 | 1.206 | 16.568 | 0.0293 | 34,152 |
| 1000 | Full table, timing only | 18.815 | 18.461 | 1.169 | 20.827 | 0.0188 | 53,148 |

### Gradient Boosting

| Batch | Data | Mean (ms) | Median (ms) | SD (ms) | P95 (ms) | ms/profile | profiles/s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Held-out | 2.121 | 2.101 | 0.2651 | 2.556 | 2.121 | 471 |
| 10 | Held-out | 2.129 | 2.110 | 0.2897 | 2.556 | 0.2129 | 4,698 |
| 50 | Held-out | 2.663 | 2.608 | 0.5083 | 3.561 | 0.0533 | 18,776 |
| 100 | Held-out | 2.269 | 2.236 | 0.3610 | 2.706 | 0.0227 | 44,078 |
| 200 | Held-out | 2.453 | 2.395 | 0.3155 | 2.915 | 0.0123 | 81,535 |
| 500 | Full table, timing only | 2.847 | 2.752 | 0.4400 | 3.504 | 0.0057 | 175,605 |
| 1000 | Full table, timing only | 3.582 | 3.602 | 0.4313 | 4.235 | 0.0036 | 279,138 |

### Rule-based detector

| Batch | Data | Mean (ms) | Median (ms) | SD (ms) | P95 (ms) | ms/profile | profiles/s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Held-out | 0.4150 | 0.3952 | 0.0920 | 0.5575 | 0.4150 | 2,410 |
| 10 | Held-out | 0.4006 | 0.3737 | 0.0878 | 0.5334 | 0.0401 | 24,963 |
| 50 | Held-out | 0.5209 | 0.4797 | 0.1680 | 0.7611 | 0.0104 | 95,994 |
| 100 | Held-out | 0.4394 | 0.4111 | 0.0959 | 0.5568 | 0.0044 | 227,566 |
| 200 | Held-out | 0.4224 | 0.3936 | 0.0931 | 0.5928 | 0.0021 | 473,470 |
| 500 | Full table, timing only | 0.4471 | 0.3946 | 0.1352 | 0.6416 | 0.0009 | 1,118,443 |
| 1000 | Full table, timing only | 0.4280 | 0.3962 | 0.1084 | 0.5938 | 0.0004 | 2,336,558 |

figures/fig03_batch_processing_time.png

Figure 3 uses a logarithmic vertical axis and a logarithmic batch-size axis. Rule-based detector had the lowest median batch time at every batch size. On the full held-out partition of 200 profiles, the median decision time was Logistic Regression 2.354 ms, Decision Tree 2.450 ms, Random Forest 10.588 ms, Gradient Boosting 2.395 ms, Rule-based detector 0.3936 ms. Rule-based detector was fastest on that partition by median.

Increasing the batch from 1 to 1,000 rows multiplied wall-clock time by far less than 1,000. Logistic Regression mean time at 1,000 profiles was 2.414 ms, which is 1.14 times its one-profile mean, not 1,000 times. Decision Tree mean time at 1,000 profiles was 2.414 ms, which is 1.22 times its one-profile mean, not 1,000 times. Random Forest mean time at 1,000 profiles was 18.815 ms, which is 2.28 times its one-profile mean, not 1,000 times. Gradient Boosting mean time at 1,000 profiles was 3.582 ms, which is 1.69 times its one-profile mean, not 1,000 times. Rule-based detector mean time at 1,000 profiles was 0.4280 ms, which is 1.03 times its one-profile mean, not 1,000 times. Average time per profile therefore falls as the batch grows wherever that factor is below 1,000. This shape is specific to the small numeric feature table already in memory.

## 8. Throughput analysis

Throughput uses the mean batch time. A higher rate means more of these feature rows were scored per second of elapsed time. It does not mean more misconfigurations were found.

| Batch | Data | Logistic Regression | Decision Tree | Random Forest | Gradient Boosting | Rule-based detector |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | Held-out | 474 | 507 | 121 | 471 | 2,410 |
| 10 | Held-out | 5,013 | 4,325 | 1,090 | 4,698 | 24,963 |
| 50 | Held-out | 24,491 | 21,865 | 5,069 | 18,776 | 95,994 |
| 100 | Held-out | 41,193 | 43,785 | 8,553 | 44,078 | 227,566 |
| 200 | Held-out | 82,510 | 78,911 | 18,820 | 81,535 | 473,470 |
| 500 | Timing only | 226,964 | 220,753 | 34,152 | 175,605 | 1,118,443 |
| 1000 | Timing only | 414,282 | 414,236 | 53,148 | 279,138 | 2,336,558 |

figures/fig04_throughput_by_batch_size.png

Figure 4 uses a logarithmic vertical axis. The highest throughput in the grid was Rule-based detector at batch size 1000 (full_dataset_timing_only): 2,336,558 profiles/s, from a mean batch time of 0.4280 ms. Restricting attention to the held-out batches, the highest throughput was Rule-based detector at batch size 200: 473,470 profiles/s. The 1,000-row figure must not be read as held-out detection performance. No accuracy was calculated on that table.

## 9. Risk engine performance

The heuristic was timed with its current weights and bands. The guard vector described in the environment section confirms that the timed function is the project function. Factor sentences are excluded from this section.

| Batch | Data | Score median (ms) | Severity median (ms) | Combined median (ms) | Combined P95 (ms) | ms/profile | profiles/s |
| --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Held-out | 0.6743 | 0.0267 | 0.9101 | 1.290 | 0.9409 | 1,063 |
| 10 | Held-out | 0.7139 | 0.0278 | 0.7658 | 1.202 | 0.0826 | 12,103 |
| 50 | Held-out | 0.7183 | 0.0333 | 0.8659 | 1.191 | 0.0181 | 55,291 |
| 100 | Held-out | 0.6865 | 0.0415 | 0.8349 | 1.244 | 0.0088 | 113,028 |
| 200 | Held-out | 0.7550 | 0.0663 | 0.8321 | 1.280 | 0.0045 | 224,299 |
| 500 | Full table, timing only | 0.8124 | 0.1189 | 0.8873 | 1.240 | 0.0019 | 523,368 |
| 1000 | Full table, timing only | 0.7712 | 0.2143 | 1.009 | 1.421 | 0.0011 | 931,787 |

figures/fig07_risk_calculation_performance.png

On the 200 held-out profiles, the combined risk-and-severity median was 0.8321 ms, or 224,299 profiles/s using the mean. Severity classification, timed after the score already existed, had a lower median than score calculation at every batch size in this run. Random Forest's median decision time on the same 200 profiles was 10.588 ms. The score is a vectorised column calculation. It is a different quantity from the model's probability, and the band does not validate the model's label.

## 10. End-to-end local assessment performance

The upload-path timer includes validation and preparation, inference, risk score, severity, and result preparation. Inference here is the application scoring path: `predict_proba` and `predict` for a pipeline, or the four-flag rule. The in-memory path is the same sequence without `validate_feature_frame`. Result preparation builds the table the application shows, including one `factor_summary` call per row. The single-profile rows below use the same 20-profile rotation and 100 measured calls as the detection benchmark. The batch rows use 30 measured calls.

| Detector | Upload median (ms) | Upload P95 (ms) | In-memory median (ms) | In-memory P95 (ms) |
| --- | --- | --- | --- | --- |
| Logistic Regression | 12.021 | 15.040 | 8.104 | 10.056 |
| Decision Tree | 12.124 | 15.046 | 7.636 | 9.249 |
| Random Forest | 24.266 | 28.076 | 20.731 | 24.805 |
| Gradient Boosting | 11.571 | 13.617 | 7.809 | 8.972 |
| Rule-based detector | 7.264 | 8.722 | 3.735 | 4.589 |

For Random Forest, the separately timed stage means and the independently timed combined means were:

| Batch | Data | Validation (ms) | Inference (ms) | Risk (ms) | Severity (ms) | Results (ms) | Upload combined (ms) | In-memory combined (ms) |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | Held-out | 4.026 | 16.706 | 0.7649 | 0.0389 | 2.184 | 24.605 | 20.722 |
| 200 | Held-out | 4.570 | 23.303 | 1.057 | 0.0810 | 5.241 | 35.169 | 29.449 |
| 1000 | Full table, timing only | 5.889 | 37.410 | 0.9492 | 0.2332 | 15.371 | 58.895 | 53.669 |

figures/fig08_end_to_end_assessment_time.png

Panel A times the five-stage upload path with one timer. Panel B shows the share of separately timed stage means for Random Forest. Those stage means are not forced to sum to Panel A. At batch size 200, the largest separately timed Random Forest stage mean was Inference (23.303 ms). The largest stage was inference, which here includes both predict_proba and predict. Validation, the risk score, severity classification, and the explanation text were each smaller. The combined upload time at 200 profiles for Random Forest was mean 35.169 ms and median 35.347 ms. The in-memory combined median was 29.516 ms.

These boundaries stop at a feature table that is already in the process. They do not include reading a raw IAM policy JSON document, calling `iam:ListRoles`, `iam:GetPolicyVersion`, or `iam:SimulatePrincipalPolicy`, waiting on the network, or paging through an account. Local assessment latency and live AWS scanning latency are different measurements. Only the local measurement was made.

## 11. Accuracy-efficiency trade-offs

Effectiveness figures are copied from the published held-out exports. A fresh score of the four saved pipelines and the four-flag rule on the held-out partition matched the published accuracy, precision, recall, F1, false-positive and false-negative counts. The full-dataset batches were not given an accuracy or an F1.

| Detector | Accuracy | Precision | Recall | F1 | FP | FN |
| --- | --- | --- | --- | --- | --- | --- |
| Logistic Regression | 0.9450 | 1.0000 | 0.8167 | 0.8991 | 0 | 11 |
| Decision Tree | 0.9000 | 0.8030 | 0.8833 | 0.8413 | 13 | 7 |
| Random Forest | 0.9300 | 0.8966 | 0.8667 | 0.8814 | 6 | 8 |
| Gradient Boosting | 0.9500 | 0.9808 | 0.8500 | 0.9107 | 1 | 9 |
| Rule-based detector | 0.8550 | 1.0000 | 0.5167 | 0.6813 | 0 | 29 |

Training-set cross-validation, which is the selection evidence, was:

| Model | CV accuracy | CV precision | CV recall | CV F1 | CV F1 SD |
| --- | --- | --- | --- | --- | --- |
| Random Forest | 0.9388 | 0.9322 | 0.8583 | 0.8935 | 0.0188 |
| Gradient Boosting | 0.9387 | 0.9723 | 0.8208 | 0.8894 | 0.0069 |
| Logistic Regression | 0.9275 | 0.9843 | 0.7708 | 0.8643 | 0.0216 |
| Decision Tree | 0.9062 | 0.8588 | 0.8250 | 0.8405 | 0.0190 |

| Detector | Single median (ms) | Single P95 (ms) | Batch-200 median (ms) | Batch-200 profiles/s | Batch-1000 profiles/s |
| --- | --- | --- | --- | --- | --- |
| Logistic Regression | 2.037 | 2.827 | 2.354 | 82,510 | 414,282 |
| Decision Tree | 1.973 | 2.480 | 2.450 | 78,911 | 414,236 |
| Random Forest | 8.596 | 10.633 | 10.588 | 18,820 | 53,148 |
| Gradient Boosting | 2.203 | 2.992 | 2.395 | 81,535 | 279,138 |
| Rule-based detector | 0.3696 | 0.5245 | 0.3936 | 473,470 | 2,336,558 |

figures/fig05_f1_versus_latency.png

figures/fig06_rule_versus_ml_detection_time.png

Random Forest's published held-out F1 is 0.8814, with 6 false positives and 8 false negatives. Gradient Boosting has the highest published held-out F1, 0.9107. Logistic Regression has the highest published precision, 1.0000, and the decision tree has the highest published recall, 0.8833. The rule's published F1 is 0.6813, with 29 false negatives and 0 false positives. On this machine the rule's median single-profile decision was 0.3696 ms and Random Forest's was 8.596 ms, about 23.26 times the rule. The rule is the faster decision and the weaker recall. That is the trade-off. It is not a reason to replace Random Forest: the selection rule was training-set cross-validation F1, and the gap between Random Forest and Gradient Boosting on that metric is smaller than the forest's cross-validation F1 standard deviation of 0.0188. Comparing that gap with the standard deviation describes the published cross-validation figures. It is not a significance test.

Among the four pipelines, the lowest single-profile median was Decision Tree at 1.973 ms, and the highest was Random Forest at 8.596 ms. The absolute gaps are small beside the difference in false negatives between the rule and any of the four models. Batch throughput separates the detectors more clearly than a single click does, and it still does not overturn the cross-validation selection.

## 12. Practical implications for cloud security analysts

On this computer, every detector returned a single-profile decision with a median between 0.3696 ms and 8.596 ms once the features were already in a table and the pipeline was already in memory. This experiment did not measure how long an analyst spends reading a policy, and it did not test whether a person would notice the difference between these detectors. The published held-out counts do differ: the rule missed 29 of the 60 held-out misconfigurations, while the saved models missed between 7 and 11.

A review queue the size of the held-out partition, 200 profiles, was under one second for every detector: the slowest median was 10.588 ms. The slowest saved pipeline's median at 1,000 feature rows was 18.461 ms. That is still a local, in-memory operation. The practical constraint on a bulk local review in this prototype is not only the classifier. Result preparation builds an explanation for every row, and the rows already exist as engineered features. Authentication, pagination, policy-document download, and simulation were not timed. This experiment cannot say whether those steps would dominate a live account review.

Random Forest remains a defensible local default because the training-set selection still stands and its held-out behaviour is already documented. Its median single-profile decision was 8.596 ms and its 200-profile median decision was 10.588 ms. Logistic Regression is the lightest pipeline to load and, on this run, among the fastest decisions, with perfect published precision and 11 false negatives. The rule remains useful as a transparent baseline, not as a faster substitute that finds the same misconfigurations. The risk score can reorder a queue after detection; its combined median on 200 profiles was 0.8321 ms. It does not confirm that a High or Critical band is a validated severity.

## 13. Threats to validity

- Hardware dependence. All figures come from one processor, one memory configuration, and one operating system. Another laptop can change every millisecond without changing a prediction.
- Operating-system scheduling. The timer is elapsed time. A maximum that sits well above the median can be a preempted call, a garbage-collection pause, or another process. Affinity was not pinned and the machine was not otherwise isolated. The standard deviation is part of the result.
- Caching. Model files were read by the integrity hash before deserialisation. Inference was warmed up before the measured calls, so instruction and data caches were already hot. The reported decision time is a steady-state local call, not the first click after a reboot.
- Synthetic data and small inputs. Each profile is a short numeric and categorical feature row generated with the label drawn before the policy. The models are not scoring a large raw policy document. The times would not transfer to a high-dimensional or text feature pipeline.
- Sample size. One hundred single-profile calls cover 20 profiles, five times each. Each batch series has 30 calls. That is enough to describe this run. It is not a multi-day or multi-machine reliability study, and the 95th percentile of 30 calls is a coarse tail estimate.
- No live AWS network latency. DNS, TLS, IAM API latency, throttling, and pagination were not measured. This report does not estimate those times and does not claim that adding them would reorder the detectors.
- Partition handling. Batches larger than 200 include training profiles. Their throughput is not a held-out performance claim. The single-profile set is a seeded stratified subset, not every held-out profile.
- Measurement boundaries. Component loops and the combined timer were separate. Python call overhead is inside the smaller measurements. Warning filters changed logging behaviour during the run so that printing could not fall inside a timer.

## 14. Limitations

The study does not measure a cold start from disk. Flushing the operating-system cache was not attempted, and a flushed-cache figure would still belong to this disk and this operating system. Repeated warm loads must not be quoted as cold-start times.

The study does not measure raw IAM JSON feature extraction, because that extraction is not part of the current assessment call. The models consume columns that were materialised when the synthetic dataset was built. It does not measure live AWS scanning at all. Quoting a local inference time as the time to scan a cloud account would misstate the result.

The explanation text uses a Python row loop, `DataFrame.apply`. A vectorised rewrite would change the result-preparation time and was intentionally not introduced. The risk weights were not retuned. The published held-out metrics were not replaced, and Random Forest was not reselected. No paired statistical test was added, and this report does not claim a statistically significant difference between detectors. A statement that two spreads overlap or do not overlap describes this run. The percentile and the mean are descriptions of this run.

Background load was not controlled beyond recording available memory between phases. A second run on the same machine will move by scheduling noise. The script is the reproduction path; the numbers in this file are the numbers from the run that wrote it.

## 15. Conclusion

On the measured machine, warm-cache loading was fastest for Logistic Regression and slowest for Random Forest. The fastest single-profile decision was Rule-based detector, at a median of 0.3696 ms across 20 held-out profiles. The fastest held-out batch decision, at 200 profiles, was Rule-based detector. The highest measured throughput was 2,336,558 profiles/s for Rule-based detector at batch size 1000 (full_dataset_timing_only). The four-flag rule is the cheapest detector and, on the published held-out test, the one with the lowest recall. The heuristic risk calculation is a small local cost beside explanation text and beside the larger ensembles. Random Forest stays the selected model on training-set cross-validation F1.

These times describe local scoring of an in-memory feature table. They do not describe a complete AWS cloud scan, they do not include network latency, and they do not change the published detection metrics. The measured local times and the published false-negative counts are different quantities. This experiment did not measure policy-reading time or live collection latency, so it does not compare detector time with either activity.

Protected-file hashes were checked again after these output files were written. They still matched the hashes taken before the experiment.
