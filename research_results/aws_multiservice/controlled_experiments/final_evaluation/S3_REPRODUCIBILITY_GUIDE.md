# Reproducibility guide for the controlled S3 evaluation

## Scope of reproduction

This guide reproduces the offline evaluation. It does not reproduce the live AWS calls. The three run directories are preserved evidence and must not be overwritten or regenerated.

The checked-in scope file keeps `operator_approved` false. A reproduction of this evaluation must leave that flag false and must not pass `--execute` to the experiment runner.

## Inputs

- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-A/20261207T004303Z`
- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-B/20261207T005014Z`
- `research_results/aws_multiservice/controlled_experiments/runs/EXP-S3-C/20261207T010635Z`
- `research_results/aws_multiservice/controlled_experiments/s3_expected_outcomes.json`
- `research_results/aws_multiservice/aggregate_s3_experiments.py`
- `backups/pre_aws_multiservice_20261206/protected_hashes_before.csv`
- `research_results/aws_multiservice/evidence/S3/EXP_S3_04_Secure_Configuration_Restored.png`, if still present

Each run directory is expected to contain `execution_summary.json`, `configuration_evidence.json`, `actual_rule_outcomes.csv`, `expected_vs_actual.csv`, `risk_findings.csv` and `api_performance.csv`.

## Command

From the project directory:

```powershell
Set-Location -LiteralPath "E:\desertation'"
python .\research_results\aws_multiservice\controlled_experiments\final_evaluation\generate_s3_final_evaluation.py
```

The command uses the Python environment that provides `matplotlib`, `reportlab` and `Pillow`. It does not install packages, does not read cloud credentials, and does not open a network connection by design. The generator imports the existing aggregator and also runs `aggregate_s3_experiments.py` so that the pooled counts come from that entry point. Calculated rates are computed from the parsed files. The verification constants in the generator are checks against the task statement. They are not written into the result tables in place of the parsed values.

This run used Python `3.12.10`.

## Metric definitions

- Positive class: FAIL. Negative class: PASS.
- True positive: expected FAIL and actual FAIL. True negative: expected PASS and actual PASS. False positive: expected PASS and actual FAIL. False negative: expected FAIL and actual PASS.
- Accuracy = (TP + TN) / (TP + TN + FP + FN).
- Precision = TP / (TP + FP), undefined when TP + FP = 0.
- Recall = TP / (TP + FN), undefined when TP + FN = 0.
- F1 = 2PR / (P + R), undefined when precision or recall is undefined.
- Specificity = TN / (TN + FP), undefined when TN + FP = 0.
- False-positive rate = FP / (FP + TN). False-negative rate = FN / (FN + TP), undefined when the positive ground-truth count is zero.
- Assessment coverage = comparable assessments / 9. The denominator is the nine repeated assessments of one bucket.
- Sample standard deviation uses the n−1 divisor.

An undefined rate must stay undefined. It must not be replaced by zero.

## Integrity

`evidence_inventory.csv` records the SHA-256 digest of each original evidence file. `protected_hash_verification.csv` records the comparison of all 109 protected research files with `protected_hashes_before.csv`. A reproduction that changes a source run, a detection rule, the risk formula, the IAM dataset, the notebook, a trained model, the dashboard, or a published IAM result is outside this procedure.

The generator writes only inside `research_results/aws_multiservice/controlled_experiments/final_evaluation/`.

## What a matching reproduction will show

If the source files are unchanged, the independent count and the aggregator output will report 2 true positives, 7 true negatives, 0 false positives and 0 false negatives. S3-001 and S3-002 will keep an undefined positive-class recall. The end-to-end times parsed from the summaries will be 1528.840 ms, 1473.575 ms and 2909.882 ms. Those figures are descriptions of this sample, not a general accuracy or latency claim.
