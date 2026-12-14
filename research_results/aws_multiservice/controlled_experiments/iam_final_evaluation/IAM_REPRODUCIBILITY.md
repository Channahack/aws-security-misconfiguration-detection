# Reproducibility of the final IAM evaluation

The live experiment has already been executed and the scope flags have been returned to false. Repeating the AWS read is not part of reproducing this report.

## Preserved inputs

- `research_results/aws_multiservice/controlled_experiments/iam_runs/iam_live_result.json`, SHA-256 `1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2`, 5447 bytes.
- The 11 original files under `evidence/IAM/`, checked against `iam_preparation/original_evidence_sha256.csv`.
- The offline tables and 19 fixture directories under `iam_preparation/`.
- The registered ground truth, including the earlier incomplete registration kept under `iam_preparation/historical/`.
- The authorised scope kept as `iam_preparation/historical/iam_experiment_scope_authorised_EXP-IAM-LIVE.json`. The working scope now has both approval flags false.

## Regeneration of derived files only

From the project root, with no AWS credentials required:

```powershell
python research_results\aws_multiservice\controlled_experiments\iam_final_evaluation\run_iam_final_evaluation.py
```

The script hashes the live result and stops if the hash differs. It reads the offline CSV files and writes the tables, figures, Markdown and PDF in `iam_final_evaluation/`. It does not import boto3, does not open an AWS client, and does not rewrite the live JSON, the offline fixtures, the combined evaluation, the dashboard or the supervisor package.

A dry run of the live runner confirms that the closed scope makes no AWS call:

```powershell
python research_results\aws_multiservice\run_iam_controlled_experiment.py --scope research_results\aws_multiservice\controlled_experiments\iam_experiment_scope.json --ground-truth research_results\aws_multiservice\controlled_experiments\iam_preparation\iam_live_ground_truth.json --experiment EXP-IAM-LIVE
```

Passing `--execute` while either approval flag is false stops before a session is created.
