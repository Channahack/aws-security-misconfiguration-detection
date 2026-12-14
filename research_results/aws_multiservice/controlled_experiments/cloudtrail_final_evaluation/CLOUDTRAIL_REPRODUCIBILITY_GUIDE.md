# Reproducibility guide for the CloudTrail evaluation

This evaluation is regenerated from saved files. The commands below do not call AWS, do not create a trail, and do not rerun the historical timing benchmark.

## Preserved inputs

The live evidence is the six files under `research_results/aws_multiservice/controlled_experiments/cloudtrail_runs/EXP-CT-LIVE/20261210T034819Z/`. Their hashes are recorded in `live_evidence_sha256_before.csv` before the evaluation outputs are written. The manual transcript is `evidence/CloudTrail/EXP_CT_LIVE_02_Account_Inventory.json`. The London screenshot used for supervisor material is the redacted file `evidence/CloudTrail/EXP_CT_LIVE_01_Trail_Inventory_redacted.png`. The unredacted screenshots remain private research evidence and are marked out of the supervisor package in `evidence_inventory.csv`.

`operator_approved` and `live_execution_authorised` in `cloudtrail_experiment_scope.json` are false. Leave them false. The registered ground truth is ready for comparison and does not authorise another live read.

## Regeneration

From the repository root:

```text
python research_results/aws_multiservice/controlled_experiments/cloudtrail_final_evaluation/generate_cloudtrail_final_evaluation.py
```

The script checks the IAM, S3, VPC and EC2 protected manifests, checks the six live files, reads the preserved offline tables, writes the figures, tables and narrative, and writes `cloudtrail_completed_evaluation_hashes.csv`. It refuses if a preserved count or hash differs.

The full test suite, which also makes no AWS call, is:

```text
python -m pytest -q
```

## What is deliberately not repeated

The offline timing samples remain the recorded 5 warm-up and 30 measured iterations. Running `run_cloudtrail_offline_evaluation.py` would replace those local samples and is not part of this regeneration. The live command is not repeated here. A later live read would be a new observation and would require a new authorisation, a new ground-truth check, and a new evidence directory.
