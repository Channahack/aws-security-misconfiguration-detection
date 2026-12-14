# Reproducibility guide for the offline VPC evaluation

## Preconditions

The project root is `E:\desertation'`. The working directory for the command below is that root. The generator imports the installed project modules from that tree. It does not read AWS credentials and it does not create a boto3 client.

`operator_approved` in `vpc_experiment_scope.json` must be false. The generator stops if that flag is true. The preserved live directory `vpc_runs/EXP-VPC-A/20261207T231209Z` must contain the seven evidence files named in `vpc_exp_a_evidence_hashes.csv`. The 109-file manifest and the 61-file S3 manifest must match the files on disk.

## Command

Set-Location -LiteralPath "E:\desertation'"

python .\research_results\aws_multiservice\controlled_experiments\vpc_final_evaluation\generate_vpc_final_evaluation.py

The command rewrites `vpc_final_evaluation/` and `vpc_offline_fixtures/`. It does not rewrite `vpc_runs`, the S3 evaluation directory, the detection rules, or the risk configuration.

## Counting rules

- Positive class: FAIL. Negative class: PASS.
- True positive: expected FAIL and actual FAIL. True negative: expected PASS and actual PASS. False positive: expected PASS and actual FAIL. False negative: expected FAIL and actual PASS.
- Accuracy = (TP + TN) / (TP + TN + FP + FN).
- Precision = TP / (TP + FP), undefined when TP + FP = 0.
- Recall = TP / (TP + FN), undefined when TP + FN = 0.
- F1 = 2PR / (P + R), undefined when precision or recall is undefined.
- Specificity = TN / (TN + FP), undefined when TN + FP = 0.
- False-positive rate = FP / (FP + TN). False-negative rate = FN / (FN + TP), undefined when the positive ground-truth count is zero.
- Offline coverage uses a denominator of 12. Live coverage uses a denominator of 3.
- Sample standard deviation for the offline times uses the n−1 divisor. The live read has no standard deviation because n = 1.
- An undefined rate stays undefined. It is not replaced by zero.
- Live rows and offline rows are not added.

## What a matching reproduction will show

With the current rules, weights and fixtures, the offline counts are 5 true positives, 7 true negatives, 0 false positives and 0 false negatives. The live counts are 0 true positives, 3 true negatives, 0 false positives and 0 false negatives. Live recall remains undefined. VPC-001 and VPC-002 offline scores remain 73 High. The VPC-003 offline score remains 83 Critical. PASS rows remain unscored.

The local millisecond table is a fresh measurement. A matching reproduction can print different local times. It should print the same classification counts and the same saved live end-to-end time of 1012.274 ms, because that live figure is read from the preserved summary rather than measured again.

## Integrity

`vpc_baseline_hash_verification.csv`, `s3_completed_research_verification.csv` and `protected_hash_verification.csv` record the comparisons. A change to a preserved live file, an S3 evidence file, a detection rule, a risk weight, the IAM dataset, the notebook, a trained model, the dashboard, or a published IAM result is outside this procedure.
