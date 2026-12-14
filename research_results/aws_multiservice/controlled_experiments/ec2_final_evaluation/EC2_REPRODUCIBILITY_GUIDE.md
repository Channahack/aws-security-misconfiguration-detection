# Reproducibility guide for the EC2 evaluation

## Scope that must stay closed

`ec2_experiment_scope.json` keeps `operator_approved` false, `live_execution_authorised` false, and `instance_ids` empty. Those values do not authorise a live read. This evaluation does not supply the confirmation phrase and does not supply an account id. A closed scope is a precondition of the generation script. If the scope is open, the script stops before writing.

## What is read

The generation script reads the preserved EXP-EC2-A directory `ec2_runs/EXP-EC2-A/20261208T203209Z/`, the offline comparison, metric, timing and risk files in `ec2_preparation/`, the fixture directories, and the published weight table. It checks the SHA-256 integrity manifest created before the generator correction. It also checks the 109-file protected-research manifest, the 61-file S3 manifest, and the 7-file VPC-A manifest, because those paths are part of the integrity manifest.

## What is not run

The script does not call AWS and does not create a session. It does not call `measure_case`. It does not call the offline generator's `main`. Running that `main` would evaluate the fixtures and then replace `timing_samples.json` even when the labels still match. The recorded timing benchmark therefore stays the historical one.

Detection rules, risk weights, severity bands, fixture files and expected labels are inputs. The script compares stored risk scores with the weight table and stops if they differ. It does not change the table.

## Command

From the repository root, with the existing project environment:

`python research_results/aws_multiservice/controlled_experiments/ec2_final_evaluation/generate_ec2_final_evaluation.py`

A matching run prints the verified counts and writes this directory again. Figure and PDF bytes can differ across machines and library versions. The classification counts must not differ. The script raises if a preserved count, hash, scope flag, or risk component disagrees with the checks in this guide.

## Counts a matching run must obtain

Live EXP-EC2-A: valid for accuracy, true positives 0, true negatives 3, false positives 0, false negatives 0, AWS API calls 6. Stage times 638.409, 588.203, 357.179, 0.056 and 0.054 ms. End-to-end time 1633.586 ms. Residual 49.685 ms.

Offline fixtures: 27 fixtures, 82 assessments, 58 binary assessments, 24 exclusions, true positives 11, true negatives 47, false positives 0, false negatives 0.

Risk rows: 33 Medium, 30 Medium and 23 Low, with the components recorded in `risk_prioritisation_results.csv`.

Undefined live rates remain the string `undefined`.

## Tests

The offline-generator regression tests construct false positives, false negatives, a resource-set mismatch, a score mismatch and a non-binary result. They do not write fixture timing files. The full suite is:

`python -m pytest -q --tb=line`

That suite also checks the protected-research hashes, the S3 hashes, the VPC-A hashes, the seven live EC2 hashes, the integrity manifest, and `ec2_completed_evaluation_hashes.csv`.

## Integrity files

`ec2_research_integrity_manifest.csv` freezes the research evidence that this evaluation must not change. It deliberately excludes `run_ec2_offline_evaluation.py`, because that file is the corrected generator, and it excludes this evaluation directory, because this directory is the new product.

`ec2_completed_evaluation_hashes.csv` is written beside this directory after the evaluation files exist. It covers the files inside `ec2_final_evaluation/` and does not cover itself. A later change to a figure, a table, or a sentence should change that manifest only through a deliberate regeneration.

## Out of scope

CloudTrail collection and dashboard integration are not started by this script. No AWS resource is created, modified, or deleted.
