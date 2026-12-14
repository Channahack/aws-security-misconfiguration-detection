# Research limitations of the combined evaluation

1. The ethics application file is not in the repository. The proposal checkbox records submission under review and does not record an ethics identifier. A later protocol sentence says the application is authorised and low risk, without the source file. No approval date or identifier is invented here.

2. The IAM machine-learning evaluation uses a synthetic 1,000-profile dataset. It is not a live AWS account and it is not evidence for IAM-001, IAM-002 or IAM-003.

3. IAM configuration rules are implemented and covered by regression tests. No live IAM user inventory was experimentally evaluated.

4. S3 live evidence is three versioning states of one bucket. Nine assessments are repeated observations. S3-001 and S3-002 have no live positive case.

5. VPC and EC2 live evidence are secure baselines. Precision, recall, F1 and the false-negative rate are undefined. Non-compliant network and instance cases were not created in the live account.

6. CloudTrail live evidence is one empty inventory. Specificity and the false-positive rate are undefined. No trail was created or modified. Absence of trails is not absence of event history. Event selectors, log objects and digest files were not inspected. The manual CLI and the detector shared an identity and an API.

7. Offline fixture agreement does not generalise. Excluded non-binary rows are not converted into true negatives. EXP-EC2-A names both a fixture and a live run; those records are different resources and stay unpooled.

8. Live durations are single observations of different API workloads, apart from the three repeated S3 reads. They do not rank the services and they do not support a significance claim. Local inference time, local rule-evaluation time and live API time are different measurements.

9. The notebook heuristic and the multi-service heuristic are research proposals. They were not fitted to incidents and they are not externally validated. Scores are not compared as if the scales had been calibrated together. No finding is presented as a demonstrated exploit.

10. The original proposal expected intentionally misconfigured IAM, S3, EC2, network and logging resources in one controlled environment. The live environment does not contain that full set. Dashboard integration of the five domains was not performed. Passing regression tests are not detection accuracy.

11. `research_results/final_evaluation/protected_file_hashes.csv` records 51 paths from the IAM publication. Sixteen of those paths, all interface or helper files including `src/risk_engine.py`, no longer have the recorded bytes. The dataset, notebook, four model files and held-out result tables in that same manifest still match. The later 109-file manifest matches the current risk-engine file. Neither manifest was rewritten. The scoring weights used in this evaluation are the weights in the current file, which the later manifest locks.
