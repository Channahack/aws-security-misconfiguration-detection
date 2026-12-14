# Reproducibility guide for the combined evaluation

Regeneration reads saved files only. It does not call AWS, does not load the saved models for retraining, does not rerun the detection-time benchmark, and does not modify the Streamlit application.

From the repository root:

```text
python research_results/combined_evaluation/generate_combined_evaluation.py
```

The script checks the IAM, S3, VPC, EC2 and CloudTrail protected manifests, the six original CloudTrail live files, and the live approval flags. It writes `pre_consolidation_sha256.csv` from those inputs before writing the narrative and figures. After writing, it checks that the same input hashes still match. `combined_evaluation_sha256.csv` then lists the generated files.

The regression suite is:

```text
python -m pytest -q
```

A pass count from that command is a software check. It is not a detection rate and it is not added to any confusion matrix.

Historical results that this script must leave byte-for-byte unchanged include the IAM notebook, dataset, model files, `src/risk_engine.py`, the final IAM evaluation tables, the detection-time tables, and every live evidence directory. Service-specific final evaluations are inputs. The supervisor package under the documentation package tools is not an output of this script.

`operator_approved` and, where the scope defines it, `live_execution_authorised` remain false. A later live read would be a new observation and would need a new authorisation.
