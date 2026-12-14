# Reproducibility, version 2

Version 1 in `research_results/combined_evaluation/` is historical evidence and is not an input that this script rewrites.

Preserved inputs include the 43-file version-1 manifest, the completed S3, VPC, EC2, CloudTrail and IAM evaluation manifests, the 11 IAM evidence hashes, the IAM live result SHA-256 `1a6367dd9871c58fada2ae8f3b3973ca6a250ef8f78b13eeb2367c98bc5bd6d2`, the dataset, notebook, models and both risk engines.

From the project root:

```powershell
python research_results\combined_evaluation_v2\run_combined_evaluation_v2.py
```

The script checks those manifests and stops if a protected hash differs. It then writes tables, figures, Markdown and the PDF in `research_results/combined_evaluation_v2/`. It does not load an AWS SDK client, does not retrain a model, and does not change risk-scoring arithmetic.

Working experiment scopes keep approval flags false. A later live read is outside this reproduction.
