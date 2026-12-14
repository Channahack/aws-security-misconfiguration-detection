# Research objective traceability

The source of the objective wording is `7005SCN_CW1 proposal one.docx`, the CW1 project proposal. The wording below is copied from the Realistic Objectives list. The objectives are not rewritten.

The proposal records the ethics application as submitted and under review. No ethics identifier is filled in on that form. `academic_documents/README.md` records that no ethics file was found in the dissertation locations that were scanned. A later S3 protocol states that the application is authorised and low risk, and it also states that the ethics file was not queried again. That sentence is not a substitute for the missing ethics record. This evaluation does not invent an ethics identifier or an approval date.

## Research question

The proposal asks: How effectively can an automated framework detect and prioritise security misconfigurations in AWS cloud environments?

Status: partially demonstrated. The studies measure defined rates on named samples. They do not yield one effectiveness estimate for AWS.

## Objectives

| Identifier | Source wording | Status |
| --- | --- | --- |
| OBJ-1 | Identify selected AWS security misconfigurations. | Partially achieved |
| OBJ-2 | Develop an automated rule-based detection framework. | Partially achieved |
| OBJ-3 | Prioritise findings using contextual security factors. | Partially achieved |
| OBJ-4 | Evaluate detection performance and risk-prioritisation effectiveness. | Partially achieved |

OBJ-1 is supported by fifteen implemented rules covering IAM users, S3 buckets, security groups, EC2 instance configuration and CloudTrail trails. Live evidence identifies disabled and suspended S3 versioning and an empty CloudTrail inventory. It does not include a live positive case for IAM rules, S3 public access, S3 encryption, VPC exposure or EC2 configuration. Those positive cases, where they exist, are fixtures or the synthetic IAM dataset.

OBJ-2 is supported by the rule implementation, the regression suite, and the S3, VPC, EC2 and CloudTrail evaluations. The IAM machine-learning models are a separate detector trained on synthetic profiles. They are not the rule framework, and their held-out accuracy is not evidence that IAM-001, IAM-002 or IAM-003 were executed against a live account.

OBJ-3 is supported by the notebook heuristic and the multi-service heuristic. Both use documented contextual components. The scales differ, the caps differ, and neither was fitted to incident outcomes. A score on one scale is not a score on the other.

OBJ-4 is supported by held-out classification, the feature-flag baseline, false-positive and false-negative tables, detection-time files, and heuristic Precision@K. Live samples are small. Several live rates are undefined because a class is absent. Offline agreement is specification agreement. No statistical comparison across services is made.

## Proposal deliverables

| Deliverable | Status | Evidence and limit |
| --- | --- | --- |
| A controlled AWS test environment containing intentionally misconfigured resources. | Partially achieved | S3 versioning was observed in disabled, enabled and suspended states. VPC and EC2 live baselines were secure. No trail was created in order to manufacture a CloudTrail case. Positive VPC, EC2 and CloudTrail configurations used as non-compliant cases are offline fixtures. |
| An automated misconfiguration detection and risk-prioritisation prototype. | Partially achieved | Fifteen rules and two heuristics are implemented. IAM rules have no live experimental run. |
| A dashboard or structured report showing findings, risk levels and remediation recommendations. | Partially achieved | Service evaluation reports and this combined report exist. The Streamlit application presents the IAM study. It does not yet present the five AWS domains. Dashboard integration was not performed. |
| Evaluation results covering detection accuracy, false positives, false negatives and detection time. | Partially achieved | Those quantities are reported where the denominator exists. Undefined live rates remain undefined. Detection time is reported by workload and is not a ranking. |

## Relevant report sections

The combined evaluation states the metrics. The critical analysis states what those metrics cannot support. The limitations document records the missing ethics file, the sample limits and the two scoring scales. The reproducibility guide names the saved inputs and the regeneration command.
