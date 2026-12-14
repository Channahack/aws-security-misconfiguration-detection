# Critical analysis, version 2

Observed counts and their interpretation are separated below.

The machine-learning study observes strong held-out agreement on a synthetic table. Random Forest was chosen before looking at held-out F1. Gradient Boosting then recorded a higher held-out F1. That ordering can occur when the selection sample and the confirmation sample disagree. It is not, by itself, evidence that one classifier is significantly better. The 21 binary features collapse policy statements. A wildcard Deny and a wildcard Allow can share a flag, so the label and the features are both products of the generator. Dependence between them is plausible and untested against production accounts.

The offline fixtures observe perfect agreement with their specifications, including IAM. The interpretation is narrower: the rules do what the written conditions say on those cases. VPC fixtures repeat one security-group design. EC2 and CloudTrail fixtures include UNKNOWN and ERROR rows that are excluded rather than treated as passes. Excluding a row increases coverage's denominator gap. It does not create a true negative.

The live reads observe agreement on the resources that were authorised. S3 contributes the only repeated positive versioning cases, and they are three states of one bucket. CloudTrail contributes two true positives for an empty account inventory and excludes CT-003. Specificity is undefined there because there is no true negative. IAM, VPC and EC2 live reads contribute true negatives only. Recall is undefined for those three services. A statement that detection accuracy is 100 percent would require a positive class that those reads do not contain, and it would hide the undefined rates.

IAM-002 PASS on the live user means the collected documents did not contain AdministratorAccess or an Allow of Action * or iam:* on Resource *. It does not mean the identity's effective permissions were reviewed. Conditions, permission boundaries and service-control policies are outside that rule. The manual CLI transcripts used the same identity and the same read APIs as the detector, so the label and the prediction share a collection path.

Risk scores are heuristic. The notebook scale and the multi-service scale use different weights, different caps and different bands. A High score on one scale is not a High score on the other. No incident catalogue was used to check either scale. The absence of a live IAM risk row is the absence of a FAIL, not a score of zero.

Timing observations show that authentication and API collection account for almost all of the live elapsed time, while rule evaluation and risk scoring are fractions of a millisecond. That pattern explains why local fixture means cannot be compared with live end-to-end times. It does not identify an intrinsically faster service, because the calls, regions and result sizes differ.
