# Limitations, version 2

- The IAM dataset is synthetic. It contains 700 compliant and 300 misconfigured generated profiles, not a sample of a production organisation.
- Generated features and labels may be dependent. The 21 flags do not preserve Allow versus Deny.
- No independent external validation set was used for the machine-learning study.
- Offline fixtures are constructed specifications. Agreement with them is not real-world generalisation.
- Live cohorts are small. IAM, VPC, EC2 and CloudTrail each contribute one configuration family.
- The three S3 observations repeat one bucket under three versioning states.
- IAM, VPC and EC2 live reads contain no positive misconfiguration. Recall is undefined.
- The CloudTrail live read has no secure trail for comparison. Specificity and the false-positive rate are undefined.
- Manually collected ground truth for IAM shares the scanner identity and the read APIs with the detector.
- IAM-002 does not evaluate effective permissions or the full authorisation model.
- Both risk scales are heuristic. Neither is validated against external severity labels.
- UNKNOWN, ERROR and NOT_APPLICABLE stay outside binary rates. An exclusion is not a true negative.
- Each live timing figure is one observation. No latency distribution is estimated.
- The authorised account and eu-west-2 scope are narrow. No unauthorised testing and no exploitation were performed.
- The studies do not support a general claim about AWS misconfiguration detection.
- No ethics approval document was found in the local dissertation files. This report does not invent an identifier or an approval date. The proposal records the application as submitted and under review.
- The dashboard has not yet been integrated with the five-service evidence. That work is a later task.
