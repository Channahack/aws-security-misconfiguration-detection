# Objective traceability, version 2

Source: `7005SCN_CW1 proposal one.docx`, Realistic Objectives. The wording is not rewritten.

Research question: How effectively can an automated framework detect and prioritise security misconfigurations in AWS cloud environments?

Status of the question: partially demonstrated.

| Identifier | Original wording | Classification |
| --- | --- | --- |
| OBJ-1 | Identify selected AWS security misconfigurations. | Partially achieved |
| OBJ-2 | Develop an automated rule-based detection framework. | Partially achieved |
| OBJ-3 | Prioritise findings using contextual security factors. | Partially achieved |
| OBJ-4 | Evaluate detection performance and risk-prioritisation effectiveness. | Partially achieved |

OBJ-1 is implemented by fifteen rules and by the machine-learning study on synthetic profiles. Live evidence identifies disabled and suspended S3 versioning and an empty CloudTrail inventory. The new IAM live read does not identify a misconfiguration: IAM-001 is not applicable and IAM-002 and IAM-003 pass. Positive IAM, VPC and EC2 cases remain fixtures or synthetic profiles. Selected misconfigurations have been identified in some authorised settings, not across the services as a live phenomenon.

OBJ-2 is implemented by the rule modules, collectors and regression tests, now including a closed live IAM run. The framework can execute the rules. The live IAM result does not exercise a failing console-MFA, administrative-indicator or stale-key case. The machine-learning detector remains a different instrument. Development of the framework is therefore evidenced, while live demonstration of detection across the rule set is not complete.

OBJ-3 is implemented by two heuristics. The notebook heuristic uses full administrator access, public principal, PassRole wildcard, privilege-escalation actions, wildcard resource, wildcard action, MFA disabled and production context, with a cap of 100 and bands Low, Medium, High and Critical. The multi-service heuristic uses exposure, permission indicators, resource context and impact, with class caps 24, 49, 74 and 100. IAM offline FAIL scores are 53, 63 and 33. The live IAM run adds no scored finding. Neither scale is checked against external severity. Prioritisation exists as a documented heuristic, not as a validated ranking.

OBJ-4 is implemented by held-out metrics, fixture tables, live tables and the timing files, now including IAM. Undefined rates are preserved. Samples are small, S3 repeats one bucket, and no significance test is reported. Evaluation has been carried out on the available evidence. Effectiveness, in the sense of the research question, is not established as a single result.

The controlled-environment deliverable remains partial: live misconfigurations were limited to S3 versioning states and an empty trail inventory. The prototype deliverable remains partial for the same reason, although the IAM rules now have a live execution record. The dashboard deliverable remains partial because the five-service evidence is not yet shown in the application. The evaluation-results deliverable remains partial because several live rates have empty denominators.

No ethics file was available locally. The proposal states that the application was submitted and under review. No approval identifier is invented.
