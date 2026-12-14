# Dashboard integration plan

This plan describes a later change to the existing Streamlit application. The application is not modified by the combined evaluation. No real-time security event is invented, and no page should present a saved experiment as a live monitor.

## Current application

`app.py` navigates eight pages: Security Overview, Model Evaluation, Model Comparison, IAM Scanner, Risk Prioritisation, Policy Explorer, Explainable AI and Methodology. Those pages read the synthetic IAM study, the saved model scores and the notebook heuristic. They do not read the S3, VPC, EC2 or CloudTrail evidence directories.

## Proposed presentation

A later integration can add a research-evidence area with the following sections. Each section should name its evidence class in the page title.

1. IAM machine-learning evaluation. Keep the current held-out tables, the selection rule and the statement that Gradient Boosting has the highest observed held-out F1 while Random Forest remains the selected model. Do not recompute the choice from the held-out set.

2. Five AWS domains. Add a catalogue page for IAM, S3, VPC, EC2 and CloudTrail. For each rule, show whether it is implemented, whether a live run exists, and whether an offline cohort exists. IAM-001, IAM-002 and IAM-003 should be marked implemented and not live-evaluated.

3. Multi-service rule catalogue. Read the generated catalogue text. Show the finding class, the remediation already stored with the rule, and the limitation already stored with the rule.

4. Preserved live evidence. Show the saved S3, VPC, EC2 and CloudTrail counts, including the word undefined where a rate has no denominator. Label S3 as repeated observations of one bucket. Do not display a pooled accuracy.

5. Offline results. Show VPC, EC2 and CloudTrail fixture counts in separate tables. State that S3 has no separate offline cohort. Do not add fixture true positives to live true positives.

6. Detection time. Show the saved live end-to-end values and the local IAM inference means in separate charts, with the workload named on each bar. Do not sort the live bars into a ranking.

7. Risk and remediation. Show the notebook weights and the multi-service weights on separate pages or in clearly titled panels. Include the caps and the sentence that the scales are not calibrated to each other. Remediation text should be the text already stored for the factor or the rule.

8. Methodology and limitations. Link the objective traceability table, the missing ethics file, the shared CloudTrail identity, and the decision not to claim statistical significance.

## Boundary

Saved experimental evidence is a historical record of a named run. A live monitoring view would require a new authorised collection, a visible timestamp, and an explicit statement that the view is not the dissertation experiment. Until that collection exists, the interface should not show a moving alert feed, a current account risk score, or a count of events. The existing approval flags stay false unless a later, separate authorisation changes them.
