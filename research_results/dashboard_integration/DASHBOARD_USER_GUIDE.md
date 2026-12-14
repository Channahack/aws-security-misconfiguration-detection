# Dashboard user guide

From the project root:

```text
streamlit run app.py
```

The application listens on the local machine. It does not call AWS. Leave every `operator_approved` and `live_execution_authorised` flag false. Do not use the "Measure prediction latency" control on the model-comparison page if the saved timing sample must stay untouched: that control measures the local machine and is not part of the historical table.

## Navigation

The sidebar is grouped.

- Security Overview: Security Intelligence, at the root URL.
- Multi-Service AWS Security: Service Assessment, Rule Catalogue, Experimental Findings, Risk Heuristics.
- Experimental Evaluation: Combined Evaluation, Detection Time.
- IAM Machine Learning Research: IAM Study Overview, Model Evaluation, Model Comparison, IAM Scanner, IAM Risk Prioritisation, Policy Explorer, Explainable AI.
- Research Methodology: IAM Methodology, Objective Traceability.

If the sidebar shows "View 6 more", that control reveals the last six pages. Each page also has its own path, for example `/service-assessment`, `/combined-evaluation`, and `/objective-traceability`.

The IAM controls in the sidebar (model, decision threshold, held-out or all-profiles scope) apply to the machine-learning pages. They do not start a cloud scan. The default model is Random Forest and the default threshold is 0.50, which is the published comparison point. Changing them recalculates the IAM pages only.

## How to read the new pages

Security Intelligence lists verified counts and names the CSV or code each block comes from. It does not show a pooled AWS accuracy.

Service Assessment is one service at a time. IAM on that page is the synthetic model study, with an explicit statement that IAM-001, IAM-002, and IAM-003 were not run live. The other services show a saved experimental row. `UNKNOWN` and `ERROR` are not passes.

Rule Catalogue lists the 15 implemented checks and can be filtered by service, finding class, and rule.

Experimental Findings filters the 181 saved rows. Export writes the current filter to CSV. A count of rows is not a detection rate. `EXP-EC2-A` appears twice in the identifier because the fixture and the live run are different evidence.

Risk Heuristics has two radio choices. The scores are not ranked against each other. Both are research heuristics without external severity calibration.

Combined Evaluation keeps training selection separate from held-out performance, and keeps each live service separate from its offline fixtures. Undefined means the denominator was zero. N/A means the cohort does not exist or the metric was not part of that comparison.

Detection Time shows the saved durations. Local inference and live collection are different measurements. The table order is the saved experimental order, not a speed ranking.

Objective Traceability quotes the approved objective wording and keeps every objective at Partially achieved.

## What the banner means

"Research mode · Historical experimental evidence" means the figures are saved experiments. The application is not watching an account and it does not invent incidents.
