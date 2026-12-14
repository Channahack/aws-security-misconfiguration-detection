# Dashboard integration plan, version 2

The Streamlit application still presents the IAM machine-learning study. It does not yet present the five-service rule evidence. This plan does not change the dashboard.

A later integration should show three labelled areas.

1. Held-out machine-learning results, with the training-CV selection distinguished from the highest observed held-out F1, and with the notebook risk bands on their own scale.
2. Offline fixture results by service, including the IAM cohort of 19 fixtures, with exclusions visible and without a pooled accuracy.
3. Live reads, including EXP-IAM-LIVE, with undefined precision, recall, F1 or specificity left blank or marked undefined rather than shown as zero.

The IAM live view should state that IAM-001 is NOT_APPLICABLE, that IAM-002 and IAM-003 are true negatives, and that no live risk score exists because no FAIL was returned. Account identifiers and access-key identifiers stay redacted. The integration must not rerun an AWS collection from the dashboard.

Version 1 of this plan said the IAM rules had no live evaluation. That sentence is obsolete. The absence of a live positive IAM case remains.
