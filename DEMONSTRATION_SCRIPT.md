# Demonstration script

No screen recording was made. This file is the narration and the exact click path for a three-to-five-minute recording of the running dashboard. Record the live application. Do not substitute slides or a mock-up.

## Before you record

1. From the project folder, run `python -m streamlit run app.py`.
2. Open the local URL, usually `http://localhost:8501`.
3. In the sidebar, set **Detection model** to Random Forest, **Decision threshold** to 0.50, and **Assessment scope** to Held-out test set.
4. Confirm the green banner says benchmark mode and names the 200 held-out profiles.
5. Use a window of at least 1366 × 768 so the KPI labels fit on one line.

## Narration and actions

**Security Overview (about 40 seconds).**  
"This dashboard supports the dissertation. It is not the research contribution. The research question is whether classical models can detect synthetic IAM misconfigurations, and whether a separate heuristic can rank those findings. The banner says these are synthetic profiles, not a live AWS assessment."  
Point at the Random Forest metrics: 200 profiles, 58 predicted misconfigured, accuracy 0.930, 26 High or Critical.  
"The 26 is a heuristic-band count. It is not an external severity validation."

**Model selection (about 40 seconds).**  
Open **Model Evaluation**. Click Gradient Boosting.  
"The metrics are recalculated from the saved pipeline. Gradient Boosting on this split is accuracy 0.9500, precision 0.9808, recall 0.8500 and F1 0.9107. That is the highest observed held-out F1. It was not the rule used to select the model."  
Click Random Forest.  
"Random Forest was selected because it led training-set cross-validation F1. The gap to Gradient Boosting is smaller than the forest's fold standard deviation, so this is not a claim of statistical superiority."

**Threshold (about 30 seconds).**  
Move the sidebar threshold off 0.50 and back.  
"Leaving 0.50 switches the page to exploratory mode. The saved `predict()` rule is the 0.50 cut. The score is an uncalibrated `predict_proba` value, not the probability of a real incident."

**IAM Scanner (about 40 seconds).**  
Open **IAM Scanner**. Select a held-out profile.  
"The scanner shows the prediction, the uncalibrated score, the heuristic points and remediation. No AWS account is contacted and no credentials are requested."

**Risk Prioritisation (about 40 seconds).**  
Open **Risk Prioritisation**.  
"The bars are the notebook heuristic: 93 Low, 81 Medium, 22 High and 4 Critical. The formula is capped at 100. These bands were not validated against independent severity labels."

**Findings (about 40 seconds).**  
Return to **Security Overview**. Search for one entity name.  
"The table narrows. The accuracy card stays on the full 200-profile benchmark. Filters do not change the benchmark population."  
Select the row and show the risk-factor breakdown and remediation.

## What not to say

- Do not say the dashboard was validated on live AWS accounts.
- Do not say a model score is the probability of an incident.
- Do not say the heuristic is a certified severity rating.
- Do not say detecting all 26 High and Critical profiles proves the severity scale. Those 26 profiles are all labelled misconfigured and all carry a heavy flag.
- Do not say vulnerability tags were model inputs. They are generator annotations.
