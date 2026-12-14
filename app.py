"""AWS Cloud Security Intelligence — dissertation dashboard entry point."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import streamlit as st

from src.ui import init_state, render_sidebar

st.set_page_config(
    page_title="AWS Cloud Security Intelligence",
    page_icon=":material/shield:",
    layout="wide",
    initial_sidebar_state="expanded",
)

st.markdown(
    f"<style>{(ROOT / 'assets' / 'styles.css').read_text(encoding='utf-8')}</style>",
    unsafe_allow_html=True,
)

init_state()
render_sidebar()

navigation = st.navigation(
    {
        "Security Overview": [
            st.Page("views/security_overview.py", title="Security Intelligence", icon=":material/shield:", default=True),
        ],
        "Multi-Service AWS Security": [
            st.Page("views/multiservice_assessment.py", title="Service Assessment", icon=":material/account_tree:", url_path="service-assessment"),
            st.Page("views/rule_catalogue.py", title="Rule Catalogue", icon=":material/list_alt:", url_path="rule-catalogue"),
            st.Page("views/experimental_findings.py", title="Experimental Findings", icon=":material/fact_check:", url_path="experimental-findings"),
            st.Page("views/risk_heuristics.py", title="Risk Heuristics", icon=":material/priority_high:", url_path="risk-heuristics"),
        ],
        "Experimental Evaluation": [
            st.Page("views/combined_evaluation.py", title="Combined Evaluation", icon=":material/analytics:", url_path="combined-evaluation"),
            st.Page("views/detection_time.py", title="Detection Time", icon=":material/timer:", url_path="detection-time"),
        ],
        "IAM Machine Learning Research": [
            st.Page("views/overview.py", title="IAM Study Overview", icon=":material/monitoring:", url_path="iam-overview"),
            st.Page("views/model_evaluation.py", title="Model Evaluation", icon=":material/model_training:", url_path="model-evaluation"),
            st.Page("views/model_comparison.py", title="Model Comparison", icon=":material/compare_arrows:", url_path="model-comparison"),
            st.Page("views/iam_scanner.py", title="IAM Scanner", icon=":material/policy:", url_path="iam-scanner"),
            st.Page("views/risk_prioritisation.py", title="IAM Risk Prioritisation", icon=":material/speed:", url_path="iam-risk"),
            st.Page("views/policy_explorer.py", title="Policy Explorer", icon=":material/data_object:", url_path="policy-explorer"),
            st.Page("views/explainable_ai.py", title="Explainable AI", icon=":material/psychology:", url_path="explainable-ai"),
        ],
        "Research Methodology": [
            st.Page("views/methodology.py", title="IAM Methodology", icon=":material/menu_book:", url_path="methodology"),
            st.Page("views/objective_traceability.py", title="Objective Traceability", icon=":material/checklist:", url_path="objective-traceability"),
        ],
    },
    position="sidebar",
)
navigation.run()
