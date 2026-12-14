"""Isolated acceptance probe for a missing saved file.

This is not a dashboard page. It calls the dashboard loader against a path
that was never created, and it does not delete research evidence.
"""

from pathlib import Path

import streamlit as st

from src.research_dashboard import require_file

TARGET = Path(__file__).with_name("absent_limitations.md")
REAL = Path(__file__).resolve().parents[3] / "research_results" / "combined_evaluation" / "COMBINED_RESEARCH_LIMITATIONS.md"

st.title("Isolated missing-file check")
st.write(f"Original limitations file still present: {REAL.is_file()}")
try:
    require_file(TARGET)
except FileNotFoundError as exc:
    st.error(str(exc))
