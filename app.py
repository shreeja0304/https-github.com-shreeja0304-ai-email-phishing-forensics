"""Main Streamlit entrypoint for AI-Powered Email & Header Spoofing / Phishing Triage Analyzer."""

from __future__ import annotations

import os

os.environ.setdefault("OMP_NUM_THREADS", "1")

import streamlit as st

from src.config import ensure_runtime_dirs
from src.evidence_integrity import EvidenceVault
from src.ml_classifier import PhishingMLPredictor
from src.ui.pages import (
    page_ai_triage,
    page_dashboard,
    page_dataset_model,
    page_integrity,
    page_investigation,
    page_reports,
    page_upload,
)
from src.ui.theme import FORENSIC_CSS

PAGES = {
    "Dashboard": page_dashboard,
    "Evidence Upload": page_upload,
    "Email Investigation": page_investigation,
    "AI Phishing Triage": page_ai_triage,
    "Evidence Integrity": page_integrity,
    "Reports": page_reports,
    "Dataset & Model": page_dataset_model,
}


def init_state() -> None:
    ensure_runtime_dirs()
    if "vault" not in st.session_state:
        st.session_state["vault"] = EvidenceVault()
    if "predictor" not in st.session_state:
        st.session_state["predictor"] = PhishingMLPredictor()
    if "email_records" not in st.session_state:
        st.session_state["email_records"] = []
    if "results" not in st.session_state:
        st.session_state["results"] = []
    if "integrity_summary" not in st.session_state:
        st.session_state["integrity_summary"] = {"overall_status": "NO_EVIDENCE"}


def main() -> None:
    st.set_page_config(
        page_title="Email Forensics & Phishing Triage",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )
    st.markdown(FORENSIC_CSS, unsafe_allow_html=True)
    init_state()

    with st.sidebar:
        st.markdown("### 🛡️ Email Forensics Triage")
        st.caption("M.Sc. Digital Forensics & InfoSec Tool")
        st.markdown("---")
        choice = st.radio("Navigation", list(PAGES.keys()), label_visibility="collapsed")
        st.markdown("---")

        vault: EvidenceVault = st.session_state["vault"]
        predictor: PhishingMLPredictor = st.session_state["predictor"]
        integrity = st.session_state.get("integrity_summary", {})
        results = st.session_state.get("results", [])

        st.markdown("**Session Status**")
        st.caption(f"ID: `{vault.session_id}`")
        st.caption(f"Emails: **{len(results)}** · Evidence: **{len(vault.items)}**")
        st.caption(f"Integrity: **{integrity.get('overall_status', 'NO_EVIDENCE')}**")
        if predictor.is_available:
            m = predictor.metadata
            tag = "Synthetic Demo" if m.get("is_synthetic_dataset") else "Custom"
            st.caption(f"ML Model: **{m.get('algorithm')}** ({tag})")
        else:
            st.caption("ML Model: **Rule-based fallback**")
        st.markdown("---")
        st.caption("Offline-first analysis · Zero auto-execution · Read-only evidence vault")

    PAGES[choice]()


if __name__ == "__main__":
    main()
