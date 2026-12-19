"""Reusable HTML/Streamlit UI components for the forensic dashboard."""

from __future__ import annotations

import html
from typing import Any, Dict

import streamlit as st

from src.models_schema import Finding


def render_banner(title: str, subtitle: str) -> None:
    st.markdown(
        f"""
        <div class="forensic-banner">
            <h1>{html.escape(title)}</h1>
            <p>{html.escape(subtitle)}</p>
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_kpi(label: str, value: str | int, sub: str = "", accent: str = "cyan") -> None:
    accent_cls = {
        "cyan": "kpi-cyan",
        "red": "kpi-red",
        "amber": "kpi-amber",
        "green": "kpi-green",
    }.get(accent, "kpi-cyan")
    st.markdown(
        f"""
        <div class="kpi-card {accent_cls}">
            <div class="kpi-label">{html.escape(str(label))}</div>
            <div class="kpi-value">{html.escape(str(value))}</div>
            <div class="kpi-sub">{html.escape(str(sub))}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def risk_badge_html(level: str) -> str:
    lvl = (level or "").upper()
    if "HIGH" in lvl or lvl == "PHISHING" or lvl == "FAIL" or lvl == "TAMPERED":
        cls = "badge-high"
    elif "MEDIUM" in lvl or lvl in ("SOFTFAIL", "MISSING", "WARN"):
        cls = "badge-medium"
    elif "LOW" in lvl or lvl in ("LEGITIMATE", "PASS", "VERIFIED"):
        cls = "badge-low"
    else:
        cls = "badge-info"
    return f'<span class="badge {cls}">{html.escape(lvl)}</span>'


def render_integrity_banner(integrity_summary: Dict[str, Any]) -> None:
    status = integrity_summary.get("overall_status", "NO_EVIDENCE")
    if status == "VERIFIED":
        st.markdown(
            f"""<div class="integrity-ok">
                <strong>Evidence Integrity VERIFIED</strong> &nbsp;|&nbsp;
                {integrity_summary.get('verified_count', 0)}/{integrity_summary.get('total_items', 0)} source files match initial SHA-256 hashes
                &nbsp;|&nbsp; {html.escape(integrity_summary.get('audit_chain_message', ''))}
            </div>""",
            unsafe_allow_html=True,
        )
    elif status == "FAILED":
        tampered = ", ".join(integrity_summary.get("tampered_ids", [])) or "none"
        missing = ", ".join(integrity_summary.get("missing_ids", [])) or "none"
        st.markdown(
            f"""<div class="integrity-fail">
                <strong>EVIDENCE INTEGRITY CHECK FAILED</strong> &nbsp;|&nbsp;
                Tampered: {html.escape(tampered)} &nbsp;|&nbsp; Missing: {html.escape(missing)}
                &nbsp;|&nbsp; Audit chain: {html.escape(integrity_summary.get('audit_chain_message', ''))}
            </div>""",
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            """<div class="integrity-idle">
                <strong>Vault Ready</strong> — Upload email evidence (.eml, .json, .csv, .zip) to acquire SHA-256 hashes and start chain-of-custody tracking.
            </div>""",
            unsafe_allow_html=True,
        )


def render_finding_card(finding: Finding) -> None:
    sev = finding.severity.upper()
    cls = "finding-high" if sev == "HIGH" else ("finding-medium" if sev == "MEDIUM" else "finding-low")
    src_badge = (
        '<span class="badge badge-info">ONLINE</span>'
        if finding.source == "online_enrichment"
        else '<span class="badge badge-info">OFFLINE</span>'
    )
    ev_html = f'<div class="finding-ev">{html.escape(finding.evidence)}</div>' if finding.evidence else ""
    st.markdown(
        f"""
        <div class="finding-card {cls}">
            <div class="finding-title">
                {risk_badge_html(sev)} &nbsp; {html.escape(finding.title)}
                &nbsp; {src_badge}
                <span style="float:right; font-size:0.75rem; color:#94a3b8;">
                    {html.escape(finding.category.upper())} &middot; conf {finding.confidence:.0%} &middot; impact +{finding.score_impact:.0f}
                </span>
            </div>
            <div class="finding-desc">{html.escape(finding.description)}</div>
            {ev_html}
        </div>
        """,
        unsafe_allow_html=True,
    )
