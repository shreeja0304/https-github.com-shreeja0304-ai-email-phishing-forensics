"""All 7 interactive Streamlit pages for the forensic dashboard."""

from __future__ import annotations

import html
from pathlib import Path
from typing import List

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from src.config import SAMPLE_DATA_DIR
from src.dataset_manager import (
    PUBLIC_DATASET_CATALOG,
    generate_synthetic_demo_dataset,
    load_labeled_dataset_bytes,
)
from src.email_parser import parse_evidence_bytes
from src.evidence_integrity import EvidenceVault
from src.ml_classifier import MODEL_REGISTRY, PhishingMLPredictor, train_and_evaluate
from src.models_schema import EmailAnalysisResult, EmailRecord
from src.report_generator import generate_csv_report, generate_json_report, generate_pdf_report
from src.risk_scorer import analyze_batch
from src.ui.components import (
    render_banner,
    render_finding_card,
    render_integrity_banner,
    render_kpi,
    risk_badge_html,
)


def _plotly_dark(fig: go.Figure, height: int = 300) -> go.Figure:
    fig.update_layout(
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(15,23,42,0.45)",
        font=dict(color="#e2e8f0", size=12),
        height=height,
        margin=dict(l=24, r=20, t=36, b=24),
        legend=dict(bgcolor="rgba(0,0,0,0)", font=dict(color="#cbd5e1")),
    )
    return fig


def _get_vault() -> EvidenceVault:
    return st.session_state["vault"]


def _get_predictor() -> PhishingMLPredictor:
    return st.session_state["predictor"]


def _get_results() -> List[EmailAnalysisResult]:
    return st.session_state.get("results", [])


def _rerun_analysis(enable_online_enrichment: bool = False) -> None:
    vault = _get_vault()
    records: List[EmailRecord] = st.session_state.get("email_records", [])
    if not records:
        st.session_state["results"] = []
        return
    # Pre-analysis integrity verification
    vault.verify_all(stage="PRE_ANALYSIS")
    results = analyze_batch(
        records,
        predictor=_get_predictor(),
        enable_online_enrichment=enable_online_enrichment,
    )
    st.session_state["results"] = results
    # Save derived parsed output strictly separate from raw immutable evidence
    vault.save_parsed_artifact(
        "latest_analysis_summary.json",
        [r.to_summary_dict() for r in results],
    )
    # Post-analysis integrity verification
    integrity = vault.verify_all(stage="POST_ANALYSIS")
    st.session_state["integrity_summary"] = integrity


def _ingest_files_and_analyze(file_tuples: List[tuple[str, bytes]], enable_online: bool, notes: str = "") -> None:
    vault = _get_vault()
    new_records: List[EmailRecord] = []
    warnings_all: List[str] = []
    errors_all: List[str] = []

    progress = st.progress(0.0, text="Acquiring forensic evidence...")
    total = max(len(file_tuples), 1)
    for idx, (fname, raw_bytes) in enumerate(file_tuples, start=1):
        try:
            item = vault.ingest_bytes(fname, raw_bytes, notes=notes)
            parsed_recs, warns = parse_evidence_bytes(raw_bytes, fname, evidence_id=item.evidence_id)
            new_records.extend(parsed_recs)
            warnings_all.extend(warns)
            vault.record_event(
                action="EVIDENCE_PARSED",
                evidence_id=item.evidence_id,
                details=f"Extracted {len(parsed_recs)} email record(s) from '{fname}'.",
            )
        except Exception as exc:
            errors_all.append(f"{fname}: {exc}")
        progress.progress(idx / total, text=f"Processed {idx}/{total}: {fname}")

    progress.empty()
    if new_records:
        existing = st.session_state.get("email_records", [])
        existing.extend(new_records)
        st.session_state["email_records"] = existing
        _rerun_analysis(enable_online_enrichment=enable_online)
        st.success(f"Acquired and analyzed {len(new_records)} email(s) across {len(file_tuples) - len(errors_all)} evidence file(s).")
    elif vault.items:
        # Ensure integrity status updates even when an uploaded archive contained no supported email files
        st.session_state["integrity_summary"] = vault.verify_all(stage="POST_INGEST")
        st.info(
            "Evidence file(s) were hashed and stored in the vault, but **0 supported email records** "
            "(`.eml`, `.json`, `.csv`) were found inside. Upload `.eml`/`.json`/`.csv` files or a ZIP containing them."
        )
    if warnings_all:
        skipped_unsup = [w for w in warnings_all if w.startswith("Skipped unsupported archive member:")]
        other_warns = [w for w in warnings_all if not w.startswith("Skipped unsupported archive member:")]
        if skipped_unsup:
            preview = ", ".join(w.replace("Skipped unsupported archive member: ", "") for w in skipped_unsup[:5])
            extra = f" (+{len(skipped_unsup) - 5} more)" if len(skipped_unsup) > 5 else ""
            st.warning(f"Skipped {len(skipped_unsup)} unsupported archive member(s): {preview}{extra}")
        for w in other_warns[:8]:
            st.warning(w)
    for e in errors_all:
        st.error(e)


# ---------------------------------------------------------------------------
# 1. DASHBOARD
# ---------------------------------------------------------------------------
def page_dashboard() -> None:
    render_banner(
        "Digital Forensics Email & Phishing Triage Dashboard",
        "Real-time header spoofing detection, offline URL/attachment inspection, ML risk triage, and SHA-256 evidence integrity.",
    )
    integrity = st.session_state.get("integrity_summary", {"overall_status": "NO_EVIDENCE"})
    render_integrity_banner(integrity)

    results = _get_results()
    if not results:
        st.info("No emails analyzed yet. Go to **Evidence Upload** to upload `.eml`, `.json`, `.csv`, or `.zip` files — or load the clearly labeled synthetic demo evidence below for a quick walkthrough.")
        if st.button("Load Synthetic Demo Evidence (for Presentation)", type="primary"):
            _load_sample_demo_bundle(enable_online=False)
            st.rerun()
        return

    high_c = sum(1 for r in results if r.risk_category == "HIGH RISK")
    med_c = sum(1 for r in results if r.risk_category == "MEDIUM RISK")
    low_c = sum(1 for r in results if r.risk_category == "LOW RISK")
    spoof_c = sum(
        1 for r in results
        if any(f.category in ("header", "auth") and f.severity in ("HIGH", "MEDIUM") for f in r.header_findings)
    )
    att_anom_c = sum(1 for r in results if any(f.severity in ("HIGH", "MEDIUM") for f in r.attachment_findings))

    c1, c2, c3, c4, c5, c6 = st.columns(6)
    with c1:
        render_kpi("Total Analyzed", len(results), f"{len(_get_vault().items)} evidence file(s)", "cyan")
    with c2:
        render_kpi("High Risk", high_c, "Immediate triage", "red")
    with c3:
        render_kpi("Medium Risk", med_c, "Analyst review", "amber")
    with c4:
        render_kpi("Low Risk", low_c, "Standard vigilance", "green")
    with c5:
        render_kpi("Spoofing Signals", spoof_c, "Header/Auth anomalies", "amber")
    with c6:
        render_kpi("Attachment Alerts", att_anom_c, "Med/High risk files", "red" if att_anom_c else "green")

    # Charts Row 1
    ch1, ch2 = st.columns([1, 1.35])
    with ch1:
        st.subheader("Risk Category Distribution")
        fig_pie = go.Figure(
            data=[go.Pie(
                labels=["HIGH RISK", "MEDIUM RISK", "LOW RISK"],
                values=[high_c, med_c, low_c],
                hole=0.58,
                marker=dict(colors=["#ef4444", "#f59e0b", "#10b981"]),
                textinfo="label+value",
            )]
        )
        fig_pie.update_layout(showlegend=False)
        st.plotly_chart(_plotly_dark(fig_pie, 290), use_container_width=True)

    with ch2:
        st.subheader("Risk Score Distribution (0–100)")
        scores = [r.risk_score for r in results]
        fig_hist = px.histogram(
            x=scores,
            nbins=12,
            range_x=[0, 100],
            labels={"x": "Composite Risk Score", "y": "Email Count"},
            color_discrete_sequence=["#22d3ee"],
        )
        fig_hist.add_vline(x=35, line_dash="dash", line_color="#f59e0b", annotation_text="Med (35)")
        fig_hist.add_vline(x=70, line_dash="dash", line_color="#ef4444", annotation_text="High (70)")
        st.plotly_chart(_plotly_dark(fig_hist, 290), use_container_width=True)

    # Charts Row 2
    ch3, ch4 = st.columns(2)
    with ch3:
        st.subheader("Findings Breakdown by Category")
        cat_counts = {}
        for r in results:
            for f in r.all_findings:
                cat_counts[f.category.upper()] = cat_counts.get(f.category.upper(), 0) + 1
        if cat_counts:
            df_cat = pd.DataFrame([{"Category": k, "Count": v} for k, v in sorted(cat_counts.items())])
            fig_bar = px.bar(df_cat, x="Category", y="Count", color="Category",
                             color_discrete_sequence=["#22d3ee", "#ef4444", "#f59e0b", "#818cf8", "#10b981"])
            fig_bar.update_layout(showlegend=False)
            st.plotly_chart(_plotly_dark(fig_bar, 270), use_container_width=True)
        else:
            st.caption("No findings recorded.")

    with ch4:
        st.subheader("Email Authentication Health (SPF / DKIM / DMARC)")
        auth_rows = []
        for proto in ("spf", "dkim", "dmarc"):
            statuses = {"pass": 0, "fail/softfail": 0, "missing/none": 0}
            for r in results:
                st_val = r.auth_summary.get(proto, {}).get("status", "missing")
                if st_val == "pass":
                    statuses["pass"] += 1
                elif st_val in ("fail", "softfail", "permerror"):
                    statuses["fail/softfail"] += 1
                else:
                    statuses["missing/none"] += 1
            for k, v in statuses.items():
                auth_rows.append({"Protocol": proto.upper(), "Status": k, "Count": v})
        df_auth = pd.DataFrame(auth_rows)
        fig_auth = px.bar(
            df_auth, x="Protocol", y="Count", color="Status", barmode="stack",
            color_discrete_map={"pass": "#10b981", "fail/softfail": "#ef4444", "missing/none": "#64748b"},
        )
        st.plotly_chart(_plotly_dark(fig_auth, 270), use_container_width=True)

    # Priority Queue Table
    st.subheader("Priority Triage Queue")
    df_sum = pd.DataFrame([r.to_summary_dict() for r in results])
    display_cols = [
        "priority_rank", "risk_score", "risk_category", "ml_prediction",
        "from", "subject", "spf", "dkim", "dmarc", "url_count", "attachment_count", "high_severity_findings",
    ]
    st.dataframe(df_sum[display_cols], use_container_width=True, hide_index=True)


def _load_sample_demo_bundle(enable_online: bool = False) -> None:
    sample_files = sorted(
        p for p in SAMPLE_DATA_DIR.glob("*")
        if p.is_file() and p.suffix.lower() in (".eml", ".json", ".csv", ".zip")
    )
    if not sample_files:
        st.error("No sample demo files found in data/sample/.")
        return
    file_tuples = [(p.name, p.read_bytes()) for p in sample_files]
    _ingest_files_and_analyze(
        file_tuples,
        enable_online=enable_online,
        notes="SYNTHETIC DEMONSTRATION EVIDENCE (clearly labeled sample data)",
    )


# ---------------------------------------------------------------------------
# 2. EVIDENCE UPLOAD
# ---------------------------------------------------------------------------
def page_upload() -> None:
    render_banner(
        "Evidence Acquisition & Upload",
        "Original files are hashed with SHA-256 and stored immutably before parsing. Parsed outputs are saved separately.",
    )

    col_left, col_right = st.columns([1.6, 1])
    with col_left:
        uploaded = st.file_uploader(
            "Upload email evidence (.eml, .json, .csv, .zip)",
            type=["eml", "json", "csv", "zip"],
            accept_multiple_files=True,
            help="Archives are inspected safely in memory; dangerous attachments are never extracted or executed.",
        )
        enable_online = st.checkbox(
            "Enable optional online URL redirect enrichment (requests HEAD check — OFF by default)",
            value=False,
            help="Offline analysis runs by default. Enabling this performs rate-limited HEAD checks with timeouts and caching. Never opens a browser.",
        )
        analyst_note = st.text_input("Optional acquisition note (recorded in chain-of-custody log)", placeholder="e.g., Case #2026-04 phishing report from SOC mailbox")

        if st.button("Acquire Evidence & Run Forensic Analysis", type="primary", disabled=not uploaded):
            file_tuples = [(f.name, f.getvalue()) for f in uploaded]
            _ingest_files_and_analyze(file_tuples, enable_online=enable_online, notes=analyst_note)

    with col_right:
        st.markdown("#### Quick Academic Demo")
        st.caption(
            "Loads clearly labeled **synthetic** sample emails (`.eml`, `.json`, `.csv`) "
            "demonstrating spoofing, credential phishing, lookalike URLs, double-extension attachments, "
            "and legitimate corporate messages."
        )
        if st.button("Load Synthetic Demo Evidence", use_container_width=True):
            _load_sample_demo_bundle(enable_online=False)
            st.rerun()

        st.markdown("---")
        st.markdown("#### Evidence Handling Controls")
        st.markdown(
            "- Original bytes written read-only to isolated session vault\n"
            "- SHA-256 recorded at ingestion, before & after analysis\n"
            "- ZIP slip (`..`) & uncompressed-size bombs blocked\n"
            "- Attachments **never** executed; URLs **never** opened"
        )

    st.markdown("---")
    if _get_vault().items:
        st.subheader("Acquired Evidence in Current Session")
        ev_df = pd.DataFrame([it.to_dict() for it in _get_vault().items.values()])
        st.dataframe(
            ev_df[["evidence_id", "original_filename", "source_type", "size_bytes", "sha256_initial", "integrity_status", "ingestion_timestamp_utc"]],
            use_container_width=True,
            hide_index=True,
        )
        if st.button("Clear Current Investigation Session (Start New Session)"):
            st.session_state["vault"] = EvidenceVault()
            st.session_state["email_records"] = []
            st.session_state["results"] = []
            st.session_state["integrity_summary"] = {"overall_status": "NO_EVIDENCE"}
            st.rerun()


# ---------------------------------------------------------------------------
# 3. EMAIL INVESTIGATION
# ---------------------------------------------------------------------------
def page_investigation() -> None:
    render_banner(
        "Email Forensic Investigation",
        "Inspect sender/recipient metadata, authentication verdicts, raw headers, routing hops, MIME tree, URLs, and attachments.",
    )
    results = _get_results()
    if not results:
        st.info("No emails loaded yet. Acquire evidence in **Evidence Upload** first.")
        return

    # Filters
    f1, f2, f3 = st.columns([2, 1, 1])
    with f1:
        query = st.text_input("Search subject, sender, domain, or evidence ID", placeholder="e.g., paypal, invoice, gmail.com")
    with f2:
        cat_filter = st.multiselect("Risk Category", ["HIGH RISK", "MEDIUM RISK", "LOW RISK"], default=["HIGH RISK", "MEDIUM RISK", "LOW RISK"])
    with f3:
        sort_by = st.selectbox("Sort By", ["Risk Score (High → Low)", "Risk Score (Low → High)", "Subject (A–Z)", "Findings Count"])

    filtered = [
        r for r in results
        if r.risk_category in cat_filter
        and (
            not query
            or query.lower() in (r.email.subject + r.email.sender_raw + r.email.email_id + r.email.evidence_id + r.email.source_filename).lower()
        )
    ]
    if sort_by == "Risk Score (Low → High)":
        filtered.sort(key=lambda r: r.risk_score)
    elif sort_by == "Subject (A–Z)":
        filtered.sort(key=lambda r: (r.email.subject or "").lower())
    elif sort_by == "Findings Count":
        filtered.sort(key=lambda r: len(r.all_findings), reverse=True)

    if not filtered:
        st.warning("No emails match the current filter.")
        return

    options = {
        f"#{r.priority_rank} [{r.risk_score:.0f}/100 | {r.risk_category}] — {r.email.subject or '(No subject)'} ({r.email.sender_email or r.email.source_filename})": r
        for r in filtered
    }
    selected_label = st.selectbox(f"Select email to inspect ({len(filtered)} shown)", list(options.keys()))
    res = options[selected_label]
    em = res.email

    st.markdown(
        f"""<div style="background:#111b2e; border:1px solid #1e3a5f; border-radius:10px; padding:0.9rem 1.1rem; margin:0.6rem 0 0.9rem 0;">
            {risk_badge_html(res.risk_category)} &nbsp;
            <strong style="font-size:1.05rem;">{html.escape(em.subject or '(No subject)')}</strong>
            <span style="float:right; font-weight:700; color:#22d3ee;">Score: {res.risk_score:.1f} / 100</span><br/>
            <span style="font-size:0.83rem; color:#94a3b8;">
                <strong>From:</strong> {html.escape(em.sender_raw or 'N/A')} &nbsp;|&nbsp;
                <strong>Reply-To:</strong> {html.escape(em.reply_to_raw or 'N/A')} &nbsp;|&nbsp;
                <strong>Return-Path:</strong> {html.escape(em.return_path_raw or 'N/A')}<br/>
                <strong>To:</strong> {html.escape(', '.join(em.to_addrs) or 'N/A')} &nbsp;|&nbsp;
                <strong>CC:</strong> {html.escape(', '.join(em.cc_addrs) or 'N/A')} &nbsp;|&nbsp;
                <strong>Date:</strong> {html.escape(em.date_iso or em.date_raw or 'N/A')} ({html.escape(em.timezone or 'n/a')})<br/>
                <strong>Message-ID:</strong> {html.escape(em.message_id or 'Missing')} &nbsp;|&nbsp;
                <strong>Evidence ID:</strong> {html.escape(em.evidence_id)} ({html.escape(em.source_filename)})
            </span>
        </div>""",
        unsafe_allow_html=True,
    )

    # Auth quick bar
    a1, a2, a3, a4 = st.columns(4)
    for col, proto in zip((a1, a2, a3), ("spf", "dkim", "dmarc")):
        st_val = res.auth_summary.get(proto, {}).get("status", "missing")
        accent = "green" if st_val == "pass" else ("red" if st_val in ("fail", "permerror", "softfail") else "amber")
        with col:
            render_kpi(proto.upper(), st_val.upper(), "Auth header verdict", accent)
    with a4:
        render_kpi("Routing Hops", len(res.routing_hops), "Received headers parsed", "cyan")

    t_over, t_hdr, t_body, t_url, t_att, t_mime = st.tabs([
        f"Findings ({len(res.all_findings)})",
        "Headers & Routing",
        "Body Inspection",
        f"URLs ({len(res.urls)})",
        f"Attachments ({len(em.attachments)})",
        "MIME Structure",
    ])

    with t_over:
        if not res.all_findings:
            st.success("No suspicious indicators flagged for this email.")
        else:
            for f in sorted(res.all_findings, key=lambda x: x.score_impact, reverse=True):
                render_finding_card(f)

    with t_hdr:
        st.markdown("#### Chronological SMTP Routing Hops")
        if res.routing_hops:
            st.dataframe(
                pd.DataFrame([
                    {
                        "Hop": h["hop"],
                        "From Host": h["from_host"],
                        "By Host": h["by_host"],
                        "Protocol": h["protocol"],
                        "IPs": ", ".join(h["ips"]),
                        "Timestamp": h["timestamp_iso"],
                        "Flags": ", ".join(h["flags"]),
                    }
                    for h in res.routing_hops
                ]),
                use_container_width=True,
                hide_index=True,
            )
        else:
            st.caption("No Received headers available.")

        st.markdown("#### Raw Headers (Preserved Order)")
        if em.raw_headers:
            raw_txt = "\n".join(f"{k}: {v}" for k, v in em.raw_headers)
            st.markdown(f'<div class="mono-box">{html.escape(raw_txt)}</div>', unsafe_allow_html=True)
        else:
            st.caption("No raw headers captured.")

    with t_body:
        b1, b2 = st.columns(2)
        with b1:
            st.markdown("#### Plain-Text Body")
            st.markdown(
                f'<div class="mono-box">{html.escape(em.body_plain or "(Empty plain-text body)")}</div>',
                unsafe_allow_html=True,
            )
        with b2:
            st.markdown("#### HTML Body (Raw Source — Never Executed)")
            st.markdown(
                f'<div class="mono-box">{html.escape(em.body_html or "(No HTML part)")}</div>',
                unsafe_allow_html=True,
            )

    with t_url:
        if res.urls:
            st.caption("URLs are inspected statically (offline) and never opened automatically.")
            url_rows = [
                {
                    "Risk": u.risk_level,
                    "Score": u.risk_score,
                    "Domain": u.domain,
                    "Source": u.source,
                    "URL": u.url,
                    "Anchor Text": u.display_text,
                    "Indicators": "; ".join(u.indicators),
                    "Online Check": (
                        f"HTTP {u.online_enrichment.get('http_status')} -> {u.online_enrichment.get('final_domain')}"
                        if u.online_enrichment and u.online_enrichment.get("status") == "checked"
                        else ("Offline" if not u.online_enrichment else f"Error: {u.online_enrichment.get('error', '')}")
                    ),
                }
                for u in sorted(res.urls, key=lambda x: x.risk_score, reverse=True)
            ]
            st.dataframe(pd.DataFrame(url_rows), use_container_width=True, hide_index=True)
        else:
            st.info("No URLs extracted from this email.")

    with t_att:
        if em.attachments:
            st.caption("Attachments are hashed and inspected via magic bytes only — never executed or auto-extracted.")
            att_rows = [
                {
                    "Filename": a.filename,
                    "Risk": a.risk_level,
                    "Ext": a.extension,
                    "Detected Type": a.detected_file_type,
                    "Mismatch": a.extension_mismatch,
                    "Double Ext": a.has_double_extension,
                    "Macro Office": a.is_macro_office,
                    "Size (B)": a.size_bytes,
                    "SHA-256": a.sha256,
                    "Embedded URLs": len(a.embedded_urls),
                    "Notes": "; ".join(a.notes),
                }
                for a in em.attachments
            ]
            st.dataframe(pd.DataFrame(att_rows), use_container_width=True, hide_index=True)
        else:
            st.info("No attachments found in this email.")

    with t_mime:
        if em.mime_structure:
            st.dataframe(pd.DataFrame([m.to_dict() for m in em.mime_structure]), use_container_width=True, hide_index=True)
        else:
            st.caption("MIME tree metadata is only populated for raw `.eml` messages.")


# ---------------------------------------------------------------------------
# 4. AI PHISHING TRIAGE
# ---------------------------------------------------------------------------
def page_ai_triage() -> None:
    render_banner(
        "AI Phishing Triage & Explainability",
        "Compare deterministic forensic rule scores with calibrated ML phishing probability and inspect feature contributions.",
    )
    results = _get_results()
    predictor = _get_predictor()

    if predictor.is_available:
        meta = predictor.metadata
        origin_tag = "SYNTHETIC DEMO MODEL" if meta.get("is_synthetic_dataset") else meta.get("dataset_label", "Custom Dataset")
        st.success(f"Active ML Model: **{meta.get('algorithm')}** (`{meta.get('model_version')}`) · Calibrated: `{meta.get('calibrated')}` · Training Data: **{origin_tag}**")
        if meta.get("is_synthetic_dataset"):
            st.caption("Note: Current model was trained on the synthetic demonstration dataset. Import a real public corpus in **Dataset & Model** for research benchmarking.")
    else:
        st.warning("No trained ML model is loaded — **Rule-Based Fallback** is currently active. Train a model in **Dataset & Model** to enable ML scoring.")

    if not results:
        st.info("Upload and analyze emails first.")
        return

    # Comparison Chart across emails
    st.subheader("Rule-Based Score vs ML Risk Probability")
    df_cmp = pd.DataFrame([
        {
            "Email": f"#{r.priority_rank} {(r.email.subject or 'No subj')[:26]}",
            "Rule Score": r.rule_score,
            "ML Score": r.ml_score if r.ml_score is not None else 0.0,
            "Final Score": r.risk_score,
            "Has ML": r.ml_score is not None,
        }
        for r in results[:20]
    ])
    fig_cmp = go.Figure()
    fig_cmp.add_trace(go.Bar(name="Rule Score", x=df_cmp["Email"], y=df_cmp["Rule Score"], marker_color="#22d3ee"))
    if df_cmp["Has ML"].any():
        fig_cmp.add_trace(go.Bar(name="ML Score (%)", x=df_cmp["Email"], y=df_cmp["ML Score"], marker_color="#a78bfa"))
    fig_cmp.add_trace(go.Scatter(name="Final Triage Score", x=df_cmp["Email"], y=df_cmp["Final Score"], mode="lines+markers", line=dict(color="#ef4444", width=2)))
    fig_cmp.update_layout(barmode="group", yaxis_range=[0, 105], xaxis_tickangle=-25)
    st.plotly_chart(_plotly_dark(fig_cmp, 340), use_container_width=True)

    # Single email deep triage
    opts = {f"#{r.priority_rank} [{r.risk_category} · {r.risk_score:.1f}] — {r.email.subject or '(No subject)'}": r for r in results}
    sel = st.selectbox("Inspect Triage Explanation For", list(opts.keys()))
    res = opts[sel]

    m1, m2, m3, m4 = st.columns(4)
    with m1:
        accent = "red" if res.risk_category == "HIGH RISK" else ("amber" if res.risk_category == "MEDIUM RISK" else "green")
        render_kpi("Composite Risk", f"{res.risk_score:.1f}", res.risk_category, accent)
    with m2:
        render_kpi("Rule Engine", f"{res.rule_score:.1f}", f"{len(res.all_findings)} findings", "cyan")
    with m3:
        if res.ml_score is not None:
            render_kpi("ML Probability", f"{res.ml_score:.1f}%", res.ml_prediction, "amber" if res.ml_score >= 50 else "green")
        else:
            render_kpi("ML Status", "Fallback", "No trained model", "amber")
    with m4:
        render_kpi("Confidence", res.confidence_level, f"Score {res.confidence_score:.2f}", "cyan")

    st.info(f"**Analyst Recommendation:** {res.analyst_recommendation}")
    st.caption(res.disclaimer)

    c_left, c_right = st.columns(2)
    with c_left:
        st.subheader("Explainable ML Contributors")
        if res.ml_top_contributors:
            df_contrib = pd.DataFrame(res.ml_top_contributors)
            fig_c = px.bar(
                df_contrib, x="contribution", y="label", orientation="h",
                color="direction",
                color_discrete_map={"increases_risk": "#ef4444", "decreases_risk": "#10b981"},
                labels={"contribution": "Feature Contribution", "label": "Feature"},
            )
            fig_c.update_layout(yaxis={"categoryorder": "total ascending"})
            st.plotly_chart(_plotly_dark(fig_c, 300), use_container_width=True)
        else:
            st.caption("No ML feature attributions available (rule-based fallback active or no non-zero ML weights).")

    with c_right:
        st.subheader("Key Supporting Forensic Indicators")
        for f in sorted(res.all_findings, key=lambda x: x.score_impact, reverse=True)[:6]:
            render_finding_card(f)


# ---------------------------------------------------------------------------
# 5. EVIDENCE INTEGRITY
# ---------------------------------------------------------------------------
def page_integrity() -> None:
    render_banner(
        "Digital Forensics Evidence Integrity & Chain of Custody",
        "SHA-256 verification of immutable uploaded files, manifest export, and hash-chained audit trail.",
    )
    vault = _get_vault()

    col_btn1, col_btn2 = st.columns([1, 2])
    with col_btn1:
        if st.button("Run Live Integrity Verification Now", type="primary"):
            summary = vault.verify_all(stage="MANUAL_USER_CHECK")
            st.session_state["integrity_summary"] = summary
    with col_btn2:
        st.caption(f"Investigation Session ID: `{vault.session_id}`  |  Vault: `data/evidence/{vault.session_id}`")

    summary = st.session_state.get("integrity_summary", vault.verify_all(stage="VIEW"))
    st.session_state["integrity_summary"] = summary
    render_integrity_banner(summary)

    st.subheader("Evidence Manifest")
    if vault.items:
        df_m = pd.DataFrame([it.to_dict() for it in vault.items.values()])
        st.dataframe(
            df_m[["evidence_id", "original_filename", "size_bytes", "sha256_initial", "sha256_last_verified", "integrity_status", "last_verified_utc"]],
            use_container_width=True,
            hide_index=True,
        )
        d1, d2 = st.columns(2)
        with d1:
            st.download_button(
                "Download Evidence Manifest (JSON)",
                data=vault.export_manifest_json().encode("utf-8"),
                file_name=f"{vault.session_id}_manifest.json",
                mime="application/json",
            )
        with d2:
            st.download_button(
                "Download Chain-of-Custody Log (JSONL)",
                data=vault.export_audit_jsonl().encode("utf-8"),
                file_name=f"{vault.session_id}_chain_of_custody.jsonl",
                mime="application/x-ndjson",
            )
    else:
        st.info("No evidence items acquired in this session yet.")

    st.subheader("Chain-of-Custody Audit Trail (Hash-Chained)")
    entries = vault.get_audit_entries()
    if entries:
        st.dataframe(
            pd.DataFrame([
                {
                    "Timestamp (UTC)": e.get("timestamp_utc"),
                    "Action": e.get("action"),
                    "Evidence ID": e.get("evidence_id"),
                    "Status": e.get("status"),
                    "Details": e.get("details"),
                    "Entry Hash": (e.get("entry_hash", ""))[:16] + "...",
                }
                for e in entries
            ]),
            use_container_width=True,
            hide_index=True,
        )


# ---------------------------------------------------------------------------
# 6. REPORTS
# ---------------------------------------------------------------------------
def page_reports() -> None:
    render_banner(
        "Forensic Report Generation",
        "Generate verifiable PDF, CSV, and JSON investigation reports containing hashes, anomalies, ML assessments, and recommendations.",
    )
    results = _get_results()
    vault = _get_vault()
    integrity = st.session_state.get("integrity_summary", vault.verify_all(stage="REPORT_EXPORT"))
    model_meta = _get_predictor().metadata

    report_title = st.text_input(
        "PDF Report Title",
        value="AI-Powered Email Forensics & Phishing Triage Report",
    )

    if not results:
        st.info("Analyze at least one email before generating full forensic reports.")
        return

    c1, c2, c3 = st.columns(3)
    with c1:
        render_kpi("Emails Included", len(results), "Prioritized order", "cyan")
    with c2:
        render_kpi("Evidence Files", len(vault.items), integrity.get("overall_status", "UNVERIFIED"), "green" if integrity.get("overall_status") == "VERIFIED" else "red")
    with c3:
        render_kpi("Total Findings", sum(len(r.all_findings) for r in results), "Header/URL/Content/Att", "amber")

    pdf_bytes = generate_pdf_report(
        session_id=vault.session_id,
        results=results,
        manifest=vault.get_manifest_dict(),
        integrity_summary=integrity,
        investigation_title=report_title,
        model_metadata=model_meta,
    )
    csv_bytes = generate_csv_report(results)
    json_bytes = generate_json_report(
        session_id=vault.session_id,
        results=results,
        manifest=vault.get_manifest_dict(),
        integrity_summary=integrity,
        model_metadata=model_meta,
    )

    b1, b2, b3 = st.columns(3)
    with b1:
        st.download_button(
            "Download Forensic PDF Report",
            data=pdf_bytes,
            file_name=f"{vault.session_id}_forensic_report.pdf",
            mime="application/pdf",
            type="primary",
            use_container_width=True,
        )
    with b2:
        st.download_button(
            "Download Triage Summary (CSV)",
            data=csv_bytes,
            file_name=f"{vault.session_id}_triage_summary.csv",
            mime="text/csv",
            use_container_width=True,
        )
    with b3:
        st.download_button(
            "Download Complete Bundle (JSON)",
            data=json_bytes,
            file_name=f"{vault.session_id}_forensic_bundle.json",
            mime="application/json",
            use_container_width=True,
        )

    st.caption(f"Report bundle sizes — PDF: {len(pdf_bytes):,} B · CSV: {len(csv_bytes):,} B · JSON: {len(json_bytes):,} B")


# ---------------------------------------------------------------------------
# 7. DATASET & MODEL
# ---------------------------------------------------------------------------
def page_dataset_model() -> None:
    render_banner(
        "Dataset Ingestion & ML Model Training",
        "Train Scikit-learn phishing classifiers using TF-IDF + forensic features with deduplication, calibration, and real held-out evaluation.",
    )

    predictor = _get_predictor()
    if predictor.is_available:
        meta = predictor.metadata
        metrics = meta.get("metrics", {})
        st.subheader(f"Active Model: {meta.get('algorithm')} ({meta.get('model_version')})")
        if meta.get("is_synthetic_dataset"):
            st.warning(meta.get("warning", "Trained on synthetic demonstration dataset."))
        else:
            st.info(meta.get("warning", ""))

        k1, k2, k3, k4, k5 = st.columns(5)
        with k1:
            render_kpi("Accuracy", f"{metrics.get('accuracy', 0):.3f}", f"{metrics.get('test_samples', 0)} test emails", "cyan")
        with k2:
            render_kpi("Precision", f"{metrics.get('precision', 0):.3f}", "Phishing class", "green")
        with k3:
            render_kpi("Recall", f"{metrics.get('recall', 0):.3f}", "Detection rate", "amber")
        with k4:
            render_kpi("F1 Score", f"{metrics.get('f1_score', 0):.3f}", "Harmonic mean", "cyan")
        with k5:
            auc = metrics.get("roc_auc")
            render_kpi("ROC-AUC", f"{auc:.3f}" if auc is not None else "N/A", f"Total N={meta.get('total_samples', 0)}", "green")

        c_cm, c_imp = st.columns(2)
        with c_cm:
            cm = metrics.get("confusion_matrix", [[0, 0], [0, 0]])
            st.markdown("#### Confusion Matrix (Held-Out Test Split)")
            fig_cm = go.Figure(data=go.Heatmap(
                z=cm,
                x=["Pred Legit", "Pred Phish"],
                y=["Actual Legit", "Actual Phish"],
                text=cm,
                texttemplate="%{text}",
                colorscale="Blues",
            ))
            st.plotly_chart(_plotly_dark(fig_cm, 290), use_container_width=True)

        with c_imp:
            top_feats = meta.get("top_numeric_features", [])
            st.markdown("#### Top Numeric Forensic Features")
            if top_feats:
                df_imp = pd.DataFrame(top_feats)
                fig_i = px.bar(df_imp, x="importance", y="label", orientation="h", color_discrete_sequence=["#22d3ee"])
                fig_i.update_layout(yaxis={"categoryorder": "total ascending"})
                st.plotly_chart(_plotly_dark(fig_i, 290), use_container_width=True)
    else:
        st.warning("No serialized model found yet. Train one below using your own labeled dataset or the synthetic demo dataset.")

    st.markdown("---")
    st.subheader("Train or Retrain Classifier")
    t1, t2 = st.columns([1.4, 1])
    with t1:
        algo = st.selectbox("Algorithm", list(MODEL_REGISTRY.keys()), index=1)
        test_size = st.slider("Held-out test split fraction", min_value=0.15, max_value=0.40, value=0.25, step=0.05)
        calibrate = st.checkbox("Apply sigmoid probability calibration (CalibratedClassifierCV)", value=True)
        uploaded_ds = st.file_uploader(
            "Import labeled training dataset (.csv or .json with 'label' column — separate from investigation evidence)",
            type=["csv", "json", "eml"],
            accept_multiple_files=False,
        )

    with t2:
        st.markdown("#### Synthetic Demo Training Set")
        st.caption("Generates a clearly labeled synthetic CSV (160 unique balanced messages) so you can test the real Scikit-learn pipeline completely offline.")
        use_synth = st.button("Train on Synthetic Demo Dataset", use_container_width=True)

    if use_synth:
        with st.spinner("Generating synthetic demo dataset and training model..."):
            ds_path = generate_synthetic_demo_dataset(n_per_class=80, seed=42)
            labeled, stats = load_labeled_dataset_bytes(ds_path.read_bytes(), ds_path.name)
            meta = train_and_evaluate(
                labeled,
                algorithm_name=algo,
                test_size=test_size,
                dataset_label="synthetic_demo_training_dataset.csv (SYNTHETIC)",
                is_synthetic=True,
                calibrate=calibrate,
            )
            predictor.load()
            if st.session_state.get("email_records"):
                _rerun_analysis(enable_online_enrichment=False)
            st.success(f"Trained {meta['algorithm']} ({meta['model_version']}) on {stats['usable_rows']} unique synthetic emails (duplicates removed: {stats['duplicates_removed']}).")
            st.rerun()

    if uploaded_ds is not None:
        if st.button("Train on Uploaded Dataset", type="primary"):
            with st.spinner("Validating, deduplicating, and training model..."):
                try:
                    labeled, stats = load_labeled_dataset_bytes(uploaded_ds.getvalue(), uploaded_ds.name)
                    st.write("Dataset ingestion summary:", stats)
                    meta = train_and_evaluate(
                        labeled,
                        algorithm_name=algo,
                        test_size=test_size,
                        dataset_label=uploaded_ds.name,
                        is_synthetic=False,
                        calibrate=calibrate,
                    )
                    predictor.load()
                    if st.session_state.get("email_records"):
                        _rerun_analysis(enable_online_enrichment=False)
                    st.success(f"Model trained and saved: {meta['algorithm']} ({meta['model_version']}).")
                    st.rerun()
                except Exception as exc:
                    st.error(f"Training failed: {exc}")

    st.markdown("---")
    st.subheader("Recommended Open-Source Research Datasets")
    st.caption("Large external corpora are NOT bundled in this repository; download directly according to each license.")
    st.dataframe(pd.DataFrame(PUBLIC_DATASET_CATALOG), use_container_width=True, hide_index=True)
