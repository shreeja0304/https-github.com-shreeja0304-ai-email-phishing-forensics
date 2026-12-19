"""Forensic report generation in PDF (ReportLab), CSV, and JSON formats."""

from __future__ import annotations

import csv
import io
import json
from datetime import datetime, timezone
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.platypus import (
    HRFlowable,
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

from src.models_schema import EmailAnalysisResult

NAVY = colors.HexColor("#0f172a")
SLATE = colors.HexColor("#334155")
CYAN = colors.HexColor("#0891b2")
LIGHT_BG = colors.HexColor("#f1f5f9")
BORDER = colors.HexColor("#cbd5e1")
RED = colors.HexColor("#dc2626")
AMBER = colors.HexColor("#d97706")
GREEN = colors.HexColor("#059669")


def _safe_xml(text: Any, max_len: int = 400) -> str:
    s = str(text or "")
    if len(s) > max_len:
        s = s[:max_len] + "..."
    return (
        s.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\n", " ")
        .replace("\r", "")
    )


def generate_csv_report(results: List[EmailAnalysisResult]) -> bytes:
    """Export prioritized forensic triage summary as UTF-8 CSV bytes."""
    buf = io.StringIO()
    rows = [r.to_summary_dict() for r in results]
    if not rows:
        return b"No analysis results available.\n"
    writer = csv.DictWriter(buf, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8")


def generate_json_report(
    session_id: str,
    results: List[EmailAnalysisResult],
    manifest: Dict[str, Any],
    integrity_summary: Dict[str, Any],
    model_metadata: Dict[str, Any] | None = None,
) -> bytes:
    """Export complete forensic investigation bundle as structured JSON bytes."""
    payload = {
        "report_title": "AI-Powered Email & Header Spoofing / Phishing Triage Report",
        "investigation_id": session_id,
        "generated_utc": datetime.now(timezone.utc).replace(microsecond=0).isoformat(),
        "integrity_verification": integrity_summary,
        "evidence_manifest": manifest,
        "ml_model_metadata": model_metadata or {"status": "unavailable_fallback_used"},
        "summary_counts": {
            "total_emails": len(results),
            "high_risk": sum(1 for r in results if r.risk_category == "HIGH RISK"),
            "medium_risk": sum(1 for r in results if r.risk_category == "MEDIUM RISK"),
            "low_risk": sum(1 for r in results if r.risk_category == "LOW RISK"),
        },
        "results": [r.to_full_dict() for r in results],
    }
    return json.dumps(payload, indent=2).encode("utf-8")


def generate_pdf_report(
    session_id: str,
    results: List[EmailAnalysisResult],
    manifest: Dict[str, Any],
    integrity_summary: Dict[str, Any],
    investigation_title: str = "Email Forensics & Phishing Triage Investigation Report",
    model_metadata: Dict[str, Any] | None = None,
) -> bytes:
    """Generate a structured, publication-ready forensic PDF report using ReportLab."""
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=1.5 * cm,
        rightMargin=1.5 * cm,
        topMargin=1.6 * cm,
        bottomMargin=1.6 * cm,
        title=investigation_title,
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("ForensicTitle", parent=styles["Title"], fontSize=18, textColor=NAVY, spaceAfter=4, alignment=0)
    subtitle_style = ParagraphStyle("ForensicSub", parent=styles["Normal"], fontSize=9.5, textColor=SLATE, spaceAfter=10)
    h1 = ParagraphStyle("H1", parent=styles["Heading2"], fontSize=12.5, textColor=CYAN, spaceBefore=12, spaceAfter=6)
    h2 = ParagraphStyle("H2", parent=styles["Heading3"], fontSize=10.5, textColor=NAVY, spaceBefore=8, spaceAfter=3)
    body = ParagraphStyle("Body", parent=styles["Normal"], fontSize=8.5, textColor=colors.HexColor("#1e293b"), leading=11.5)
    small = ParagraphStyle("Small", parent=styles["Normal"], fontSize=7.5, textColor=SLATE, leading=9.5)

    story: List[Any] = []
    now_str = datetime.now(timezone.utc).replace(microsecond=0).isoformat()

    # Header block
    story.append(Paragraph(_safe_xml(investigation_title, 140), title_style))
    story.append(
        Paragraph(
            f"<b>Investigation ID:</b> {_safe_xml(session_id)} &nbsp;&nbsp;|&nbsp;&nbsp; "
            f"<b>Generated (UTC):</b> {now_str}",
            subtitle_style,
        )
    )
    story.append(HRFlowable(width="100%", thickness=1.5, color=CYAN, spaceAfter=10))

    # Executive Summary Metrics Table
    total = len(results)
    high_c = sum(1 for r in results if r.risk_category == "HIGH RISK")
    med_c = sum(1 for r in results if r.risk_category == "MEDIUM RISK")
    low_c = sum(1 for r in results if r.risk_category == "LOW RISK")
    int_status = integrity_summary.get("overall_status", "UNVERIFIED")
    int_color = GREEN if int_status == "VERIFIED" else (AMBER if int_status == "NO_EVIDENCE" else RED)

    story.append(Paragraph("1. Executive Summary & Integrity Status", h1))
    kpi_data = [
        ["Total Emails", "HIGH RISK", "MEDIUM RISK", "LOW RISK", "Evidence Integrity"],
        [str(total), str(high_c), str(med_c), str(low_c), int_status],
    ]
    kpi_tbl = Table(kpi_data, colWidths=[3.3 * cm, 3.1 * cm, 3.3 * cm, 3.1 * cm, 5.2 * cm])
    kpi_tbl.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), NAVY),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, 0), 8.5),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ("BACKGROUND", (0, 1), (-1, 1), LIGHT_BG),
        ("FONTNAME", (0, 1), (-1, 1), "Helvetica-Bold"),
        ("FONTSIZE", (0, 1), (-1, 1), 11),
        ("TEXTCOLOR", (1, 1), (1, 1), RED),
        ("TEXTCOLOR", (2, 1), (2, 1), AMBER),
        ("TEXTCOLOR", (3, 1), (3, 1), GREEN),
        ("TEXTCOLOR", (4, 1), (4, 1), int_color),
        ("GRID", (0, 0), (-1, -1), 0.5, BORDER),
        ("TOPPADDING", (0, 0), (-1, -1), 6),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
    ]))
    story.append(kpi_tbl)
    story.append(Spacer(1, 6))

    model_desc = (
        f"{model_metadata.get('algorithm')} ({model_metadata.get('model_version')}) | "
        f"Dataset: {'Synthetic Demo' if model_metadata.get('is_synthetic_dataset') else model_metadata.get('dataset_label', 'Custom')}"
        if model_metadata and model_metadata.get("model_version")
        else "Rule-based fallback active (no trained ML model bundled/loaded)"
    )
    story.append(Paragraph(f"<b>ML Classifier Status:</b> {_safe_xml(model_desc, 180)}", body))
    story.append(
        Paragraph(
            f"<b>Audit Chain Verification:</b> {_safe_xml(integrity_summary.get('audit_chain_message', 'Not verified'), 160)}",
            body,
        )
    )
    story.append(Spacer(1, 4))
    story.append(
        Paragraph(
            "<i>Disclaimer: Risk scores support digital forensics triage prioritization and do not constitute "
            "definitive proof of malicious intent without corroborating analyst review.</i>",
            small,
        )
    )

    # Evidence Inventory
    story.append(Paragraph("2. Evidence Inventory & SHA-256 Hashes", h1))
    items = manifest.get("items", [])
    if items:
        ev_rows = [["Evidence ID", "Filename", "Size (B)", "SHA-256 Digest", "Status"]]
        for it in items:
            ev_rows.append([
                _safe_xml(it.get("evidence_id", ""), 20),
                _safe_xml(it.get("original_filename", ""), 34),
                str(it.get("size_bytes", 0)),
                Paragraph(f"<font name='Courier' size='6.2'>{_safe_xml(it.get('sha256_initial', ''), 64)}</font>", small),
                _safe_xml(it.get("integrity_status", ""), 16),
            ])
        ev_tbl = Table(ev_rows, colWidths=[2.4 * cm, 4.2 * cm, 1.8 * cm, 7.6 * cm, 2.0 * cm], repeatRows=1)
        ev_tbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), SLATE),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7.2),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(ev_tbl)
    else:
        story.append(Paragraph("No evidence files recorded in manifest.", body))

    # Email Triage Overview Table
    story.append(Paragraph("3. Prioritized Email Triage Overview", h1))
    if results:
        ov_rows = [["#", "Subject", "From", "SPF/DKIM/DMARC", "Score", "Category", "ML"]]
        for r in results:
            auth_txt = (
                f"{r.auth_summary.get('spf', {}).get('status', '?')}/"
                f"{r.auth_summary.get('dkim', {}).get('status', '?')}/"
                f"{r.auth_summary.get('dmarc', {}).get('status', '?')}"
            )
            ml_txt = f"{r.ml_prediction} ({r.ml_probability:.2f})" if r.ml_probability is not None else "Fallback"
            ov_rows.append([
                str(r.priority_rank),
                Paragraph(_safe_xml(r.email.subject or "(No subject)", 55), small),
                Paragraph(_safe_xml(r.email.sender_email or r.email.sender_raw, 36), small),
                auth_txt,
                f"{r.risk_score:.1f}",
                r.risk_category,
                ml_txt,
            ])
        ov_tbl = Table(ov_rows, colWidths=[0.8 * cm, 4.9 * cm, 3.6 * cm, 2.7 * cm, 1.3 * cm, 2.3 * cm, 2.4 * cm], repeatRows=1)
        ov_style = [
            ("BACKGROUND", (0, 0), (-1, 0), NAVY),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 7),
            ("GRID", (0, 0), (-1, -1), 0.4, BORDER),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
            ("ALIGN", (0, 0), (0, -1), "CENTER"),
            ("ALIGN", (4, 0), (5, -1), "CENTER"),
        ]
        for idx, r in enumerate(results, start=1):
            c = RED if r.risk_category == "HIGH RISK" else (AMBER if r.risk_category == "MEDIUM RISK" else GREEN)
            ov_style.append(("TEXTCOLOR", (5, idx), (5, idx), c))
            ov_style.append(("FONTNAME", (5, idx), (5, idx), "Helvetica-Bold"))
        ov_tbl.setStyle(TableStyle(ov_style))
        story.append(ov_tbl)
    else:
        story.append(Paragraph("No emails analyzed.", body))

    # Detailed Findings per Email (cap to top 25 in PDF to keep report readable)
    if results:
        story.append(PageBreak())
        story.append(Paragraph("4. Detailed Email Forensic Findings", h1))
        for r in results[:25]:
            cat_hex = "#dc2626" if r.risk_category == "HIGH RISK" else ("#d97706" if r.risk_category == "MEDIUM RISK" else "#059669")
            story.append(
                Paragraph(
                    f"Rank #{r.priority_rank}: {_safe_xml(r.email.subject or '(No subject)', 95)} "
                    f"&nbsp;[<font color='{cat_hex}'>{r.risk_category} — {r.risk_score:.1f}/100</font>]",
                    h2,
                )
            )
            meta_txt = (
                f"<b>Email ID:</b> {_safe_xml(r.email.email_id)} | "
                f"<b>Evidence ID:</b> {_safe_xml(r.email.evidence_id)} | "
                f"<b>Source:</b> {_safe_xml(r.email.source_filename, 60)}<br/>"
                f"<b>From:</b> {_safe_xml(r.email.sender_raw, 100)} | "
                f"<b>Reply-To:</b> {_safe_xml(r.email.reply_to_raw or 'N/A', 70)}<br/>"
                f"<b>Return-Path:</b> {_safe_xml(r.email.return_path_raw or 'N/A', 70)} | "
                f"<b>Date:</b> {_safe_xml(r.email.date_iso or r.email.date_raw or 'N/A', 40)}<br/>"
                f"<b>Scores:</b> Rule={r.rule_score:.1f}/100 | "
                f"ML={f'{r.ml_score:.1f}/100 ({r.ml_prediction})' if r.ml_score is not None else 'Fallback (no model)'} | "
                f"Confidence={r.confidence_level} ({r.confidence_score:.2f})"
            )
            story.append(Paragraph(meta_txt, body))
            story.append(Spacer(1, 3))

            findings = r.all_findings
            if findings:
                f_rows = [["Category", "Severity", "Finding", "Evidence"]]
                for f in findings[:12]:
                    f_rows.append([
                        f.category.upper(),
                        f.severity,
                        Paragraph(_safe_xml(f.title, 70), small),
                        Paragraph(_safe_xml(f.evidence, 110), small),
                    ])
                f_tbl = Table(f_rows, colWidths=[2.0 * cm, 1.7 * cm, 5.8 * cm, 8.5 * cm])
                f_tbl.setStyle(TableStyle([
                    ("BACKGROUND", (0, 0), (-1, 0), SLATE),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 6.8),
                    ("GRID", (0, 0), (-1, -1), 0.35, BORDER),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, LIGHT_BG]),
                ]))
                story.append(f_tbl)
            else:
                story.append(Paragraph("No forensic anomalies flagged for this message.", small))

            if r.urls:
                story.append(Spacer(1, 2))
                u_preview = "; ".join(f"{u.domain} ({u.risk_level})" for u in r.urls[:5])
                story.append(Paragraph(f"<b>URLs ({len(r.urls)}):</b> {_safe_xml(u_preview, 180)}", small))

            if r.email.attachments:
                att_preview = "; ".join(
                    f"{a.filename} [{a.extension}, {a.risk_level}, SHA256:{a.sha256[:12]}...]"
                    for a in r.email.attachments[:5]
                )
                story.append(Paragraph(f"<b>Attachments ({len(r.email.attachments)}):</b> {_safe_xml(att_preview, 220)}", small))

            story.append(Paragraph(f"<b>Analyst Recommendation:</b> {_safe_xml(r.analyst_recommendation, 260)}", small))
            story.append(HRFlowable(width="100%", thickness=0.5, color=BORDER, spaceBefore=5, spaceAfter=6))

        if len(results) > 25:
            story.append(Paragraph(f"Note: Showing top 25 prioritized emails in PDF detail section out of {len(results)} total. Full records are available in the JSON export.", small))

    def _footer(canvas, doc_obj):
        canvas.saveState()
        canvas.setFont("Helvetica", 7.5)
        canvas.setFillColor(SLATE)
        canvas.drawString(1.5 * cm, 0.9 * cm, f"AI-Powered Email Forensics Triage  |  Session {session_id}  |  Confidential Investigation Output")
        canvas.drawRightString(A4[0] - 1.5 * cm, 0.9 * cm, f"Page {doc_obj.page}")
        canvas.restoreState()

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return buffer.getvalue()
