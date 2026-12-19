"""Feature extraction pipeline converting forensic analysis signals into ML-ready features."""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List

from bs4 import BeautifulSoup

from src.models_schema import EmailRecord, Finding, URLRecord

# Ordered numeric feature schema shared identically across training and inference
NUMERIC_FEATURE_NAMES: List[str] = [
    "reply_to_mismatch",
    "return_path_mismatch",
    "display_name_spoof",
    "sender_domain_suspicious",
    "sender_domain_length",
    "sender_domain_entropy",
    "spf_fail",
    "spf_missing",
    "dkim_fail",
    "dkim_missing",
    "dmarc_fail",
    "dmarc_missing",
    "header_anomaly_count",
    "routing_hop_count",
    "url_count",
    "suspicious_url_count",
    "ip_url_count",
    "shortener_url_count",
    "lookalike_url_count",
    "unicode_url_count",
    "misleading_anchor_count",
    "hidden_link_count",
    "max_url_length",
    "avg_url_risk_score",
    "urgency_indicator",
    "credential_indicator",
    "html_form_present",
    "html_plain_mismatch",
    "attachment_count",
    "dangerous_attachment_count",
    "macro_attachment_count",
    "ext_mismatch_count",
    "subject_length",
    "subject_exclamations",
    "body_length",
]

FEATURE_HUMAN_LABELS: Dict[str, str] = {
    "reply_to_mismatch": "From vs Reply-To domain mismatch",
    "return_path_mismatch": "Return-Path domain mismatch",
    "display_name_spoof": "Display name brand/email spoofing",
    "sender_domain_suspicious": "Suspicious sender domain traits",
    "sender_domain_length": "Sender domain length",
    "sender_domain_entropy": "Sender domain randomness (entropy)",
    "spf_fail": "SPF failure/softfail",
    "spf_missing": "SPF result missing",
    "dkim_fail": "DKIM verification failure",
    "dkim_missing": "DKIM result missing",
    "dmarc_fail": "DMARC failure",
    "dmarc_missing": "DMARC result missing",
    "header_anomaly_count": "Total header anomaly count",
    "routing_hop_count": "SMTP routing hop count",
    "url_count": "Total URLs extracted",
    "suspicious_url_count": "High/medium-risk URL count",
    "ip_url_count": "IP-address URL count",
    "shortener_url_count": "URL shortener count",
    "lookalike_url_count": "Lookalike/typosquatted URL count",
    "unicode_url_count": "Unicode/punycode URL count",
    "misleading_anchor_count": "Misleading link anchor text count",
    "hidden_link_count": "Hidden link count",
    "max_url_length": "Maximum URL length",
    "avg_url_risk_score": "Average URL risk score",
    "urgency_indicator": "Urgency/threat language cues",
    "credential_indicator": "Credential/financial request cues",
    "html_form_present": "Embedded HTML form/script",
    "html_plain_mismatch": "HTML vs plain-text discrepancy",
    "attachment_count": "Total attachments",
    "dangerous_attachment_count": "Dangerous/double-ext attachments",
    "macro_attachment_count": "Macro-enabled Office attachments",
    "ext_mismatch_count": "Attachment extension mismatches",
    "subject_length": "Subject line length",
    "subject_exclamations": "Exclamation marks in subject",
    "body_length": "Email body character length",
}


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(text)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def build_text_blob(email_record: EmailRecord) -> str:
    """Create unified NLP text string from subject, sender display name, and visible body."""
    html_text = ""
    if email_record.body_html:
        soup = BeautifulSoup(email_record.body_html, "html.parser")
        for tag in soup(["script", "style"]):
            tag.decompose()
        html_text = " ".join(soup.get_text(" ", strip=True).split())
    combined = " ".join(
        part for part in (
            email_record.subject,
            email_record.sender_name,
            email_record.body_plain,
            html_text,
        )
        if part
    )
    return re.sub(r"\s+", " ", combined).strip()[:12000]


def extract_features(
    email_record: EmailRecord,
    header_findings: List[Finding],
    url_findings: List[Finding],
    content_findings: List[Finding],
    attachment_findings: List[Finding],
    auth_summary: Dict[str, Any],
    urls: List[URLRecord],
    routing_hops: List[Dict[str, Any]],
) -> Dict[str, float]:
    """Compute structured numeric feature dict matching NUMERIC_FEATURE_NAMES."""
    all_codes = {f.code for f in (header_findings + url_findings + content_findings + attachment_findings)}

    spf_status = auth_summary.get("spf", {}).get("status", "missing")
    dkim_status = auth_summary.get("dkim", {}).get("status", "missing")
    dmarc_status = auth_summary.get("dmarc", {}).get("status", "missing")

    sender_dom = email_record.sender_domain or ""
    susp_dom_flags = sum(
        1 for c in ("SENDER_LOOKALIKE_DOMAIN", "SENDER_IDN_HOMOGRAPH", "SENDER_SUSPICIOUS_TLD", "SENDER_DOMAIN_ANOMALY")
        if c in all_codes
    )

    body_text = build_text_blob(email_record)
    url_scores = [u.risk_score for u in urls]
    url_lengths = [len(u.url) for u in urls]

    header_anom = sum(1 for f in header_findings if f.category == "header" and f.severity in ("LOW", "MEDIUM", "HIGH"))

    features: Dict[str, float] = {
        "reply_to_mismatch": 1.0 if "REPLY_TO_MISMATCH" in all_codes else 0.0,
        "return_path_mismatch": 1.0 if "RETURN_PATH_MISMATCH" in all_codes else 0.0,
        "display_name_spoof": 1.0 if ("DISPLAY_NAME_EMAIL_SPOOF" in all_codes or "DISPLAY_NAME_BRAND_IMPERSONATION" in all_codes) else 0.0,
        "sender_domain_suspicious": float(susp_dom_flags),
        "sender_domain_length": float(len(sender_dom)),
        "sender_domain_entropy": round(_shannon_entropy(sender_dom), 3),
        "spf_fail": 1.0 if spf_status in ("fail", "softfail", "permerror") else 0.0,
        "spf_missing": 1.0 if spf_status in ("missing", "none", "neutral") else 0.0,
        "dkim_fail": 1.0 if dkim_status in ("fail", "permerror") else 0.0,
        "dkim_missing": 1.0 if dkim_status in ("missing", "none") else 0.0,
        "dmarc_fail": 1.0 if dmarc_status == "fail" else 0.0,
        "dmarc_missing": 1.0 if dmarc_status in ("missing", "none") else 0.0,
        "header_anomaly_count": float(header_anom),
        "routing_hop_count": float(len(routing_hops)),
        "url_count": float(len(urls)),
        "suspicious_url_count": float(sum(1 for u in urls if u.risk_level in ("MEDIUM", "HIGH"))),
        "ip_url_count": float(sum(1 for u in urls if u.is_ip_based)),
        "shortener_url_count": float(sum(1 for u in urls if u.is_shortener)),
        "lookalike_url_count": float(sum(1 for u in urls if u.lookalike_brand)),
        "unicode_url_count": float(sum(1 for u in urls if u.is_punycode_or_unicode)),
        "misleading_anchor_count": float(sum(1 for u in urls if u.misleading_anchor)),
        "hidden_link_count": float(sum(1 for u in urls if u.hidden_link)),
        "max_url_length": float(max(url_lengths) if url_lengths else 0),
        "avg_url_risk_score": round(sum(url_scores) / len(url_scores), 2) if url_scores else 0.0,
        "urgency_indicator": 1.0 if "CONTENT_URGENCY_LANGUAGE" in all_codes else 0.0,
        "credential_indicator": 1.0 if "CONTENT_CREDENTIAL_HARVEST" in all_codes else 0.0,
        "html_form_present": 1.0 if ("HTML_SUSPICIOUS_FORM" in all_codes or "HTML_EMBEDDED_SCRIPT" in all_codes) else 0.0,
        "html_plain_mismatch": 1.0 if "HTML_PLAIN_MISMATCH" in all_codes else 0.0,
        "attachment_count": float(len(email_record.attachments)),
        "dangerous_attachment_count": float(
            sum(1 for a in email_record.attachments if a.is_dangerous_extension or a.has_double_extension)
        ),
        "macro_attachment_count": float(sum(1 for a in email_record.attachments if a.is_macro_office)),
        "ext_mismatch_count": float(sum(1 for a in email_record.attachments if a.extension_mismatch)),
        "subject_length": float(len(email_record.subject or "")),
        "subject_exclamations": float((email_record.subject or "").count("!")),
        "body_length": float(len(body_text)),
    }
    return features
