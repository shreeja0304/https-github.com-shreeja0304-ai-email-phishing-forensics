"""Typed data models shared across parsing, analysis, ML, integrity, and reporting."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class Finding:
    """A single explainable forensic finding with supporting evidence."""

    category: str  # header, url, content, attachment, auth, integrity
    code: str
    title: str
    severity: str  # LOW, MEDIUM, HIGH, INFO
    confidence: float  # 0.0 to 1.0
    score_impact: float  # contribution to rule-based risk score
    description: str
    evidence: str = ""
    source: str = "offline"  # offline | online_enrichment

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AttachmentRecord:
    """Metadata and safe forensic inspection results for an email attachment."""

    filename: str
    content_type: str
    size_bytes: int
    extension: str
    sha256: str
    detected_file_type: str = "unknown"
    extension_mismatch: bool = False
    is_dangerous_extension: bool = False
    is_macro_office: bool = False
    is_archive: bool = False
    has_double_extension: bool = False
    suspicious_filename: bool = False
    embedded_urls: List[str] = field(default_factory=list)
    risk_level: str = "LOW"
    notes: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class URLRecord:
    """Extracted URL and lexical/behavioral phishing indicators."""

    url: str
    display_text: str = ""
    source: str = "body_text"  # body_text | body_html | attachment
    scheme: str = ""
    domain: str = ""
    registered_domain: str = ""
    subdomain: str = ""
    path: str = ""
    is_shortener: bool = False
    is_ip_based: bool = False
    is_punycode_or_unicode: bool = False
    excessive_subdomains: bool = False
    unusual_length: bool = False
    suspicious_tld: bool = False
    suspicious_keywords: List[str] = field(default_factory=list)
    lookalike_brand: Optional[str] = None
    misleading_anchor: bool = False
    hidden_link: bool = False
    risk_score: float = 0.0
    risk_level: str = "LOW"
    indicators: List[str] = field(default_factory=list)
    online_enrichment: Optional[Dict[str, Any]] = None

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class MimePartRecord:
    """Lightweight description of a MIME tree node."""

    index: int
    content_type: str
    filename: str = ""
    disposition: str = ""
    size_bytes: int = 0
    charset: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EmailRecord:
    """Normalized representation of an acquired email message."""

    email_id: str
    evidence_id: str
    source_filename: str
    source_format: str  # eml, json, csv
    sender_raw: str = ""
    sender_name: str = ""
    sender_email: str = ""
    sender_domain: str = ""
    reply_to_raw: str = ""
    reply_to_email: str = ""
    reply_to_domain: str = ""
    return_path_raw: str = ""
    return_path_email: str = ""
    return_path_domain: str = ""
    to_addrs: List[str] = field(default_factory=list)
    cc_addrs: List[str] = field(default_factory=list)
    bcc_addrs: List[str] = field(default_factory=list)
    subject: str = ""
    date_raw: str = ""
    date_iso: str = ""
    timezone: str = ""
    message_id: str = ""
    received_headers: List[str] = field(default_factory=list)
    authentication_results: List[str] = field(default_factory=list)
    received_spf: List[str] = field(default_factory=list)
    dkim_signatures: List[str] = field(default_factory=list)
    arc_auth_results: List[str] = field(default_factory=list)
    raw_headers: List[List[str]] = field(default_factory=list)
    body_plain: str = ""
    body_html: str = ""
    mime_structure: List[MimePartRecord] = field(default_factory=list)
    attachments: List[AttachmentRecord] = field(default_factory=list)
    ground_truth_label: Optional[str] = None  # Only for labeled datasets/demos
    parse_warnings: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        data = asdict(self)
        return data


@dataclass
class EvidenceItem:
    """Immutable forensic evidence record tracked in the investigation manifest."""

    evidence_id: str
    session_id: str
    original_filename: str
    stored_path: str
    size_bytes: int
    sha256_initial: str
    ingestion_timestamp_utc: str
    source_type: str
    sha256_last_verified: str = ""
    last_verified_utc: str = ""
    integrity_status: str = "VERIFIED"  # VERIFIED | TAMPERED | MISSING | UNVERIFIED
    notes: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class EmailAnalysisResult:
    """Complete forensic analysis output for a single email message."""

    email: EmailRecord
    header_findings: List[Finding] = field(default_factory=list)
    url_findings: List[Finding] = field(default_factory=list)
    content_findings: List[Finding] = field(default_factory=list)
    attachment_findings: List[Finding] = field(default_factory=list)
    auth_summary: Dict[str, Any] = field(default_factory=dict)
    routing_hops: List[Dict[str, Any]] = field(default_factory=list)
    urls: List[URLRecord] = field(default_factory=list)
    features: Dict[str, float] = field(default_factory=dict)
    rule_score: float = 0.0
    ml_score: Optional[float] = None
    ml_probability: Optional[float] = None
    ml_prediction: str = "UNAVAILABLE"
    ml_model_name: str = ""
    ml_used_fallback: bool = True
    ml_top_contributors: List[Dict[str, Any]] = field(default_factory=list)
    risk_score: float = 0.0
    risk_category: str = "LOW RISK"  # LOW RISK | MEDIUM RISK | HIGH RISK
    confidence_level: str = "MEDIUM"  # LOW | MEDIUM | HIGH
    confidence_score: float = 0.5
    priority_rank: int = 0
    analyst_recommendation: str = ""
    disclaimer: str = (
        "Risk score indicates triage priority based on forensic indicators, "
        "not definitive proof of malicious intent. Verify with manual analyst review."
    )

    @property
    def all_findings(self) -> List[Finding]:
        return (
            self.header_findings
            + self.url_findings
            + self.content_findings
            + self.attachment_findings
        )

    def to_summary_dict(self) -> Dict[str, Any]:
        return {
            "priority_rank": self.priority_rank,
            "email_id": self.email.email_id,
            "evidence_id": self.email.evidence_id,
            "source_filename": self.email.source_filename,
            "from": self.email.sender_raw,
            "to": "; ".join(self.email.to_addrs),
            "subject": self.email.subject,
            "date": self.email.date_iso or self.email.date_raw,
            "risk_score": round(self.risk_score, 1),
            "risk_category": self.risk_category,
            "rule_score": round(self.rule_score, 1),
            "ml_prediction": self.ml_prediction,
            "ml_probability": round(self.ml_probability, 4) if self.ml_probability is not None else None,
            "ml_used_fallback": self.ml_used_fallback,
            "confidence_level": self.confidence_level,
            "spf": self.auth_summary.get("spf", {}).get("status", "missing"),
            "dkim": self.auth_summary.get("dkim", {}).get("status", "missing"),
            "dmarc": self.auth_summary.get("dmarc", {}).get("status", "missing"),
            "url_count": len(self.urls),
            "attachment_count": len(self.email.attachments),
            "finding_count": len(self.all_findings),
            "high_severity_findings": sum(1 for f in self.all_findings if f.severity == "HIGH"),
            "analyst_recommendation": self.analyst_recommendation,
        }

    def to_full_dict(self) -> Dict[str, Any]:
        return {
            "email": self.email.to_dict(),
            "auth_summary": self.auth_summary,
            "routing_hops": self.routing_hops,
            "urls": [u.to_dict() for u in self.urls],
            "findings": {
                "header": [f.to_dict() for f in self.header_findings],
                "url": [f.to_dict() for f in self.url_findings],
                "content": [f.to_dict() for f in self.content_findings],
                "attachment": [f.to_dict() for f in self.attachment_findings],
            },
            "features": self.features,
            "scoring": {
                "rule_score": round(self.rule_score, 2),
                "ml_score": round(self.ml_score, 2) if self.ml_score is not None else None,
                "ml_probability": round(self.ml_probability, 4) if self.ml_probability is not None else None,
                "ml_prediction": self.ml_prediction,
                "ml_model_name": self.ml_model_name,
                "ml_used_fallback": self.ml_used_fallback,
                "ml_top_contributors": self.ml_top_contributors,
                "risk_score": round(self.risk_score, 2),
                "risk_category": self.risk_category,
                "confidence_level": self.confidence_level,
                "confidence_score": round(self.confidence_score, 3),
                "priority_rank": self.priority_rank,
                "analyst_recommendation": self.analyst_recommendation,
                "disclaimer": self.disclaimer,
            },
        }
