"""Risk scoring, rule vs ML combination, confidence estimation, prioritization, and analyst triage."""

from __future__ import annotations

from typing import List, Optional, Tuple

from src.attachment_analyzer import build_attachment_findings
from src.config import RISK_LOW_MAX, RISK_MEDIUM_MAX
from src.feature_extractor import build_text_blob, extract_features
from src.header_analyzer import analyze_headers
from src.ml_classifier import PhishingMLPredictor
from src.models_schema import EmailAnalysisResult, EmailRecord, Finding
from src.url_analyzer import analyze_urls_and_content


def _compute_rule_score(findings: List[Finding]) -> float:
    """
    Aggregate forensic finding impacts into a bounded 0-100 rule-based score.
    Uses diminishing returns inside categories so a single missing header never produces a high score.
    """
    if not findings:
        return 0.0

    cat_caps = {
        "auth": 42.0,
        "header": 48.0,
        "url": 48.0,
        "content": 38.0,
        "attachment": 45.0,
    }
    cat_sums = {}
    for f in findings:
        cat_sums[f.category] = cat_sums.get(f.category, 0.0) + max(0.0, f.score_impact)

    capped_total = sum(min(val, cat_caps.get(cat, 35.0)) for cat, val in cat_sums.items())
    # Smooth ceiling so multi-category corroboration reaches 85-100 while single anomalies stay moderate
    final = 100.0 * (1.0 - pow(2.718281828, -capped_total / 52.0))
    # Ensure a single tiny LOW finding stays clearly LOW
    if len(findings) == 1 and findings[0].severity == "LOW":
        final = min(final, 12.0)
    return round(min(100.0, max(0.0, final)), 1)


def _categorize_risk(score: float) -> str:
    if score <= RISK_LOW_MAX:
        return "LOW RISK"
    if score <= RISK_MEDIUM_MAX:
        return "MEDIUM RISK"
    return "HIGH RISK"


def _compute_confidence(
    email_record: EmailRecord,
    findings: List[Finding],
    ml_used: bool,
    rule_score: float,
    ml_score: Optional[float],
) -> Tuple[str, float]:
    """Estimate triage confidence based on evidence richness and agreement between rules and ML."""
    richness = 0.25
    if email_record.received_headers:
        richness += 0.15
    if email_record.authentication_results or email_record.received_spf:
        richness += 0.2
    if email_record.body_plain or email_record.body_html:
        richness += 0.15
    if email_record.message_id:
        richness += 0.05

    agreement_bonus = 0.0
    if ml_used and ml_score is not None:
        diff = abs(rule_score - ml_score)
        agreement_bonus = 0.2 if diff <= 20 else (0.05 if diff <= 40 else -0.1)

    high_conf_hits = sum(1 for f in findings if f.confidence >= 0.8)
    evidence_bonus = min(0.15, high_conf_hits * 0.04)

    conf = min(0.96, max(0.25, richness + agreement_bonus + evidence_bonus))
    level = "HIGH" if conf >= 0.72 else ("MEDIUM" if conf >= 0.48 else "LOW")
    return level, round(conf, 3)


def _recommendation_text(category: str, findings: List[Finding], ml_used: bool) -> str:
    cats = {f.category for f in findings if f.severity in ("HIGH", "MEDIUM")}
    focus = []
    if "auth" in cats or "header" in cats:
        focus.append("verify sender identity out-of-band and inspect Received/SPF/DKIM/DMARC headers")
    if "url" in cats:
        focus.append("do NOT click links; examine URLs in an isolated sandbox or threat-intel portal")
    if "attachment" in cats:
        focus.append("quarantine attachments and avoid opening or enabling macros")
    if "content" in cats:
        focus.append("watch for social-engineering urgency or credential-harvesting requests")

    tail = (" Focus: " + "; ".join(focus) + ".") if focus else ""
    fallback_note = " (Note: ML model unavailable; assessment used rule-based fallback only.)" if not ml_used else ""

    if category == "HIGH RISK":
        return (
            "Priority Tier 1 — Immediate manual analyst review recommended; quarantine pending verification. "
            "Treat as suspected phishing rather than definitive proof until verified." + tail + fallback_note
        )
    if category == "MEDIUM RISK":
        return (
            "Priority Tier 2 — Queue for analyst inspection before trusting links, replies, or attachments."
            + tail
            + fallback_note
        )
    return (
        "Priority Tier 3 — Low triage priority. No strong phishing consensus observed; retain standard vigilance."
        + fallback_note
    )


def analyze_email(
    email_record: EmailRecord,
    predictor: Optional[PhishingMLPredictor] = None,
    enable_online_enrichment: bool = False,
) -> EmailAnalysisResult:
    """Run complete forensic analysis pipeline on a single EmailRecord."""
    header_findings, auth_summary, routing_hops = analyze_headers(email_record)
    urls, url_findings, content_findings = analyze_urls_and_content(
        email_record,
        enable_online_enrichment=enable_online_enrichment,
    )
    attachment_findings = build_attachment_findings(email_record)

    all_findings = header_findings + url_findings + content_findings + attachment_findings
    rule_score = _compute_rule_score(all_findings)

    features = extract_features(
        email_record, header_findings, url_findings, content_findings, attachment_findings,
        auth_summary, urls, routing_hops,
    )
    text_blob = build_text_blob(email_record)

    ml_used = False
    ml_proba: Optional[float] = None
    ml_score: Optional[float] = None
    ml_pred = "RULE_FALLBACK"
    ml_model_name = "Rule-based fallback"
    ml_contributors = []

    if predictor and predictor.is_available:
        res = predictor.predict(features, text_blob)
        if res["available"] and res["probability"] is not None:
            ml_used = True
            ml_proba = float(res["probability"])
            ml_score = round(ml_proba * 100.0, 1)
            ml_pred = res["prediction"]
            ml_model_name = res["model_name"]
            ml_contributors = res["contributors"]

    if ml_used and ml_score is not None:
        # Combine forensic evidence rules (60%) with calibrated ML probability (40%)
        combined_score = round(min(100.0, max(0.0, 0.60 * rule_score + 0.40 * ml_score)), 1)
    else:
        combined_score = rule_score

    risk_cat = _categorize_risk(combined_score)
    conf_level, conf_score = _compute_confidence(email_record, all_findings, ml_used, rule_score, ml_score)
    recommendation = _recommendation_text(risk_cat, all_findings, ml_used)

    return EmailAnalysisResult(
        email=email_record,
        header_findings=header_findings,
        url_findings=url_findings,
        content_findings=content_findings,
        attachment_findings=attachment_findings,
        auth_summary=auth_summary,
        routing_hops=routing_hops,
        urls=urls,
        features=features,
        rule_score=rule_score,
        ml_score=ml_score,
        ml_probability=ml_proba,
        ml_prediction=ml_pred,
        ml_model_name=ml_model_name,
        ml_used_fallback=not ml_used,
        ml_top_contributors=ml_contributors,
        risk_score=combined_score,
        risk_category=risk_cat,
        confidence_level=conf_level,
        confidence_score=conf_score,
        analyst_recommendation=recommendation,
    )


def analyze_batch(
    email_records: List[EmailRecord],
    predictor: Optional[PhishingMLPredictor] = None,
    enable_online_enrichment: bool = False,
) -> List[EmailAnalysisResult]:
    """Analyze a list of emails and rank them descending by risk priority."""
    results = [
        analyze_email(rec, predictor=predictor, enable_online_enrichment=enable_online_enrichment)
        for rec in email_records
    ]
    results.sort(key=lambda r: (r.risk_score, sum(1 for f in r.all_findings if f.severity == "HIGH")), reverse=True)
    for rank, res in enumerate(results, start=1):
        res.priority_rank = rank
    return results
