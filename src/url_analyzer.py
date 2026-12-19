"""Offline-first URL extraction, phishing link heuristics, HTML/plain-text analysis, and optional online enrichment."""

from __future__ import annotations

import ipaddress
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

from bs4 import BeautifulSoup

from src.config import (
    DEFAULT_ENRICHMENT_RATE_LIMIT_SECONDS,
    DEFAULT_HTTP_TIMEOUT_SECONDS,
    MAX_ENRICHMENT_URLS_PER_EMAIL,
    URL_SHORTENERS,
)
from src.header_analyzer import SUSPICIOUS_TLDS, _root_domain, detect_brand_lookalike
from src.models_schema import EmailRecord, Finding, URLRecord

URL_TEXT_RE = re.compile(
    r"(?:https?|hxxps?)://[^\s<>\"'()\[\]{}|\\^`]{4,350}",
    re.IGNORECASE,
)
BARE_DOMAIN_RE = re.compile(
    r"\b(?:www\.)[a-z0-9\-]+\.[a-z]{2,}(?:/[^\s<>\"')]*)?",
    re.IGNORECASE,
)

SUSPICIOUS_URL_KEYWORDS = (
    "login", "signin", "verify", "verification", "account", "secure", "update",
    "confirm", "billing", "payment", "wallet", "password", "reset", "unlock",
    "suspend", "suspended", "webscr", "banking", "invoice", "auth", "sso", "mfa",
)

REDIRECT_PARAM_NAMES = ("redirect", "redirect_uri", "url", "next", "goto", "return", "target", "dest", "continue")

URGENCY_PATTERNS = [
    r"\burgent\b", r"\bimmediately\b", r"\baction required\b", r"\bwithin \d+ hours?\b",
    r"\baccount (?:will be |has been )?(?:suspended|locked|closed|disabled|terminated)\b",
    r"\bfinal notice\b", r"\boverdue\b", r"\bunauthorized (?:login|access|transaction)\b",
    r"\bverify your (?:account|identity|information|mailbox)\b",
    r"\bwire transfer\b", r"\bgift card\b", r"\bpayment failed\b", r"\brefund\b",
]

CREDENTIAL_PATTERNS = [
    r"\benter your password\b", r"\bconfirm your password\b", r"\blog\s?in (?:now|here|below)\b",
    r"\bsign\s?in to (?:verify|continue|unlock|avoid)\b", r"\breset your password\b",
    r"\bone[- ]time password\b", r"\botp\b", r"\bcvv\b", r"\bssn\b", r"\bpin\b",
    r"\bupdate (?:your )?billing\b", r"\bbank account\b", r"\bcredit card\b",
]

# Simple in-memory cache for optional online URL enrichment
_ENRICHMENT_CACHE: Dict[str, Dict[str, Any]] = {}


def _is_ip_host(host: str) -> bool:
    if not host:
        return False
    cleaned = host.strip("[]")
    try:
        ipaddress.ip_address(cleaned)
        return True
    except ValueError:
        pass
    # Check integer/hex IPv4 obfuscation (e.g., 0x7f000001 or 3232235777)
    if re.fullmatch(r"0x[0-9a-f]+", cleaned, re.IGNORECASE) or re.fullmatch(r"\d{8,10}", cleaned):
        return True
    return False


def _has_mixed_script_or_unicode(text: str) -> bool:
    if not text:
        return False
    if "xn--" in text.lower():
        return True
    return any(ord(c) > 127 for c in text)


def _normalize_url(raw_url: str) -> str:
    url = raw_url.strip().rstrip(".,;:!?)\"'")
    if url.lower().startswith("hxxp://"):
        url = "http://" + url[7:]
    elif url.lower().startswith("hxxps://"):
        url = "https://" + url[8:]
    elif url.lower().startswith("www."):
        url = "http://" + url
    return url


def _is_hidden_style(style_str: str) -> bool:
    if not style_str:
        return False
    s = style_str.lower().replace(" ", "")
    return any(tok in s for tok in (
        "display:none", "visibility:hidden", "opacity:0", "font-size:0",
        "font-size:0px", "font-size:1px", "color:#fff", "color:#ffffff",
        "color:white", "text-indent:-999", "height:0", "width:0",
    ))


def _analyze_single_url(
    url: str,
    display_text: str = "",
    source: str = "body_text",
    hidden_link: bool = False,
) -> URLRecord:
    parsed = urlparse(url)
    scheme = (parsed.scheme or "").lower()
    netloc = parsed.netloc or ""
    has_userinfo_at = "@" in netloc
    host = (parsed.hostname or "").lower()
    path = parsed.path or ""
    query = parsed.query or ""

    reg_domain = _root_domain(host) if host and not _is_ip_host(host) else host
    subdomain = ""
    if reg_domain and host.endswith(reg_domain) and host != reg_domain:
        subdomain = host[: -(len(reg_domain) + 1)]

    is_shortener = host in URL_SHORTENERS or reg_domain in URL_SHORTENERS
    is_ip = _is_ip_host(host)
    is_unicode = _has_mixed_script_or_unicode(host)
    excessive_subdomains = bool(subdomain and (subdomain.count(".") + 1) >= 3)
    unusual_length = len(url) >= 95
    tld = host.rsplit(".", 1)[-1] if "." in host and not is_ip else ""
    suspicious_tld = tld in SUSPICIOUS_TLDS

    lower_pq = f"{subdomain}.{path}?{query}".lower()
    kw_hits = [kw for kw in SUSPICIOUS_URL_KEYWORDS if kw in lower_pq][:6]

    lookalike_info = detect_brand_lookalike(host) if not is_ip else None
    lookalike_brand = f"{lookalike_info[0]} ({lookalike_info[1]})" if lookalike_info else None

    qs_keys = {k.lower() for k in parse_qs(query).keys()}
    has_redirect_param = any(k in qs_keys for k in REDIRECT_PARAM_NAMES) and ("http" in query.lower() or "%2f" in query.lower())

    # Misleading anchor text check (display text shows a domain/URL that differs from href domain)
    misleading_anchor = False
    if display_text:
        disp_urls = URL_TEXT_RE.findall(display_text) + BARE_DOMAIN_RE.findall(display_text)
        disp_dom_match = re.search(r"\b([a-z0-9\-]+\.(?:com|net|org|co|in|uk|gov|edu|io|info|biz|bank))\b", display_text.lower())
        if disp_urls:
            disp_host = (urlparse(_normalize_url(disp_urls[0])).hostname or "").lower()
            if disp_host and host and _root_domain(disp_host) != _root_domain(host):
                misleading_anchor = True
        elif disp_dom_match:
            disp_dom = disp_dom_match.group(1).lower()
            if host and _root_domain(disp_dom) != _root_domain(host):
                misleading_anchor = True

    indicators: List[str] = []
    score = 0.0
    if is_ip:
        indicators.append("IP-based URL")
        score += 32.0
    if has_userinfo_at:
        indicators.append("Embedded '@' userinfo trick in URL")
        score += 28.0
    if is_unicode:
        indicators.append("Unicode/Punycode homograph domain indicator")
        score += 26.0
    if lookalike_brand:
        indicators.append(f"Lookalike/typosquatted domain mimicking {lookalike_brand}")
        score += 30.0
    if is_shortener:
        indicators.append("URL shortener obscures destination")
        score += 18.0
    if misleading_anchor:
        indicators.append("Misleading anchor text differs from href destination")
        score += 26.0
    if hidden_link:
        indicators.append("Hidden or visually concealed link styling")
        score += 18.0
    if suspicious_tld:
        indicators.append(f"High-abuse TLD (.{tld})")
        score += 15.0
    if excessive_subdomains:
        indicators.append(f"Excessive subdomain nesting ({subdomain})")
        score += 14.0
    if has_redirect_param:
        indicators.append("Open-redirect style URL parameter")
        score += 14.0
    if unusual_length:
        indicators.append(f"Unusually long URL ({len(url)} chars)")
        score += 10.0
    if kw_hits:
        indicators.append(f"Credential/lure keywords in URL: {', '.join(kw_hits[:4])}")
        score += min(18.0, 5.0 * len(kw_hits))
    if scheme == "http":
        indicators.append("Unencrypted HTTP scheme")
        score += 6.0

    score = min(100.0, score)
    level = "HIGH" if score >= 50 else ("MEDIUM" if score >= 25 else "LOW")

    return URLRecord(
        url=url,
        display_text=display_text[:120],
        source=source,
        scheme=scheme,
        domain=host,
        registered_domain=reg_domain,
        subdomain=subdomain,
        path=path[:180],
        is_shortener=is_shortener,
        is_ip_based=is_ip,
        is_punycode_or_unicode=is_unicode,
        excessive_subdomains=excessive_subdomains,
        unusual_length=unusual_length,
        suspicious_tld=suspicious_tld,
        suspicious_keywords=kw_hits,
        lookalike_brand=lookalike_brand,
        misleading_anchor=misleading_anchor,
        hidden_link=hidden_link,
        risk_score=round(score, 1),
        risk_level=level,
        indicators=indicators,
    )


def enrich_urls_online(
    urls: List[URLRecord],
    timeout: int = DEFAULT_HTTP_TIMEOUT_SECONDS,
    rate_limit_seconds: float = DEFAULT_ENRICHMENT_RATE_LIMIT_SECONDS,
    max_urls: int = MAX_ENRICHMENT_URLS_PER_EMAIL,
) -> List[Finding]:
    """Optional online HTTP HEAD enrichment to inspect redirects safely without opening a browser."""
    import requests

    findings: List[Finding] = []
    headers = {"User-Agent": "EmailForensicsTriage/1.0 (Academic Research; Safe HEAD check)"}
    checked = 0

    for rec in urls:
        if checked >= max_urls:
            break
        if rec.scheme not in ("http", "https"):
            continue
        if rec.url in _ENRICHMENT_CACHE:
            rec.online_enrichment = _ENRICHMENT_CACHE[rec.url]
        else:
            if checked > 0 and rate_limit_seconds > 0:
                time.sleep(rate_limit_seconds)
            try:
                resp = requests.head(
                    rec.url,
                    allow_redirects=True,
                    timeout=timeout,
                    headers=headers,
                )
                chain = [r.url for r in resp.history] + [resp.url]
                final_host = (urlparse(resp.url).hostname or "").lower()
                result = {
                    "status": "checked",
                    "http_status": resp.status_code,
                    "redirect_count": len(resp.history),
                    "redirect_chain": chain[:8],
                    "final_url": resp.url,
                    "final_domain": final_host,
                    "cross_domain_redirect": bool(rec.registered_domain and final_host and _root_domain(final_host) != rec.registered_domain),
                }
            except Exception as exc:
                result = {"status": "error", "error": str(exc)[:160]}
            _ENRICHMENT_CACHE[rec.url] = result
            rec.online_enrichment = result
        checked += 1

        enr = rec.online_enrichment or {}
        if enr.get("cross_domain_redirect") or enr.get("redirect_count", 0) >= 2:
            findings.append(Finding(
                category="url",
                code="ONLINE_REDIRECT_CHAIN",
                title=f"Cross-domain redirect chain ({enr.get('redirect_count', 0)} redirects)",
                severity="MEDIUM" if enr.get("redirect_count", 0) < 3 else "HIGH",
                confidence=0.8,
                score_impact=14.0,
                description="Optional online HEAD check observed redirects leading to a different final domain.",
                evidence=f"{rec.url} -> {enr.get('final_url', '')}",
                source="online_enrichment",
            ))

    return findings


def analyze_urls_and_content(
    email_record: EmailRecord,
    enable_online_enrichment: bool = False,
) -> Tuple[List[URLRecord], List[Finding], List[Finding]]:
    """Extract and analyze URLs, HTML tricks, forms, urgency, and HTML/plain inconsistencies."""
    url_records: List[URLRecord] = []
    seen_pairs = set()
    url_findings: List[Finding] = []
    content_findings: List[Finding] = []

    plain_text = email_record.body_plain or ""
    html_body = email_record.body_html or ""
    html_visible_text = ""
    has_password_form = False
    form_actions: List[str] = []
    hidden_links_count = 0
    misleading_links_count = 0

    # 1. Extract from HTML body via BeautifulSoup
    if html_body:
        soup = BeautifulSoup(html_body, "html.parser")
        for tag in soup.find_all("a", href=True):
            href_raw = str(tag.get("href", "")).strip()
            if not href_raw or href_raw.startswith(("mailto:", "tel:", "#", "javascript:")):
                continue
            href = _normalize_url(href_raw)
            display_text = " ".join(tag.get_text(" ", strip=True).split())
            style = str(tag.get("style", ""))
            parent_style = str(tag.parent.get("style", "")) if tag.parent else ""
            is_hidden = _is_hidden_style(style) or _is_hidden_style(parent_style) or (not display_text and len(href) > 15)
            key = (href, display_text[:40])
            if key not in seen_pairs:
                seen_pairs.add(key)
                rec = _analyze_single_url(href, display_text=display_text, source="body_html", hidden_link=is_hidden)
                url_records.append(rec)
                if rec.hidden_link:
                    hidden_links_count += 1
                if rec.misleading_anchor:
                    misleading_links_count += 1

        # Suspicious forms / iframes / scripts
        for form in soup.find_all("form"):
            action = str(form.get("action", "")).strip()
            form_actions.append(action or "(self)")
            if form.find("input", attrs={"type": re.compile("password", re.IGNORECASE)}):
                has_password_form = True

        iframes = soup.find_all("iframe")
        scripts = soup.find_all("script")
        if form_actions:
            sev = "HIGH" if has_password_form or any(a.startswith("http") for a in form_actions) else "MEDIUM"
            content_findings.append(Finding(
                category="content", code="HTML_SUSPICIOUS_FORM",
                title="Embedded HTML form detected" + (" with password field" if has_password_form else ""),
                severity=sev, confidence=0.88 if has_password_form else 0.72,
                score_impact=26.0 if has_password_form else 15.0,
                description="Legitimate transactional emails rarely embed interactive HTML login or data-submission forms.",
                evidence=f"form_actions={', '.join(form_actions[:3])}; password_field={has_password_form}",
            ))
        if iframes:
            content_findings.append(Finding(
                category="content", code="HTML_IFRAME",
                title=f"Embedded iframe element ({len(iframes)})",
                severity="MEDIUM", confidence=0.75, score_impact=12.0,
                description="Emails containing iframes are frequently blocked by secure clients due to tracking or phishing overlays.",
                evidence=f"iframe_count={len(iframes)}",
            ))
        if scripts:
            content_findings.append(Finding(
                category="content", code="HTML_EMBEDDED_SCRIPT",
                title=f"Embedded <script> tag ({len(scripts)})",
                severity="HIGH", confidence=0.84, score_impact=18.0,
                description="JavaScript inside HTML emails is strongly anomalous and often associated with malicious redirects.",
                evidence=f"script_count={len(scripts)}",
            ))

        # Remove script/style before comparing visible text
        for noise in soup(["script", "style"]):
            noise.decompose()
        html_visible_text = " ".join(soup.get_text(" ", strip=True).split())

        # Also extract raw URLs embedded in HTML text not inside <a>
        for raw_u in URL_TEXT_RE.findall(html_visible_text):
            norm = _normalize_url(raw_u)
            if not any(r.url == norm for r in url_records):
                url_records.append(_analyze_single_url(norm, source="body_html"))

    # 2. Extract from plain-text body
    for raw_u in URL_TEXT_RE.findall(plain_text):
        norm = _normalize_url(raw_u)
        if not any(r.url == norm for r in url_records):
            url_records.append(_analyze_single_url(norm, source="body_text"))

    # 3. Extract URLs discovered safely inside attachments
    for att in email_record.attachments:
        for att_url in att.embedded_urls:
            norm = _normalize_url(att_url)
            if not any(r.url == norm for r in url_records):
                url_records.append(_analyze_single_url(norm, source=f"attachment:{att.filename}"))

    # 4. Summarize URL findings cleanly (avoid inflating score excessively for duplicate link types)
    high_risk_urls = [u for u in url_records if u.risk_level == "HIGH"]
    med_risk_urls = [u for u in url_records if u.risk_level == "MEDIUM"]
    ip_urls = [u for u in url_records if u.is_ip_based]
    short_urls = [u for u in url_records if u.is_shortener]
    lookalike_urls = [u for u in url_records if u.lookalike_brand]
    unicode_urls = [u for u in url_records if u.is_punycode_or_unicode]

    if ip_urls:
        url_findings.append(Finding(
            category="url", code="URL_IP_BASED",
            title=f"IP-based URL detected ({len(ip_urls)})",
            severity="HIGH", confidence=0.88, score_impact=22.0,
            description="URL navigates directly to an IP address rather than a registered domain, commonly used to evade reputation filters.",
            evidence="; ".join(u.url for u in ip_urls[:3]),
        ))
    if lookalike_urls:
        url_findings.append(Finding(
            category="url", code="URL_LOOKALIKE_DOMAIN",
            title=f"Lookalike / typosquatted link domain ({len(lookalike_urls)})",
            severity="HIGH", confidence=0.9, score_impact=25.0,
            description="One or more URLs imitate a known brand domain with slight spelling or hyphenation modifications.",
            evidence="; ".join(f"{u.domain} (~{u.lookalike_brand})" for u in lookalike_urls[:3]),
        ))
    if unicode_urls:
        url_findings.append(Finding(
            category="url", code="URL_UNICODE_HOMOGRAPH",
            title=f"Unicode/Punycode homograph URL ({len(unicode_urls)})",
            severity="HIGH", confidence=0.84, score_impact=20.0,
            description="URL hostname contains punycode (xn--) or non-ASCII characters capable of spoofing trusted domains visually.",
            evidence="; ".join(u.url for u in unicode_urls[:3]),
        ))
    if misleading_links_count:
        url_findings.append(Finding(
            category="url", code="URL_MISLEADING_ANCHOR",
            title=f"Misleading hyperlink anchor text ({misleading_links_count})",
            severity="HIGH", confidence=0.91, score_impact=24.0,
            description="Visible link text displays a different domain than the actual href destination.",
            evidence="; ".join(f"'{u.display_text}' -> {u.domain}" for u in url_records if u.misleading_anchor)[:260],
        ))
    if short_urls:
        url_findings.append(Finding(
            category="url", code="URL_SHORTENER",
            title=f"URL shortener obscures destination ({len(short_urls)})",
            severity="MEDIUM", confidence=0.68, score_impact=11.0,
            description="Shortened URLs conceal the true target host and are frequently abused in phishing campaigns.",
            evidence="; ".join(u.url for u in short_urls[:3]),
        ))
    if hidden_links_count:
        url_findings.append(Finding(
            category="url", code="URL_HIDDEN_LINK",
            title=f"Hidden or concealed link ({hidden_links_count})",
            severity="MEDIUM", confidence=0.76, score_impact=13.0,
            description="Link uses concealed CSS styling or empty anchor text.",
            evidence="; ".join(u.url for u in url_records if u.hidden_link)[:240],
        ))
    if not (ip_urls or lookalike_urls or unicode_urls or misleading_links_count) and (high_risk_urls or med_risk_urls):
        sample = (high_risk_urls + med_risk_urls)[:3]
        url_findings.append(Finding(
            category="url", code="URL_LEXICAL_ANOMALY",
            title=f"Suspicious URL characteristics ({len(high_risk_urls) + len(med_risk_urls)})",
            severity="HIGH" if high_risk_urls else "MEDIUM",
            confidence=0.74, score_impact=16.0 if high_risk_urls else 9.0,
            description="URLs exhibit elevated lexical risk (suspicious TLD, length, excessive subdomains, or lure keywords).",
            evidence="; ".join(f"{u.url} [{', '.join(u.indicators[:2])}]" for u in sample)[:260],
        ))

    # Optional online enrichment (strictly off by default)
    if enable_online_enrichment and url_records:
        url_findings.extend(enrich_urls_online(url_records))

    # 5. Text content analysis (urgency, credential harvesting, HTML/plain mismatch)
    combined_text = f"{email_record.subject}\n{plain_text}\n{html_visible_text}".lower()
    urgency_hits = []
    for pat in URGENCY_PATTERNS:
        m = re.search(pat, combined_text, re.IGNORECASE)
        if m:
            urgency_hits.append(m.group(0))
    if urgency_hits:
        sev = "HIGH" if len(urgency_hits) >= 3 else ("MEDIUM" if len(urgency_hits) >= 1 else "LOW")
        content_findings.append(Finding(
            category="content", code="CONTENT_URGENCY_LANGUAGE",
            title=f"Urgent/pressure language detected ({len(urgency_hits)} cues)",
            severity=sev, confidence=min(0.85, 0.45 + 0.12 * len(urgency_hits)),
            score_impact=min(20.0, 5.5 * len(urgency_hits)),
            description="Message uses urgency, threats, or payment pressure commonly employed to bypass critical verification.",
            evidence=", ".join(dict.fromkeys(urgency_hits))[:220],
        ))

    cred_hits = []
    for pat in CREDENTIAL_PATTERNS:
        m = re.search(pat, combined_text, re.IGNORECASE)
        if m:
            cred_hits.append(m.group(0))
    if cred_hits:
        content_findings.append(Finding(
            category="content", code="CONTENT_CREDENTIAL_HARVEST",
            title=f"Credential or financial request indicators ({len(cred_hits)} cues)",
            severity="HIGH" if len(cred_hits) >= 2 else "MEDIUM",
            confidence=min(0.88, 0.55 + 0.1 * len(cred_hits)),
            score_impact=min(22.0, 7.5 * len(cred_hits)),
            description="Body content asks the recipient to log in, confirm passwords, share codes, or update financial details.",
            evidence=", ".join(dict.fromkeys(cred_hits))[:220],
        ))

    # HTML vs plain-text discrepancy
    if plain_text.strip() and html_visible_text.strip():
        plain_tokens = set(re.findall(r"[a-z]{4,}", plain_text.lower()))
        html_tokens = set(re.findall(r"[a-z]{4,}", html_visible_text.lower()))
        if plain_tokens and html_tokens:
            overlap = len(plain_tokens & html_tokens) / max(len(plain_tokens | html_tokens), 1)
            if (overlap < 0.25 and abs(len(html_visible_text) - len(plain_text)) > 45) or (overlap < 0.15 and len(plain_tokens) >= 6):
                content_findings.append(Finding(
                    category="content", code="HTML_PLAIN_MISMATCH",
                    title="HTML and plain-text bodies differ substantially",
                    severity="MEDIUM", confidence=0.72, score_impact=12.0,
                    description=(
                        f"Text similarity between plain-text and HTML MIME parts is low (Jaccard={overlap:.2f}). "
                        "Phishing kits sometimes put benign text in the plain part to evade text-only scanners."
                    ),
                    evidence=f"jaccard_overlap={overlap:.2f}; plain_len={len(plain_text)}; html_text_len={len(html_visible_text)}",
                ))

    return url_records, url_findings, content_findings
