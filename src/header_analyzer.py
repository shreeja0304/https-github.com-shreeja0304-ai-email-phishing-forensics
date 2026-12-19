"""Forensic email header spoofing detection, authentication parsing, and routing analysis."""

from __future__ import annotations

import difflib
import ipaddress
import re
from email.utils import parsedate_to_datetime
from typing import Any, Dict, List, Optional, Tuple

from src.config import FREE_EMAIL_PROVIDERS, PROTECTED_BRAND_DOMAINS
from src.models_schema import EmailRecord, Finding

IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RECEIVED_FROM_RE = re.compile(r"\bfrom\s+([^\s(;]+)", re.IGNORECASE)
RECEIVED_BY_RE = re.compile(r"\bby\s+([^\s(;]+)", re.IGNORECASE)
RECEIVED_WITH_RE = re.compile(r"\bwith\s+([A-Za-z0-9\-]+)", re.IGNORECASE)
AUTH_TOKEN_RE = re.compile(r"\b(spf|dkim|dmarc|arc)\s*=\s*(pass|fail|softfail|neutral|none|temperror|permerror|bestguesspass|policy)\b", re.IGNORECASE)
MSG_ID_RE = re.compile(r"^<[^<>\s@]+@[^<>\s@]+\.[^<>\s@]+>$")
EMAIL_IN_NAME_RE = re.compile(r"[A-Za-z0-9._%+\-]+@([A-Za-z0-9.\-]+\.[A-Za-z]{2,})")

SUSPICIOUS_TLDS = frozenset({
    "zip", "mov", "top", "xyz", "click", "link", "shop", "buzz", "rest",
    "tk", "ml", "ga", "cf", "gq", "work", "support", "cam", "icu", "cfd", "sbs",
})

# Homoglyph substitutions for domain similarity checks
HOMOGLYPH_MAP = str.maketrans({
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "6": "g", "7": "t", "8": "b",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x", "у": "y", "і": "i",
})


_OFFLINE_EXTRACTOR = None


def _root_domain(domain: str) -> str:
    """Lightweight offline organizational domain extraction (zero network calls)."""
    global _OFFLINE_EXTRACTOR
    d = (domain or "").strip().lower().strip(".")
    if not d:
        return ""
    try:
        if _OFFLINE_EXTRACTOR is None:
            import tldextract
            _OFFLINE_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)
        ext = _OFFLINE_EXTRACTOR(d)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
    except Exception:
        pass
    parts = d.split(".")
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "ac", "edu") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return d


def _is_same_org(domain_a: str, domain_b: str) -> bool:
    if not domain_a or not domain_b:
        return False
    return _root_domain(domain_a) == _root_domain(domain_b)


def detect_brand_lookalike(domain: str) -> Optional[Tuple[str, str, float]]:
    """Check if a domain visually resembles a known brand without being an official domain."""
    if not domain:
        return None
    root = _root_domain(domain)
    if not root:
        return None
    label = root.split(".")[0].lower()
    normalized = label.translate(HOMOGLYPH_MAP).replace("rn", "m").replace("vv", "w").replace("-", "")

    for brand, legit_domains in PROTECTED_BRAND_DOMAINS.items():
        if root in legit_domains or any(domain.endswith(f".{ld}") or domain == ld for ld in legit_domains):
            return None
        # Check exact or homoglyph-normalized brand embedded in hyphenated/prefix domain (e.g. paypa1-secure-login.com)
        if (brand in label or brand in normalized) and label != brand:
            return (brand, legit_domains[0], 0.89 if brand in label else 0.91)
        # Check homoglyph/typosquat edit similarity
        sim = difflib.SequenceMatcher(None, normalized, brand).ratio()
        if sim >= 0.82 and normalized != brand:
            return (brand, legit_domains[0], round(sim, 2))
        if normalized == brand and root not in legit_domains:
            return (brand, legit_domains[0], 0.96)
    return None


def parse_authentication_results(email_record: EmailRecord) -> Dict[str, Any]:
    """Parse SPF, DKIM, DMARC, and ARC statuses from email authentication headers."""
    summary: Dict[str, Any] = {
        "spf": {"status": "missing", "evidence": ""},
        "dkim": {"status": "missing", "evidence": ""},
        "dmarc": {"status": "missing", "evidence": ""},
        "dkim_signature_present": bool(email_record.dkim_signatures),
        "raw_headers_checked": len(email_record.authentication_results) + len(email_record.received_spf),
    }

    priority = {"fail": 6, "permerror": 5, "softfail": 4, "temperror": 3, "neutral": 2, "none": 1, "pass": 0, "missing": -1}

    def update_status(proto: str, status: str, ev: str) -> None:
        if proto not in ("spf", "dkim", "dmarc"):
            return
        cur = summary[proto]["status"]
        if cur == "missing":
            summary[proto] = {"status": status, "evidence": ev[:260]}
        elif status == "pass" and cur not in ("fail", "permerror"):
            summary[proto] = {"status": status, "evidence": ev[:260]}
        elif priority.get(status, 0) > priority.get(cur, 0):
            summary[proto] = {"status": status, "evidence": ev[:260]}

    for hdr in email_record.authentication_results + email_record.arc_auth_results:
        for proto, status in AUTH_TOKEN_RE.findall(hdr):
            update_status(proto.lower(), status.lower(), hdr)

    for spf_hdr in email_record.received_spf:
        first_word = (spf_hdr.strip().split() or [""])[0].lower().strip(";")
        if first_word in ("pass", "fail", "softfail", "neutral", "none", "temperror", "permerror"):
            update_status("spf", first_word, spf_hdr)

    return summary


def parse_routing_hops(received_headers: List[str]) -> List[Dict[str, Any]]:
    """Parse Received headers into chronological routing hops (origin -> destination)."""
    hops: List[Dict[str, Any]] = []
    # Received headers are prepended by each hop, so reverse for chronological order
    for order, hdr in enumerate(reversed(received_headers), start=1):
        flat = " ".join(hdr.split())
        from_match = RECEIVED_FROM_RE.search(flat)
        by_match = RECEIVED_BY_RE.search(flat)
        with_match = RECEIVED_WITH_RE.search(flat)
        ips = []
        for candidate in IPV4_RE.findall(flat):
            try:
                ip_obj = ipaddress.ip_address(candidate)
                if str(ip_obj) not in ips:
                    ips.append(str(ip_obj))
            except ValueError:
                continue

        ts_iso = ""
        ts_epoch = None
        if ";" in flat:
            date_part = flat.rsplit(";", 1)[1].strip()
            try:
                dt = parsedate_to_datetime(date_part)
                ts_iso = dt.isoformat()
                ts_epoch = dt.timestamp()
            except (TypeError, ValueError, IndexError):
                pass

        hop_flags: List[str] = []
        public_ips = []
        for ip_str in ips:
            ip_obj = ipaddress.ip_address(ip_str)
            if ip_obj.is_global:
                public_ips.append(ip_str)
            elif ip_obj.is_loopback:
                hop_flags.append("loopback_ip")

        if order == 1 and ips and not public_ips:
            hop_flags.append("internal_or_reserved_origin_ip")

        hops.append({
            "hop": order,
            "from_host": from_match.group(1) if from_match else "",
            "by_host": by_match.group(1) if by_match else "",
            "protocol": with_match.group(1) if with_match else "",
            "ips": ips,
            "public_ips": public_ips,
            "timestamp_iso": ts_iso,
            "timestamp_epoch": ts_epoch,
            "flags": hop_flags,
            "raw": flat[:300],
        })
    return hops


def analyze_headers(email_record: EmailRecord) -> Tuple[List[Finding], Dict[str, Any], List[Dict[str, Any]]]:
    """Perform multi-factor header spoofing and routing anomaly analysis."""
    findings: List[Finding] = []
    auth_summary = parse_authentication_results(email_record)
    routing_hops = parse_routing_hops(email_record.received_headers)

    from_domain = email_record.sender_domain
    reply_domain = email_record.reply_to_domain
    ret_domain = email_record.return_path_domain
    display_name = email_record.sender_name or ""

    # 1. Authentication checks (SPF / DKIM / DMARC)
    spf_status = auth_summary["spf"]["status"]
    dkim_status = auth_summary["dkim"]["status"]
    dmarc_status = auth_summary["dmarc"]["status"]

    if spf_status in ("fail", "permerror"):
        findings.append(Finding(
            category="auth", code="SPF_FAIL",
            title=f"SPF authentication {spf_status}",
            severity="HIGH", confidence=0.88, score_impact=20.0,
            description=(
                "The sending server IP was not authorized by the sender domain's SPF record. "
                "Note: legacy forwarding without SRS can occasionally trigger SPF failures, so verify routing hops."
            ),
            evidence=auth_summary["spf"]["evidence"],
        ))
    elif spf_status == "softfail":
        findings.append(Finding(
            category="auth", code="SPF_SOFTFAIL",
            title="SPF softfail",
            severity="MEDIUM", confidence=0.68, score_impact=11.0,
            description="Sending IP failed strict SPF authorization (~all softfail). Commonly seen in spoofed mail or misconfigured relays.",
            evidence=auth_summary["spf"]["evidence"],
        ))
    elif spf_status in ("none", "neutral", "missing"):
        findings.append(Finding(
            category="auth", code="SPF_MISSING",
            title=f"SPF result {spf_status}",
            severity="LOW", confidence=0.45, score_impact=3.0 if email_record.source_format == "eml" else 1.5,
            description="No definitive SPF pass result was recorded. Absence alone does not prove spoofing.",
            evidence=auth_summary["spf"]["evidence"] or "No SPF token in Authentication-Results or Received-SPF.",
        ))

    if dkim_status in ("fail", "permerror"):
        findings.append(Finding(
            category="auth", code="DKIM_FAIL",
            title=f"DKIM verification {dkim_status}",
            severity="HIGH", confidence=0.86, score_impact=18.0,
            description="Cryptographic DKIM signature verification failed, suggesting message modification in transit or forged headers.",
            evidence=auth_summary["dkim"]["evidence"],
        ))
    elif dkim_status in ("none", "missing"):
        findings.append(Finding(
            category="auth", code="DKIM_MISSING",
            title=f"DKIM result {dkim_status}",
            severity="LOW", confidence=0.4, score_impact=2.5 if email_record.source_format == "eml" else 1.0,
            description="No DKIM pass verdict found. Absence alone is common in older mailers and does not prove spoofing.",
            evidence=auth_summary["dkim"]["evidence"] or "No DKIM verdict present.",
        ))

    if dmarc_status == "fail":
        findings.append(Finding(
            category="auth", code="DMARC_FAIL",
            title="DMARC alignment/verification failed",
            severity="HIGH", confidence=0.92, score_impact=22.0,
            description="DMARC failed, indicating neither SPF nor DKIM aligned with the visible From domain.",
            evidence=auth_summary["dmarc"]["evidence"],
        ))
    elif dmarc_status in ("none", "missing"):
        findings.append(Finding(
            category="auth", code="DMARC_MISSING",
            title=f"DMARC result {dmarc_status}",
            severity="LOW", confidence=0.4, score_impact=2.0 if email_record.source_format == "eml" else 1.0,
            description="No DMARC verdict recorded in authentication headers. Missing DMARC alone is not proof of spoofing.",
            evidence=auth_summary["dmarc"]["evidence"] or "No DMARC token present.",
        ))

    # 2. From vs Reply-To mismatch
    if reply_domain and from_domain and not _is_same_org(from_domain, reply_domain):
        is_free_reply = _root_domain(reply_domain) in FREE_EMAIL_PROVIDERS
        sev = "HIGH" if is_free_reply and _root_domain(from_domain) not in FREE_EMAIL_PROVIDERS else "MEDIUM"
        impact = 18.0 if sev == "HIGH" else 11.0
        findings.append(Finding(
            category="header", code="REPLY_TO_MISMATCH",
            title="From and Reply-To domain mismatch",
            severity=sev, confidence=0.82 if sev == "HIGH" else 0.65, score_impact=impact,
            description=(
                "Replies are directed to a different domain than the visible sender. While helpdesks or mailing lists "
                "occasionally use separate Reply-To domains, redirecting a corporate domain to a free/unrelated domain "
                "is a strong phishing indicator."
            ),
            evidence=f"From={email_record.sender_email} | Reply-To={email_record.reply_to_email}",
        ))

    # 3. Return-Path mismatch
    if ret_domain and from_domain and not _is_same_org(from_domain, ret_domain):
        # Lower severity slightly if SPF/DKIM/DMARC all passed (common for ESP/mailing lists)
        all_passed = spf_status == "pass" and dkim_status == "pass" and dmarc_status == "pass"
        sev = "LOW" if all_passed else "MEDIUM"
        impact = 4.0 if all_passed else 12.0
        findings.append(Finding(
            category="header", code="RETURN_PATH_MISMATCH",
            title="Return-Path and From domain inconsistency",
            severity=sev, confidence=0.5 if all_passed else 0.72, score_impact=impact,
            description=(
                "The SMTP envelope bounce address (Return-Path) uses a different organizational domain than the From header. "
                "Legitimate bulk mailers do this with aligned DKIM/DMARC, whereas spoofing attempts often fail alignment."
            ),
            evidence=f"From={from_domain} | Return-Path={email_record.return_path_email}",
        ))

    # 4. Display name vs actual sender inconsistencies
    if display_name:
        embedded_domains = EMAIL_IN_NAME_RE.findall(display_name)
        for emb_dom in embedded_domains:
            if from_domain and not _is_same_org(emb_dom, from_domain):
                findings.append(Finding(
                    category="header", code="DISPLAY_NAME_EMAIL_SPOOF",
                    title="Display name contains mismatched email address",
                    severity="HIGH", confidence=0.92, score_impact=22.0,
                    description="The sender's display name embeds an email address from a completely different domain than the real sender.",
                    evidence=f"DisplayName='{display_name}' | ActualFrom='{email_record.sender_email}'",
                ))
                break

        name_norm = re.sub(r"[^a-z0-9]", "", display_name.lower())
        for brand, legit_domains in PROTECTED_BRAND_DOMAINS.items():
            if brand in name_norm and from_domain and not _is_same_org(from_domain, legit_domains[0]):
                if not any(_is_same_org(from_domain, ld) for ld in legit_domains):
                    findings.append(Finding(
                        category="header", code="DISPLAY_NAME_BRAND_IMPERSONATION",
                        title=f"Display name references '{brand.title()}' from unrelated domain",
                        severity="HIGH", confidence=0.84, score_impact=20.0,
                        description=(
                            f"Display name mentions '{brand.title()}', but the sender domain '{from_domain}' does not match "
                            f"known official domains ({', '.join(legit_domains)})."
                        ),
                        evidence=f"DisplayName='{display_name}' | FromDomain='{from_domain}'",
                    ))
                    break

    # 5. Suspicious sender domain / lookalike / punycode
    if from_domain:
        lookalike = detect_brand_lookalike(from_domain)
        if lookalike:
            brand, official, sim = lookalike
            findings.append(Finding(
                category="header", code="SENDER_LOOKALIKE_DOMAIN",
                title=f"Possible lookalike sender domain resembling '{official}'",
                severity="HIGH", confidence=min(0.95, sim), score_impact=22.0,
                description=f"Sender domain '{from_domain}' closely resembles protected brand '{brand}' ({official}) without matching it.",
                evidence=f"sender_domain={from_domain}; target={official}; similarity={sim}",
            ))
        if "xn--" in from_domain or any(ord(c) > 127 for c in from_domain):
            findings.append(Finding(
                category="header", code="SENDER_IDN_HOMOGRAPH",
                title="Internationalized / Punycode sender domain",
                severity="HIGH", confidence=0.82, score_impact=18.0,
                description="Sender domain uses punycode (xn--) or non-ASCII characters, which may indicate a homograph attack.",
                evidence=f"sender_domain={from_domain}",
            ))
        tld = from_domain.rsplit(".", 1)[-1] if "." in from_domain else ""
        if tld in SUSPICIOUS_TLDS:
            findings.append(Finding(
                category="header", code="SENDER_SUSPICIOUS_TLD",
                title=f"Sender uses high-abuse TLD (.{tld})",
                severity="MEDIUM", confidence=0.62, score_impact=9.0,
                description=f"The top-level domain '.{tld}' is frequently observed in disposable or phishing infrastructure.",
                evidence=f"sender_domain={from_domain}",
            ))
        if from_domain.count("-") >= 3 or sum(c.isdigit() for c in _root_domain(from_domain).split(".")[0]) >= 4:
            findings.append(Finding(
                category="header", code="SENDER_DOMAIN_ANOMALY",
                title="Unusually hyphenated or digit-heavy sender domain",
                severity="LOW", confidence=0.58, score_impact=6.0,
                description="Sender domain contains excessive hyphens or digits, which can indicate algorithmically generated or lure domains.",
                evidence=f"sender_domain={from_domain}",
            ))

    # 6. Message-ID missing or malformed
    msg_id = email_record.message_id
    if not msg_id:
        findings.append(Finding(
            category="header", code="MISSING_MESSAGE_ID",
            title="Missing Message-ID header",
            severity="LOW", confidence=0.5, score_impact=4.0 if email_record.source_format == "eml" else 1.5,
            description="No Message-ID header was present. Standard MTAs usually generate one; absence warrants corroboration with other indicators.",
            evidence="Message-ID header empty/missing.",
        ))
    elif not MSG_ID_RE.match(msg_id):
        findings.append(Finding(
            category="header", code="MALFORMED_MESSAGE_ID",
            title="Malformed Message-ID header",
            severity="MEDIUM", confidence=0.72, score_impact=9.0,
            description="Message-ID does not conform to standard RFC 5322 '<local@domain>' syntax.",
            evidence=f"Message-ID={msg_id}",
        ))
    else:
        mid_domain = msg_id.strip("<>").rsplit("@", 1)[-1].lower()
        if from_domain and not _is_same_org(mid_domain, from_domain) and spf_status != "pass":
            findings.append(Finding(
                category="header", code="MESSAGE_ID_DOMAIN_MISMATCH",
                title="Message-ID domain differs from sender domain",
                severity="LOW", confidence=0.45, score_impact=4.0,
                description="The Message-ID generating domain does not match the From domain (common with relays, notable when combined with auth failures).",
                evidence=f"Message-ID={msg_id} | FromDomain={from_domain}",
            ))

    # 7. Duplicate critical headers / abnormal formatting
    if email_record.raw_headers:
        counts: Dict[str, int] = {}
        for k, _ in email_record.raw_headers:
            kl = k.strip().lower()
            counts[kl] = counts.get(kl, 0) + 1
        for singleton in ("from", "subject", "date", "message-id", "return-path", "reply-to"):
            if counts.get(singleton, 0) > 1:
                findings.append(Finding(
                    category="header", code=f"DUPLICATE_{singleton.upper().replace('-', '_')}",
                    title=f"Duplicate '{singleton}' header ({counts[singleton]} occurrences)",
                    severity="MEDIUM" if singleton in ("from", "reply-to", "return-path") else "LOW",
                    confidence=0.75, score_impact=11.0 if singleton in ("from", "reply-to") else 5.0,
                    description="Multiple occurrences of a singleton RFC 5322 header can indicate header injection or parser-confusion spoofing.",
                    evidence=f"Header '{singleton}' appeared {counts[singleton]} times.",
                ))

        # Check if From appears after body-ish/MIME headers or Authentication-Results precedes Received
        header_names = [k.strip().lower() for k, _ in email_record.raw_headers]
        if "authentication-results" in header_names and "received" in header_names:
            first_auth = header_names.index("authentication-results")
            last_recv = len(header_names) - 1 - header_names[::-1].index("received")
            if first_auth > last_recv and len(email_record.received_headers) >= 2:
                findings.append(Finding(
                    category="header", code="ABNORMAL_HEADER_ORDER",
                    title="Authentication-Results placed after Received headers",
                    severity="LOW", confidence=0.52, score_impact=5.0,
                    description=(
                        "Receiving MTAs normally prepend Authentication-Results above or near the topmost Received header. "
                        "Unusual placement may indicate injected or rewritten headers."
                    ),
                    evidence=f"first Authentication-Results index={first_auth}, last Received index={last_recv}",
                ))

    # 8. Routing anomalies, loops, suspicious originating IP, timestamp reversal
    if len(routing_hops) >= 10:
        findings.append(Finding(
            category="header", code="EXCESSIVE_HOPS",
            title=f"Excessive SMTP routing hops ({len(routing_hops)})",
            severity="MEDIUM", confidence=0.68, score_impact=9.0,
            description="Email traversed an unusually high number of relays, suggesting forwarding loops or obfuscated routing.",
            evidence=f"hop_count={len(routing_hops)}",
        ))

    if routing_hops:
        hosts_seen: Dict[str, int] = {}
        prev_ts: Optional[float] = None
        for hop in routing_hops:
            by_host = hop["by_host"].lower()
            if by_host:
                hosts_seen[by_host] = hosts_seen.get(by_host, 0) + 1
            if hop["timestamp_epoch"] is not None and prev_ts is not None:
                if hop["timestamp_epoch"] + 300 < prev_ts:  # >5 min backwards
                    findings.append(Finding(
                        category="header", code="ROUTING_TIMESTAMP_REVERSAL",
                        title="Received header timestamp reversal",
                        severity="MEDIUM", confidence=0.7, score_impact=10.0,
                        description="A downstream relay recorded a timestamp significantly earlier than the preceding hop (clock skew or forged Received line).",
                        evidence=f"hop={hop['hop']} by={hop['by_host']} ts={hop['timestamp_iso']}",
                    ))
                    break
            if hop["timestamp_epoch"] is not None:
                prev_ts = hop["timestamp_epoch"]

        repeated_hosts = [h for h, c in hosts_seen.items() if c >= 3]
        if repeated_hosts:
            findings.append(Finding(
                category="header", code="POSSIBLE_MAIL_LOOP",
                title="Possible forwarding loop detected",
                severity="MEDIUM", confidence=0.72, score_impact=8.0,
                description="The same relay host appears repeatedly across Received headers, suggesting a loop or unusual bounce routing.",
                evidence=f"repeated_hosts={', '.join(repeated_hosts[:3])}",
            ))

        origin = routing_hops[0]
        if "loopback_ip" in origin["flags"]:
            findings.append(Finding(
                category="header", code="SUSPICIOUS_ORIGIN_LOOPBACK",
                title="Originating hop references loopback IP (127.x.x.x)",
                severity="LOW", confidence=0.52, score_impact=5.0,
                description="Earliest Received hop contains a loopback address; can occur with local submission or forged headers.",
                evidence=origin["raw"][:220],
            ))
        if origin["from_host"] and IPV4_RE.fullmatch(origin["from_host"].strip("[]")):
            if dmarc_status != "pass":
                findings.append(Finding(
                    category="header", code="RAW_IP_HELO_ORIGIN",
                    title="Originating relay identified by raw IP instead of FQDN",
                    severity="LOW", confidence=0.6, score_impact=6.0,
                    description="The earliest relay reported a raw IP address in HELO/from, common in unmanaged hosts or botnet mailers.",
                    evidence=f"from_host={origin['from_host']}",
                ))

    return findings, auth_summary, routing_hops
