"""Forensic email parser supporting .eml, .json, .csv, and safe .zip archives."""

from __future__ import annotations

import csv
import email
import io
import json
import re
import uuid
import zipfile
from email import policy
from email.utils import getaddresses, parseaddr, parsedate_to_datetime
from pathlib import Path
from typing import Any, Dict, List, Tuple

from src.attachment_analyzer import inspect_attachment_bytes
from src.config import MAX_ZIP_MEMBERS, MAX_ZIP_UNCOMPRESSED_BYTES, SUPPORTED_UPLOAD_EXTENSIONS
from src.models_schema import AttachmentRecord, EmailRecord, MimePartRecord

EMAIL_ADDR_RE = re.compile(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}")


def _extract_domain(addr: str) -> str:
    addr = (addr or "").strip().lower()
    if "@" in addr:
        return addr.rsplit("@", 1)[1].strip("<> ,;")
    return ""


def _parse_single_address(raw_value: str) -> Tuple[str, str, str]:
    name, addr = parseaddr(raw_value or "")
    addr = addr.strip().lower()
    if not addr:
        m = EMAIL_ADDR_RE.search(raw_value or "")
        if m:
            addr = m.group(0).lower()
    return name.strip(), addr, _extract_domain(addr)


def _parse_address_list(values: List[str]) -> List[str]:
    if not values:
        return []
    pairs = getaddresses(values)
    out = []
    for name, addr in pairs:
        if addr:
            out.append(f"{name} <{addr}>".strip() if name else addr)
    return out


def _normalize_date(date_raw: str) -> Tuple[str, str]:
    if not date_raw:
        return "", ""
    try:
        dt = parsedate_to_datetime(date_raw)
        tz_str = str(dt.tzinfo) if dt.tzinfo is not None else "unspecified"
        return dt.isoformat(), tz_str
    except (TypeError, ValueError, IndexError):
        return "", "unparseable"


def _sanitize_utf8(value: Any) -> str:
    """Replace lone surrogate code points produced by email surrogateescape so UTF-8 encoding never fails."""
    text = str(value if value is not None else "")
    return text.encode("utf-8", errors="replace").decode("utf-8")


def _safe_decode(payload: bytes, charset: str | None) -> str:
    for enc in (charset, "utf-8", "latin-1", "cp1252"):
        if not enc:
            continue
        try:
            return _sanitize_utf8(payload.decode(enc, errors="replace"))
        except (LookupError, UnicodeDecodeError):
            continue
    return _sanitize_utf8(payload.decode("utf-8", errors="replace"))


def parse_eml_bytes(raw_bytes: bytes, source_filename: str, evidence_id: str) -> EmailRecord:
    """Parse raw RFC 5322 .eml bytes without altering original evidence."""
    warnings: List[str] = []
    try:
        msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    except Exception as exc:
        warnings.append(f"Default email policy warning: {exc}; fell back to compat32 policy.")
        msg = email.message_from_bytes(raw_bytes, policy=policy.compat32)

    raw_headers: List[List[str]] = []
    for k, v in msg.raw_items():
        try:
            raw_headers.append([_sanitize_utf8(k), _sanitize_utf8(v)])
        except Exception:
            raw_headers.append([_sanitize_utf8(k), _sanitize_utf8(repr(v))])

    sender_raw = _sanitize_utf8(msg.get("From", "") or "")
    sender_name, sender_email, sender_domain = _parse_single_address(sender_raw)

    reply_to_raw = _sanitize_utf8(msg.get("Reply-To", "") or "")
    _, reply_to_email, reply_to_domain = _parse_single_address(reply_to_raw)

    return_path_raw = _sanitize_utf8(msg.get("Return-Path", "") or "")
    _, return_path_email, return_path_domain = _parse_single_address(return_path_raw)

    date_raw = _sanitize_utf8(msg.get("Date", "") or "")
    date_iso, tz_str = _normalize_date(date_raw)

    subject = _sanitize_utf8(msg.get("Subject", "") or "")
    message_id = _sanitize_utf8(msg.get("Message-ID", "") or msg.get("Message-Id", "") or "").strip()

    to_addrs = [_sanitize_utf8(a) for a in _parse_address_list([_sanitize_utf8(x) for x in msg.get_all("To", [])])]
    cc_addrs = [_sanitize_utf8(a) for a in _parse_address_list([_sanitize_utf8(x) for x in msg.get_all("Cc", [])])]
    bcc_addrs = [_sanitize_utf8(a) for a in _parse_address_list([_sanitize_utf8(x) for x in msg.get_all("Bcc", [])])]

    received_headers = [_sanitize_utf8(x) for x in msg.get_all("Received", [])]
    auth_results = [_sanitize_utf8(x) for x in msg.get_all("Authentication-Results", [])]
    received_spf = [_sanitize_utf8(x) for x in msg.get_all("Received-SPF", [])]
    dkim_sigs = [_sanitize_utf8(x) for x in msg.get_all("DKIM-Signature", [])]
    arc_auth = [_sanitize_utf8(x) for x in msg.get_all("ARC-Authentication-Results", [])]

    plain_parts: List[str] = []
    html_parts: List[str] = []
    mime_nodes: List[MimePartRecord] = []
    attachments: List[AttachmentRecord] = []

    idx = 0
    for part in msg.walk():
        ctype = (part.get_content_type() or "application/octet-stream").lower()
        disposition = (part.get_content_disposition() or "").lower()
        filename = _sanitize_utf8(part.get_filename() or "")
        charset = _sanitize_utf8(part.get_content_charset() or "")
        payload_bytes = b""

        if not part.is_multipart():
            try:
                decoded = part.get_payload(decode=True)
                payload_bytes = decoded if isinstance(decoded, (bytes, bytearray)) else b""
            except Exception as exc:
                warnings.append(f"MIME part {idx} decode warning: {exc}")
                raw_p = part.get_payload()
                payload_bytes = raw_p.encode("utf-8", errors="replace") if isinstance(raw_p, str) else b""

        mime_nodes.append(
            MimePartRecord(
                index=idx,
                content_type=ctype,
                filename=filename,
                disposition=disposition,
                size_bytes=len(payload_bytes),
                charset=charset,
            )
        )
        idx += 1

        if part.is_multipart():
            continue

        is_attachment = disposition == "attachment" or bool(filename)
        if is_attachment:
            att = inspect_attachment_bytes(
                filename=filename or f"unnamed_part_{idx}.bin",
                content_type=ctype,
                data=bytes(payload_bytes),
            )
            attachments.append(att)
        elif ctype == "text/plain":
            plain_parts.append(_safe_decode(bytes(payload_bytes), charset))
        elif ctype == "text/html":
            html_parts.append(_safe_decode(bytes(payload_bytes), charset))

    # Handle header-only / malformed single-part messages gracefully
    if not plain_parts and not html_parts and not msg.is_multipart():
        try:
            body_raw = msg.get_payload(decode=True)
            if isinstance(body_raw, bytes) and body_raw.strip():
                plain_parts.append(_safe_decode(body_raw, msg.get_content_charset()))
        except Exception:
            pass

    return EmailRecord(
        email_id=f"EML-{uuid.uuid4().hex[:8].upper()}",
        evidence_id=evidence_id,
        source_filename=source_filename,
        source_format="eml",
        sender_raw=sender_raw,
        sender_name=sender_name,
        sender_email=sender_email,
        sender_domain=sender_domain,
        reply_to_raw=reply_to_raw,
        reply_to_email=reply_to_email,
        reply_to_domain=reply_to_domain,
        return_path_raw=return_path_raw,
        return_path_email=return_path_email,
        return_path_domain=return_path_domain,
        to_addrs=to_addrs,
        cc_addrs=cc_addrs,
        bcc_addrs=bcc_addrs,
        subject=subject,
        date_raw=date_raw,
        date_iso=date_iso,
        timezone=tz_str,
        message_id=message_id,
        received_headers=received_headers,
        authentication_results=auth_results,
        received_spf=received_spf,
        dkim_signatures=dkim_sigs,
        arc_auth_results=arc_auth,
        raw_headers=raw_headers,
        body_plain="\n\n".join(plain_parts).strip(),
        body_html="\n\n".join(html_parts).strip(),
        mime_structure=mime_nodes,
        attachments=attachments,
        parse_warnings=warnings,
    )


def _as_list(val: Any) -> List[str]:
    if val is None or val == "":
        return []
    if isinstance(val, list):
        return [str(v).strip() for v in val if str(v).strip()]
    if isinstance(val, str):
        parts = re.split(r"[;,]\s*", val.strip())
        return [p for p in parts if p]
    return [str(val)]


def _first(row: Dict[str, Any], *keys: str, default: Any = "") -> Any:
    lower_map = {str(k).strip().lower(): v for k, v in row.items()}
    for k in keys:
        kl = k.lower()
        if kl in lower_map and lower_map[kl] not in (None, ""):
            return lower_map[kl]
    return default


def _record_from_dict(row: Dict[str, Any], source_filename: str, source_format: str, evidence_id: str) -> EmailRecord:
    raw_eml = _first(row, "raw_eml", "raw_email", "raw", "eml")
    if isinstance(raw_eml, str) and "From:" in raw_eml and "\n" in raw_eml and not _first(row, "sender", "from"):
        rec = parse_eml_bytes(raw_eml.encode("utf-8", errors="replace"), source_filename, evidence_id)
        rec.source_format = source_format
        lbl = _first(row, "label", "is_phishing", "class", "category")
        if lbl != "":
            rec.ground_truth_label = str(lbl)
        return rec

    sender_raw = str(_first(row, "from", "sender", "sender_raw", "from_address", "email_from", default=""))
    sender_name, sender_email, sender_domain = _parse_single_address(sender_raw)
    explicit_name = str(_first(row, "sender_name", "from_name", default=""))
    if explicit_name and not sender_name:
        sender_name = explicit_name

    reply_to_raw = str(_first(row, "reply_to", "reply-to", "reply_to_raw", default=""))
    _, reply_to_email, reply_to_domain = _parse_single_address(reply_to_raw)

    return_path_raw = str(_first(row, "return_path", "return-path", "return_path_raw", default=""))
    _, return_path_email, return_path_domain = _parse_single_address(return_path_raw)

    date_raw = str(_first(row, "date", "date_raw", "timestamp", "sent_at", default=""))
    date_iso, tz_str = _normalize_date(date_raw)

    received_raw = _first(row, "received", "received_headers", default=[])
    if isinstance(received_raw, str):
        received_headers = [line.strip() for line in received_raw.split("||") if line.strip()]
    elif isinstance(received_raw, list):
        received_headers = [str(x) for x in received_raw]
    else:
        received_headers = []

    auth_raw = _first(row, "authentication_results", "authentication-results", "auth_results", default=[])
    if isinstance(auth_raw, str):
        auth_results = [a.strip() for a in auth_raw.split("||") if a.strip()]
    elif isinstance(auth_raw, list):
        auth_results = [str(x) for x in auth_raw]
    else:
        auth_results = []

    # Synthesize Authentication-Results if flat spf/dkim/dmarc columns are present
    if not auth_results:
        parts = []
        for proto in ("spf", "dkim", "dmarc"):
            v = str(_first(row, proto, f"{proto}_status", f"{proto}_result", default="")).strip().lower()
            if v:
                parts.append(f"{proto}={v}")
        if parts:
            auth_results = ["; ".join(parts)]

    raw_headers_field = _first(row, "headers", "raw_headers", default=[])
    raw_headers: List[List[str]] = []
    if isinstance(raw_headers_field, dict):
        raw_headers = [[str(k), str(v)] for k, v in raw_headers_field.items()]
    elif isinstance(raw_headers_field, list):
        for pair in raw_headers_field:
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                raw_headers.append([str(pair[0]), str(pair[1])])
    else:
        for hdr_name, hdr_val in [
            ("From", sender_raw),
            ("To", str(_first(row, "to", "recipient", "to_addrs", default=""))),
            ("Subject", str(_first(row, "subject", default=""))),
            ("Date", date_raw),
            ("Message-ID", str(_first(row, "message_id", "message-id", default=""))),
            ("Reply-To", reply_to_raw),
            ("Return-Path", return_path_raw),
        ]:
            if hdr_val:
                raw_headers.append([hdr_name, hdr_val])
        for ar in auth_results:
            raw_headers.append(["Authentication-Results", ar])
        for rv in received_headers:
            raw_headers.append(["Received", rv])

    att_field = _first(row, "attachments", default=[])
    attachments: List[AttachmentRecord] = []
    if isinstance(att_field, list):
        for a in att_field:
            if isinstance(a, dict):
                fname = str(a.get("filename", a.get("name", "unknown")))
                ctype = str(a.get("content_type", a.get("mime_type", "application/octet-stream")))
                size_b = int(a.get("size_bytes", a.get("size", 0)) or 0)
                sha = str(a.get("sha256", ""))
                att = inspect_attachment_bytes(fname, ctype, b"", declared_size=size_b, declared_sha256=sha)
                attachments.append(att)
            elif isinstance(a, str) and a.strip():
                attachments.append(inspect_attachment_bytes(a.strip(), "application/octet-stream", b""))
    elif isinstance(att_field, str) and att_field.strip():
        for fname in re.split(r"[;,]\s*", att_field.strip()):
            if fname:
                attachments.append(inspect_attachment_bytes(fname, "application/octet-stream", b""))

    body_plain = str(_first(row, "body", "body_plain", "text", "text_plain", "content", "message", default=""))
    body_html = str(_first(row, "body_html", "html", "html_body", default=""))

    lbl = _first(row, "label", "is_phishing", "phishing", "class", "category", default="")
    gt_label = str(lbl) if lbl != "" else None

    return EmailRecord(
        email_id=str(_first(row, "email_id", "id", default=f"{source_format.upper()}-{uuid.uuid4().hex[:8].upper()}")),
        evidence_id=evidence_id,
        source_filename=source_filename,
        source_format=source_format,
        sender_raw=sender_raw,
        sender_name=sender_name,
        sender_email=sender_email,
        sender_domain=sender_domain,
        reply_to_raw=reply_to_raw,
        reply_to_email=reply_to_email,
        reply_to_domain=reply_to_domain,
        return_path_raw=return_path_raw,
        return_path_email=return_path_email,
        return_path_domain=return_path_domain,
        to_addrs=_as_list(_first(row, "to", "to_addrs", "recipient", "recipients", default=[])),
        cc_addrs=_as_list(_first(row, "cc", "cc_addrs", default=[])),
        bcc_addrs=_as_list(_first(row, "bcc", "bcc_addrs", default=[])),
        subject=str(_first(row, "subject", default="")),
        date_raw=date_raw,
        date_iso=date_iso,
        timezone=tz_str,
        message_id=str(_first(row, "message_id", "message-id", default="")).strip(),
        received_headers=received_headers,
        authentication_results=auth_results,
        received_spf=_as_list(_first(row, "received_spf", "received-spf", default=[])),
        dkim_signatures=_as_list(_first(row, "dkim_signature", "dkim_signatures", default=[])),
        raw_headers=raw_headers,
        body_plain=body_plain,
        body_html=body_html,
        attachments=attachments,
        ground_truth_label=gt_label,
    )


def parse_json_bytes(raw_bytes: bytes, source_filename: str, evidence_id: str) -> List[EmailRecord]:
    text = _safe_decode(raw_bytes, "utf-8")
    data = json.loads(text)
    if isinstance(data, dict):
        if "emails" in data and isinstance(data["emails"], list):
            items = data["emails"]
        elif "messages" in data and isinstance(data["messages"], list):
            items = data["messages"]
        else:
            items = [data]
    elif isinstance(data, list):
        items = data
    else:
        raise ValueError("JSON evidence must be an object or array of email objects.")

    return [
        _record_from_dict(item, source_filename, "json", evidence_id)
        for item in items
        if isinstance(item, dict)
    ]


def parse_csv_bytes(raw_bytes: bytes, source_filename: str, evidence_id: str) -> List[EmailRecord]:
    text = _safe_decode(raw_bytes, "utf-8-sig")
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        raise ValueError("CSV file has no header row.")
    records = []
    for row in reader:
        if any(v for v in row.values()):
            records.append(_record_from_dict(row, source_filename, "csv", evidence_id))
    return records


def parse_zip_bytes(raw_bytes: bytes, source_filename: str, evidence_id: str) -> Tuple[List[EmailRecord], List[str]]:
    """Safely inspect a ZIP archive in memory (no blind extraction, no path traversal)."""
    records: List[EmailRecord] = []
    warnings: List[str] = []
    total_uncompressed = 0

    with zipfile.ZipFile(io.BytesIO(raw_bytes), "r") as zf:
        infos = zf.infolist()
        if len(infos) > MAX_ZIP_MEMBERS:
            warnings.append(f"ZIP exceeds max member limit ({MAX_ZIP_MEMBERS}); truncating scan.")
            infos = infos[:MAX_ZIP_MEMBERS]

        for info in infos:
            if info.is_dir():
                continue
            member_name = info.filename
            # Guard against zip-slip paths
            norm_parts = Path(member_name.replace("\\", "/")).parts
            if ".." in norm_parts or member_name.startswith(("/", "\\")):
                warnings.append(f"Skipped unsafe archive path: {member_name}")
                continue
            if info.file_size < 0:
                continue
            total_uncompressed += info.file_size
            if total_uncompressed > MAX_ZIP_UNCOMPRESSED_BYTES:
                warnings.append("ZIP uncompressed size safety limit reached; remaining files skipped.")
                break

            ext = Path(member_name).suffix.lower()
            if ext not in (".eml", ".json", ".csv"):
                warnings.append(f"Skipped unsupported archive member: {member_name}")
                continue

            member_bytes = zf.read(info)
            display_name = f"{source_filename}::{member_name}"
            try:
                if ext == ".eml":
                    records.append(parse_eml_bytes(member_bytes, display_name, evidence_id))
                elif ext == ".json":
                    records.extend(parse_json_bytes(member_bytes, display_name, evidence_id))
                elif ext == ".csv":
                    records.extend(parse_csv_bytes(member_bytes, display_name, evidence_id))
            except Exception as exc:
                warnings.append(f"Failed to parse {member_name}: {exc}")

    return records, warnings


def parse_evidence_bytes(raw_bytes: bytes, filename: str, evidence_id: str) -> Tuple[List[EmailRecord], List[str]]:
    """Dispatch parsing based on supported file extension."""
    ext = Path(filename).suffix.lower()
    if ext not in SUPPORTED_UPLOAD_EXTENSIONS:
        raise ValueError(
            f"Unsupported file format '{ext}'. Supported: {', '.join(SUPPORTED_UPLOAD_EXTENSIONS)}"
        )

    if ext == ".eml":
        rec = parse_eml_bytes(raw_bytes, filename, evidence_id)
        return [rec], list(rec.parse_warnings)
    if ext == ".json":
        return parse_json_bytes(raw_bytes, filename, evidence_id), []
    if ext == ".csv":
        return parse_csv_bytes(raw_bytes, filename, evidence_id), []
    if ext == ".zip":
        return parse_zip_bytes(raw_bytes, filename, evidence_id)

    raise ValueError(f"Unsupported file format: {ext}")
