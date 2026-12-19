"""Safe attachment forensics: metadata, SHA-256, magic-byte checks, macro/executable flags, and embedded URLs."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import List, Tuple

from src.config import (
    ARCHIVE_EXTENSIONS,
    HIGH_RISK_EXTENSIONS,
    MACRO_OFFICE_EXTENSIONS,
    MAX_ATTACHMENT_SCAN_BYTES,
)
from src.models_schema import AttachmentRecord, EmailRecord, Finding

# Safe static URL extraction regex (never fetches or executes)
EMBEDDED_URL_RE = re.compile(r"https?://[^\s<>\"'()\[\]]{5,260}", re.IGNORECASE)

# Unicode right-to-left override / control chars used in extension spoofing
BIDI_CONTROL_CHARS = ("\u202e", "\u202d", "\u202a", "\u202b", "\u202c", "\u200e", "\u200f")

SUSPICIOUS_NAME_TERMS = (
    "invoice", "payment", "wire", "receipt", "remittance", "overdue",
    "urgent", "password", "credential", "login", "verify", "account",
    "payroll", "bonus", "tax", "refund", "shipment", "dhl", "fedex",
    "statement", "confidential", "voicemail", "fax", "scan",
)

# File magic signature definitions -> (label, compatible extensions)
MAGIC_SIGNATURES: List[Tuple[bytes, str, Tuple[str, ...]]] = [
    (b"MZ", "pe_executable", (".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".ocx", ".drv")),
    (b"\x7fELF", "elf_executable", (".elf", ".so", ".bin", "")),
    (b"%PDF-", "pdf", (".pdf",)),
    (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1", "ole2_office", (".doc", ".xls", ".ppt", ".msg", ".msi", ".dot", ".xla")),
    (b"PK\x03\x04", "zip_or_ooxml", (
        ".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm",
        ".dotm", ".xltm", ".potm", ".odt", ".ods", ".odp", ".jar", ".apk", ".epub", ".xlsb",
    )),
    (b"Rar!\x1a\x07", "rar_archive", (".rar",)),
    (b"7z\xbc\xaf\x27\x1c", "7z_archive", (".7z",)),
    (b"\x1f\x8b\x08", "gzip_archive", (".gz", ".tgz")),
    (b"\x89PNG\r\n\x1a\n", "png_image", (".png",)),
    (b"\xff\xd8\xff", "jpeg_image", (".jpg", ".jpeg", ".jpe")),
    (b"GIF87a", "gif_image", (".gif",)),
    (b"GIF89a", "gif_image", (".gif",)),
    (b"{\\rtf", "rtf_document", (".rtf", ".doc")),
    (b"BM", "bmp_image", (".bmp",)),
]


def detect_magic_type(data: bytes) -> Tuple[str, Tuple[str, ...]]:
    if not data:
        return "empty_or_metadata_only", ()
    header = data[:32]
    for sig, label, exts in MAGIC_SIGNATURES:
        if header.startswith(sig):
            return label, exts
    # Check script/HTML headers safely
    sample = data[:512].lstrip().lower()
    if sample.startswith((b"<!doctype html", b"<html", b"<script", b"<svg")):
        return "html_or_svg", (".html", ".htm", ".svg", ".xml", ".xhtml")
    if sample.startswith(b"<?xml"):
        return "xml", (".xml", ".svg", ".xhtml", ".xsl")
    # Printable ASCII/UTF-8 check
    try:
        text = data[:1024].decode("utf-8")
        printable_ratio = sum(1 for c in text if c.isprintable() or c in "\r\n\t") / max(len(text), 1)
        if printable_ratio > 0.9:
            if any(k in text.lower() for k in ("powershell", "wscript", "cmd.exe", "createobject(")):
                return "script_text", (".ps1", ".vbs", ".bat", ".cmd", ".js", ".wsf", ".txt")
            return "plain_text", (".txt", ".csv", ".json", ".eml", ".log", ".md", ".ics", ".vcf", ".html", ".htm", ".xml", ".py", ".js", ".ps1", ".bat", ".sh", ".vbs")
    except UnicodeDecodeError:
        pass
    return "binary_unknown", ()


def _extract_embedded_urls_safely(data: bytes, detected_type: str) -> List[str]:
    """Extract ASCII/UTF-8 URLs from safe text-readable parts without executing macros or scripts."""
    if not data or len(data) > MAX_ATTACHMENT_SCAN_BYTES:
        return []
    urls: List[str] = []
    if detected_type in ("plain_text", "html_or_svg", "xml", "pdf", "rtf_document", "script_text"):
        text = data.decode("latin-1", errors="ignore")
        for m in EMBEDDED_URL_RE.findall(text):
            cleaned = m.rstrip(".,;:!?)\"'\\")
            if cleaned not in urls:
                urls.append(cleaned)
            if len(urls) >= 25:
                break
    return urls


def _has_double_extension(filename: str) -> bool:
    name_lower = Path(filename).name.lower()
    parts = name_lower.split(".")
    if len(parts) < 3:
        return False
    decoy_exts = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "txt", "csv", "zip", "rtf"}
    last_ext = f".{parts[-1]}"
    prev_ext = parts[-2]
    return prev_ext in decoy_exts and (last_ext in HIGH_RISK_EXTENSIONS or last_ext in MACRO_OFFICE_EXTENSIONS or last_ext in (".html", ".htm"))


def inspect_attachment_bytes(
    filename: str,
    content_type: str,
    data: bytes,
    declared_size: int | None = None,
    declared_sha256: str = "",
) -> AttachmentRecord:
    """Safely inspect attachment bytes (or metadata) without executing or extracting to disk."""
    safe_name = filename.strip() or "unnamed_attachment"
    ext = Path(safe_name).suffix.lower()
    size_bytes = len(data) if data else (declared_size or 0)
    sha256_hash = hashlib.sha256(data).hexdigest() if data else (declared_sha256 or "unavailable_metadata_only")

    detected_type, compatible_exts = detect_magic_type(data)
    extension_mismatch = False
    if data and compatible_exts and ext not in compatible_exts:
        # Avoid flagging plain text on .doc/.pdf mismatch false? No, .pdf claimed but plain_text IS suspicious,
        # only skip generic empty/binary_unknown.
        if detected_type not in ("binary_unknown", "empty_or_metadata_only"):
            extension_mismatch = True

    is_dangerous = ext in HIGH_RISK_EXTENSIONS
    is_macro = ext in MACRO_OFFICE_EXTENSIONS
    is_archive = ext in ARCHIVE_EXTENSIONS
    double_ext = _has_double_extension(safe_name)

    notes: List[str] = []
    suspicious_name = False
    if any(ch in safe_name for ch in BIDI_CONTROL_CHARS):
        suspicious_name = True
        notes.append("Contains Unicode directional control character (possible RTLO extension spoofing).")

    lower_name = safe_name.lower()
    matched_terms = [t for t in SUSPICIOUS_NAME_TERMS if t in lower_name]
    if matched_terms and (is_dangerous or is_macro or double_ext or is_archive or ext in (".html", ".htm", ".svg")):
        suspicious_name = True
        notes.append(f"Lure-associated filename terms paired with active/archive format: {', '.join(matched_terms[:4])}.")

    if double_ext:
        notes.append(f"Double extension pattern detected in '{safe_name}'.")
    if is_dangerous:
        notes.append(f"Potentially dangerous executable/script/shortcut extension: '{ext}'.")
    if is_macro:
        notes.append(f"Macro-enabled Office format detected: '{ext}'.")
    if extension_mismatch:
        notes.append(f"Extension '{ext or '(none)'}' does not match detected magic type '{detected_type}'.")
    if detected_type == "pe_executable" and not is_dangerous:
        notes.append("File content matches Windows PE executable signature (MZ) despite non-executable extension.")
    if is_archive:
        notes.append("Archive attachment may conceal executable or macro payloads; inspect offline in isolated sandbox.")
    if ext in (".html", ".htm", ".svg"):
        notes.append("HTML/SVG attachment commonly used for credential phishing forms or client-side redirects.")

    embedded_urls = _extract_embedded_urls_safely(data, detected_type)
    if embedded_urls:
        notes.append(f"Detected {len(embedded_urls)} embedded URL(s) via static text scan.")

    # Determine attachment risk level
    if (
        is_dangerous
        or double_ext
        or (detected_type == "pe_executable")
        or (extension_mismatch and detected_type in ("pe_executable", "elf_executable", "html_or_svg", "script_text"))
        or any(ch in safe_name for ch in BIDI_CONTROL_CHARS)
    ):
        risk_level = "HIGH"
    elif is_macro or extension_mismatch or is_archive or ext in (".html", ".htm", ".svg") or (suspicious_name and embedded_urls):
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return AttachmentRecord(
        filename=safe_name,
        content_type=content_type or "application/octet-stream",
        size_bytes=size_bytes,
        extension=ext or "(none)",
        sha256=sha256_hash,
        detected_file_type=detected_type,
        extension_mismatch=extension_mismatch,
        is_dangerous_extension=is_dangerous,
        is_macro_office=is_macro,
        is_archive=is_archive,
        has_double_extension=double_ext,
        suspicious_filename=suspicious_name,
        embedded_urls=embedded_urls,
        risk_level=risk_level,
        notes=notes,
    )


def build_attachment_findings(email_record: EmailRecord) -> List[Finding]:
    """Convert attachment records into structured forensic findings."""
    findings: List[Finding] = []
    for att in email_record.attachments:
        if att.is_dangerous_extension:
            findings.append(
                Finding(
                    category="attachment",
                    code="ATT_DANGEROUS_EXT",
                    title=f"Dangerous attachment extension ({att.extension})",
                    severity="HIGH",
                    confidence=0.9,
                    score_impact=26.0,
                    description=(
                        f"Attachment '{att.filename}' uses a high-risk executable, script, or shortcut extension "
                        "commonly leveraged for malware delivery. Do not execute."
                    ),
                    evidence=f"filename={att.filename}; ext={att.extension}; sha256={att.sha256[:16]}...",
                )
            )
        if att.has_double_extension:
            findings.append(
                Finding(
                    category="attachment",
                    code="ATT_DOUBLE_EXT",
                    title="Double extension spoofing pattern",
                    severity="HIGH",
                    confidence=0.92,
                    score_impact=24.0,
                    description=(
                        f"Attachment '{att.filename}' combines a decoy document/image extension with a potentially "
                        "active extension to mislead users."
                    ),
                    evidence=f"filename={att.filename}; detected_type={att.detected_file_type}",
                )
            )
        if att.extension_mismatch:
            sev = "HIGH" if att.detected_file_type in ("pe_executable", "elf_executable", "script_text") else "MEDIUM"
            impact = 26.0 if sev == "HIGH" else 14.0
            findings.append(
                Finding(
                    category="attachment",
                    code="ATT_EXT_MISMATCH",
                    title="Attachment extension and file-type mismatch",
                    severity=sev,
                    confidence=0.88,
                    score_impact=impact,
                    description=(
                        f"Attachment '{att.filename}' declares extension '{att.extension}', "
                        f"but magic-byte inspection indicates '{att.detected_file_type}'."
                    ),
                    evidence=f"ext={att.extension}; detected={att.detected_file_type}; mime={att.content_type}",
                )
            )
        if att.is_macro_office:
            findings.append(
                Finding(
                    category="attachment",
                    code="ATT_MACRO_OFFICE",
                    title=f"Macro-enabled Office attachment ({att.extension})",
                    severity="MEDIUM",
                    confidence=0.8,
                    score_impact=16.0,
                    description=(
                        f"Attachment '{att.filename}' supports embedded VBA macros, a frequent phishing payload vector."
                    ),
                    evidence=f"filename={att.filename}; sha256={att.sha256[:16]}...",
                )
            )
        if att.extension in (".html", ".htm", ".svg"):
            findings.append(
                Finding(
                    category="attachment",
                    code="ATT_HTML_SVG",
                    title=f"HTML/SVG attachment ({att.extension})",
                    severity="MEDIUM",
                    confidence=0.72,
                    score_impact=13.0,
                    description=(
                        f"Attachment '{att.filename}' is an HTML/SVG file, which attackers frequently use for "
                        "offline credential harvesting forms or automatic redirects."
                    ),
                    evidence=f"filename={att.filename}; embedded_urls={len(att.embedded_urls)}",
                )
            )
        elif att.is_archive:
            findings.append(
                Finding(
                    category="attachment",
                    code="ATT_ARCHIVE",
                    title=f"Archive attachment requires manual inspection ({att.extension})",
                    severity="LOW",
                    confidence=0.55,
                    score_impact=6.0,
                    description=(
                        f"Attachment '{att.filename}' is a compressed archive. It was NOT automatically extracted "
                        "to prevent payload exposure."
                    ),
                    evidence=f"filename={att.filename}; size={att.size_bytes} bytes",
                )
            )
        if any(ch in att.filename for ch in BIDI_CONTROL_CHARS):
            findings.append(
                Finding(
                    category="attachment",
                    code="ATT_RTLO_UNICODE",
                    title="Unicode directional override in attachment filename",
                    severity="HIGH",
                    confidence=0.95,
                    score_impact=25.0,
                    description="Filename contains Unicode bidi control characters used to disguise true file extensions.",
                    evidence=f"filename_repr={repr(att.filename)}",
                )
            )
    return findings
