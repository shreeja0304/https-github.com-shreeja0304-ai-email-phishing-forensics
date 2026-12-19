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
