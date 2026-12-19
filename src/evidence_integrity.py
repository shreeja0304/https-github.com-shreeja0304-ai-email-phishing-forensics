"""Digital forensics evidence acquisition integrity, manifest, and chain-of-custody log."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from src.config import EVIDENCE_DIR, PARSED_DIR, ensure_runtime_dirs
from src.models_schema import EvidenceItem


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sanitize_filename(filename: str) -> str:
    base = Path(filename).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return cleaned[:120] or "evidence_file"


class EvidenceVault:
    """Manages immutable original evidence files, manifest, verification, and hash-chained audit logs."""

    def __init__(self, session_id: Optional[str] = None, base_evidence_dir: Optional[Path] = None, base_parsed_dir: Optional[Path] = None):
        ensure_runtime_dirs()
        self.session_id = session_id or f"INV-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}-{uuid.uuid4().hex[:6].upper()}"
        self.evidence_root = (base_evidence_dir or EVIDENCE_DIR) / self.session_id
        self.parsed_root = (base_parsed_dir or PARSED_DIR) / self.session_id
        self.evidence_root.mkdir(parents=True, exist_ok=True)
        self.parsed_root.mkdir(parents=True, exist_ok=True)
        self.manifest_path = self.parsed_root / "evidence_manifest.json"
        self.audit_log_path = self.parsed_root / "chain_of_custody.jsonl"
        self.items: Dict[str, EvidenceItem] = {}
        self._load_existing_manifest()
        if not self.audit_log_path.exists():
            self._append_audit_event(
                action="SESSION_CREATED",
                evidence_id="SESSION",
                details=f"Investigation session {self.session_id} initialized.",
            )

    def _load_existing_manifest(self) -> None:
        if self.manifest_path.exists():
            try:
                raw = json.loads(self.manifest_path.read_text(encoding="utf-8"))
                for rec in raw.get("items", []):
                    item = EvidenceItem(**rec)
                    self.items[item.evidence_id] = item
            except (json.JSONDecodeError, TypeError):
                pass

    def _save_manifest(self) -> None:
        payload = {
            "session_id": self.session_id,
            "updated_utc": utc_now_iso(),
            "evidence_count": len(self.items),
            "items": [item.to_dict() for item in self.items.values()],
        }
        self.manifest_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def _last_audit_hash(self) -> str:
        if not self.audit_log_path.exists():
            return "GENESIS"
        last_line = ""
        with self.audit_log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    last_line = line.strip()
        if not last_line:
            return "GENESIS"
        try:
            return json.loads(last_line).get("entry_hash", "GENESIS")
        except json.JSONDecodeError:
            return "CORRUPTED"

    def _append_audit_event(
        self,
        action: str,
        evidence_id: str,
        details: str,
        sha256: str = "",
        status: str = "OK",
    ) -> Dict[str, Any]:
        prev_hash = self._last_audit_hash()
        entry = {
            "timestamp_utc": utc_now_iso(),
            "session_id": self.session_id,
            "action": action,
            "evidence_id": evidence_id,
            "status": status,
            "sha256": sha256,
            "details": details,
            "prev_entry_hash": prev_hash,
        }
        canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        entry["entry_hash"] = compute_sha256_bytes(canonical)
        with self.audit_log_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")
        return entry

    def ingest_bytes(self, original_filename: str, raw_bytes: bytes, source_type: str = "", notes: str = "") -> EvidenceItem:
        """Preserve original uploaded file bytes immutably and record manifest + custody event."""
        evidence_id = f"EVD-{uuid.uuid4().hex[:8].upper()}"
        safe_name = sanitize_filename(original_filename)
        stored_path = self.evidence_root / f"{evidence_id}_{safe_name}"
        sha256_hash = compute_sha256_bytes(raw_bytes)
        ts = utc_now_iso()

        # Write original evidence verbatim
        stored_path.write_bytes(raw_bytes)
        # Apply read-only OS attribute where permitted to discourage accidental mutation
        try:
            os.chmod(stored_path, stat.S_IREAD | stat.S_IRGRP | stat.S_IROTH)
        except OSError:
            pass

        ext = Path(original_filename).suffix.lower().lstrip(".")
        item = EvidenceItem(
            evidence_id=evidence_id,
            session_id=self.session_id,
            original_filename=original_filename,
            stored_path=str(stored_path),
            size_bytes=len(raw_bytes),
            sha256_initial=sha256_hash,
            ingestion_timestamp_utc=ts,
            source_type=source_type or ext or "unknown",
            sha256_last_verified=sha256_hash,
            last_verified_utc=ts,
            integrity_status="VERIFIED",
            notes=notes,
        )
        self.items[evidence_id] = item
        self._save_manifest()
        self._append_audit_event(
            action="EVIDENCE_ACQUIRED",
            evidence_id=evidence_id,
            details=f"Acquired '{original_filename}' ({len(raw_bytes)} bytes) to immutable vault.",
            sha256=sha256_hash,
            status="VERIFIED",
        )
        return item

    def verify_evidence_item(self, evidence_id: str, stage: str = "MANUAL_CHECK") -> Tuple[bool, EvidenceItem]:
        """Re-compute SHA-256 on stored evidence and detect tampering or disappearance."""
        if evidence_id not in self.items:
            raise KeyError(f"Unknown evidence_id: {evidence_id}")
        item = self.items[evidence_id]
        path = Path(item.stored_path)
        now = utc_now_iso()

        if not path.exists():
            item.integrity_status = "MISSING"
            item.last_verified_utc = now
            item.sha256_last_verified = ""
            self._save_manifest()
            self._append_audit_event(
                action=f"INTEGRITY_CHECK_{stage}",
                evidence_id=evidence_id,
                details=f"Evidence file missing on disk: {item.original_filename}",
                status="MISSING",
            )
            return False, item

        current_hash = compute_sha256_file(path)
        item.sha256_last_verified = current_hash
        item.last_verified_utc = now
        if current_hash == item.sha256_initial:
            item.integrity_status = "VERIFIED"
            ok = True
            detail = f"Hash matched expected SHA-256 for '{item.original_filename}'."
        else:
            item.integrity_status = "TAMPERED"
            ok = False
            detail = (
                f"TAMPER DETECTED for '{item.original_filename}': expected {item.sha256_initial[:16]}..., "
                f"got {current_hash[:16]}..."
            )

        self._save_manifest()
        self._append_audit_event(
            action=f"INTEGRITY_CHECK_{stage}",
            evidence_id=evidence_id,
            details=detail,
            sha256=current_hash,
            status=item.integrity_status,
        )
        return ok, item

    def verify_all(self, stage: str = "ANALYSIS_VERIFY") -> Dict[str, Any]:
        """Verify every evidence item in the session and return summary."""
        results = {}
        tampered = []
        missing = []
        for eid in list(self.items.keys()):
            ok, item = self.verify_evidence_item(eid, stage=stage)
            results[eid] = item.integrity_status
            if item.integrity_status == "TAMPERED":
                tampered.append(eid)
            elif item.integrity_status == "MISSING":
                missing.append(eid)

        audit_ok, audit_msg = self.verify_audit_chain()
        overall = "VERIFIED" if (not tampered and not missing and audit_ok) else "FAILED"
        if not self.items:
            overall = "NO_EVIDENCE"
        return {
            "overall_status": overall,
            "total_items": len(self.items),
            "verified_count": sum(1 for s in results.values() if s == "VERIFIED"),
            "tampered_ids": tampered,
            "missing_ids": missing,
            "audit_chain_valid": audit_ok,
            "audit_chain_message": audit_msg,
            "item_statuses": results,
            "checked_utc": utc_now_iso(),
        }

    def verify_audit_chain(self) -> Tuple[bool, str]:
        """Verify cryptographic hash chain integrity of the chain-of-custody log."""
        if not self.audit_log_path.exists():
            return False, "Audit log file not found."
        expected_prev = "GENESIS"
        line_num = 0
        with self.audit_log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                line_num += 1
                try:
                    entry = json.loads(line)
                except json.JSONDecodeError:
                    return False, f"Corrupted JSON on audit log line {line_num}."
                recorded_hash = entry.pop("entry_hash", "")
                if entry.get("prev_entry_hash") != expected_prev:
                    return False, f"Audit hash-chain break at line {line_num}."
                canonical = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
                computed = compute_sha256_bytes(canonical)
                if computed != recorded_hash:
                    return False, f"Audit entry hash mismatch at line {line_num}."
                expected_prev = recorded_hash
        return True, f"Audit chain intact ({line_num} entries verified)."

    def record_event(self, action: str, evidence_id: str, details: str, status: str = "OK") -> None:
        self._append_audit_event(action=action, evidence_id=evidence_id, details=details, status=status)

    def save_parsed_artifact(self, filename: str, content: Any) -> Path:
        """Persist derived analysis outputs strictly separate from raw immutable evidence."""
        safe = sanitize_filename(filename)
        out_path = self.parsed_root / safe
        if isinstance(content, (dict, list)):
            out_path.write_text(json.dumps(content, indent=2), encoding="utf-8")
        elif isinstance(content, bytes):
            out_path.write_bytes(content)
        else:
            out_path.write_text(str(content), encoding="utf-8")
        self._append_audit_event(
            action="PARSED_OUTPUT_SAVED",
            evidence_id="SESSION",
            details=f"Saved derived artifact '{safe}' separately from source evidence.",
        )
        return out_path

    def get_manifest_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self.session_id,
            "generated_utc": utc_now_iso(),
            "evidence_count": len(self.items),
            "items": [item.to_dict() for item in self.items.values()],
        }

    def get_audit_entries(self) -> List[Dict[str, Any]]:
        if not self.audit_log_path.exists():
            return []
        entries = []
        with self.audit_log_path.open("r", encoding="utf-8") as fh:
            for line in fh:
                if line.strip():
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        return entries

    def export_manifest_json(self) -> str:
        return json.dumps(self.get_manifest_dict(), indent=2)

    def export_audit_jsonl(self) -> str:
        if not self.audit_log_path.exists():
            return ""
        return self.audit_log_path.read_text(encoding="utf-8")
