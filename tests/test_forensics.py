"""Comprehensive pytest suite for AI-Powered Email & Header Spoofing / Phishing Triage Analyzer."""

from __future__ import annotations

import io
import json
import os
import stat
import zipfile
from pathlib import Path

import pytest

from src.attachment_analyzer import build_attachment_findings, inspect_attachment_bytes
from src.config import SAMPLE_DATA_DIR
from src.dataset_manager import generate_synthetic_demo_dataset, load_labeled_dataset_bytes
from src.email_parser import parse_csv_bytes, parse_eml_bytes, parse_evidence_bytes, parse_json_bytes, parse_zip_bytes
from src.evidence_integrity import EvidenceVault, compute_sha256_bytes
from src.feature_extractor import NUMERIC_FEATURE_NAMES, extract_features
from src.header_analyzer import analyze_headers
from src.ml_classifier import PhishingMLPredictor, train_and_evaluate
from src.report_generator import generate_csv_report, generate_json_report, generate_pdf_report
from src.risk_scorer import analyze_batch, analyze_email
from src.url_analyzer import analyze_urls_and_content


def test_eml_parsing_sample_phishing():
    eml_path = SAMPLE_DATA_DIR / "sample_phishing_paypal.eml"
    raw = eml_path.read_bytes()
    rec = parse_eml_bytes(raw, eml_path.name, evidence_id="EVD-TEST1")

    assert rec.source_format == "eml"
    assert rec.sender_domain == "paypa1-secure-verify.xyz"
    assert rec.reply_to_domain == "gmail.com"
    assert rec.return_path_domain == "mailer-relay.top"
    assert len(rec.received_headers) == 2
    assert len(rec.authentication_results) == 1
    assert rec.body_plain
    assert rec.body_html
    assert len(rec.mime_structure) >= 4
    assert len(rec.attachments) == 1
    assert rec.attachments[0].filename == "Verification_Form.html"
    assert len(rec.attachments[0].sha256) == 64


def test_json_and_csv_ingestion():
    json_bytes = (SAMPLE_DATA_DIR / "sample_collection.json").read_bytes()
    j_recs = parse_json_bytes(json_bytes, "sample_collection.json", "EVD-J1")
    assert len(j_recs) == 2
    assert j_recs[0].sender_domain == "xn--pple-43d.support"

    csv_bytes = (SAMPLE_DATA_DIR / "sample_emails.csv").read_bytes()
    c_recs = parse_csv_bytes(csv_bytes, "sample_emails.csv", "EVD-C1")
    assert len(c_recs) == 2
    assert c_recs[1].attachments[0].has_double_extension is True


def test_zip_ingestion_blocks_path_traversal():
    buf = io.BytesIO()
    legit_eml = (SAMPLE_DATA_DIR / "sample_legitimate_university.eml").read_bytes()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("safe/uni.eml", legit_eml)
        zf.writestr("../evil/escape.eml", legit_eml)
        zf.writestr("ignored.exe", b"NOT_REAL")
    recs, warns = parse_zip_bytes(buf.getvalue(), "bundle.zip", "EVD-Z1")
    assert len(recs) == 1
    assert any("unsafe archive path" in w.lower() for w in warns)
    assert any("unsupported archive member" in w.lower() for w in warns)


def test_unsupported_format_rejected():
    with pytest.raises(ValueError):
        parse_evidence_bytes(b"hello", "notes.docx", "EVD-BAD")


def test_header_spoofing_detection_phish_vs_legit():
    phish = parse_eml_bytes((SAMPLE_DATA_DIR / "sample_phishing_paypal.eml").read_bytes(), "phish.eml", "E1")
    p_findings, p_auth, p_hops = analyze_headers(phish)
    p_codes = {f.code for f in p_findings}
    assert p_auth["spf"]["status"] == "fail"
    assert p_auth["dkim"]["status"] == "fail"
    assert p_auth["dmarc"]["status"] == "fail"
    assert "REPLY_TO_MISMATCH" in p_codes
    assert "DISPLAY_NAME_BRAND_IMPERSONATION" in p_codes
    assert "SENDER_LOOKALIKE_DOMAIN" in p_codes
    assert "MALFORMED_MESSAGE_ID" in p_codes
    assert len(p_hops) == 2

    legit = parse_eml_bytes((SAMPLE_DATA_DIR / "sample_legitimate_university.eml").read_bytes(), "legit.eml", "E2")
    l_findings, l_auth, _ = analyze_headers(legit)
    assert l_auth["spf"]["status"] == "pass"
    assert l_auth["dkim"]["status"] == "pass"
    assert l_auth["dmarc"]["status"] == "pass"
    assert not any(f.severity == "HIGH" for f in l_findings)


def test_single_missing_header_not_classified_high_risk():
    minimal = parse_eml_bytes(
        b"From: colleague@example.org\r\nTo: analyst@example.org\r\nSubject: Lunch tomorrow\r\n\r\nHi, see you at 1pm.\r\n",
        "minimal.eml",
        "E-MIN",
    )
    res = analyze_email(minimal, predictor=None)
    assert res.risk_category == "LOW RISK"
    assert res.risk_score < 35.0


def test_url_extraction_and_content_analysis():
    phish = parse_eml_bytes((SAMPLE_DATA_DIR / "sample_phishing_paypal.eml").read_bytes(), "phish.eml", "E1")
    urls, u_findings, c_findings = analyze_urls_and_content(phish, enable_online_enrichment=False)
    u_codes = {f.code for f in u_findings}
    c_codes = {f.code for f in c_findings}

    assert any(u.is_ip_based for u in urls)
    assert any(u.is_shortener for u in urls)
    assert any(u.misleading_anchor for u in urls)
    assert any(u.hidden_link for u in urls)
    assert "URL_IP_BASED" in u_codes
    assert "URL_MISLEADING_ANCHOR" in u_codes
    assert "HTML_SUSPICIOUS_FORM" in c_codes
    assert "CONTENT_URGENCY_LANGUAGE" in c_codes
    assert "CONTENT_CREDENTIAL_HARVEST" in c_codes
    assert "HTML_PLAIN_MISMATCH" in c_codes


def test_attachment_forensics_magic_mismatch_and_macros():
    # In-memory synthetic PE header disguised as PDF (never saved to disk)
    fake_pdf = b"MZ\x90\x00\x03\x00\x00\x00" + b"A" * 64
    att = inspect_attachment_bytes("Invoice_2026.pdf", "application/pdf", fake_pdf)
    assert att.extension_mismatch is True
    assert att.detected_file_type == "pe_executable"
    assert att.risk_level == "HIGH"
    assert att.sha256 == compute_sha256_bytes(fake_pdf)

    double_att = inspect_attachment_bytes("Receipt.pdf.exe", "application/octet-stream", b"demo")
    assert double_att.has_double_extension is True
    assert double_att.is_dangerous_extension is True
    assert double_att.risk_level == "HIGH"

    bec = parse_eml_bytes((SAMPLE_DATA_DIR / "sample_bec_wire.eml").read_bytes(), "bec.eml", "E-BEC")
    bec_findings = build_attachment_findings(bec)
    assert any(f.code == "ATT_MACRO_OFFICE" for f in bec_findings)


def test_evidence_integrity_and_tamper_detection(tmp_path: Path):
    vault = EvidenceVault(
        session_id="TEST-VAULT-01",
        base_evidence_dir=tmp_path / "evidence",
        base_parsed_dir=tmp_path / "parsed",
    )
    raw = b"From: alice@example.org\r\nSubject: Test\r\n\r\nHello forensic vault."
    item = vault.ingest_bytes("test.eml", raw)
    assert item.sha256_initial == compute_sha256_bytes(raw)

    ok, verified = vault.verify_evidence_item(item.evidence_id, stage="TEST_OK")
    assert ok is True
    assert verified.integrity_status == "VERIFIED"

    audit_ok, _ = vault.verify_audit_chain()
    assert audit_ok is True

    # Simulate external file tampering
    stored = Path(item.stored_path)
    os.chmod(stored, stat.S_IWRITE | stat.S_IREAD)
    stored.write_bytes(raw + b" TAMPERED")

    ok2, tampered = vault.verify_evidence_item(item.evidence_id, stage="TEST_TAMPER")
    assert ok2 is False
    assert tampered.integrity_status == "TAMPERED"

    summary = vault.verify_all(stage="AFTER_TAMPER")
    assert summary["overall_status"] == "FAILED"
    assert item.evidence_id in summary["tampered_ids"]


def test_feature_extraction_ml_training_and_prediction(tmp_path: Path):
    ds_path = tmp_path / "synth.csv"
    generate_synthetic_demo_dataset(output_path=ds_path, n_per_class=25, seed=7)
    labeled, stats = load_labeled_dataset_bytes(ds_path.read_bytes(), ds_path.name)
    assert stats["usable_rows"] >= 40
    assert stats["phishing_count"] > 0 and stats["legitimate_count"] > 0

    model_file = tmp_path / "model.joblib"
    meta_file = tmp_path / "meta.json"
    meta = train_and_evaluate(
        labeled,
        algorithm_name="Logistic Regression",
        test_size=0.25,
        dataset_label="pytest_synthetic",
        is_synthetic=True,
        calibrate=True,
        save_model=True,
        model_path=model_file,
        meta_path=meta_file,
    )
    assert model_file.exists()
    assert meta_file.exists()
    assert 0.0 <= meta["metrics"]["f1_score"] <= 1.0

    predictor = PhishingMLPredictor(model_path=model_file)
    assert predictor.is_available is True

    phish = parse_eml_bytes((SAMPLE_DATA_DIR / "sample_phishing_paypal.eml").read_bytes(), "phish.eml", "E1")
    legit = parse_eml_bytes((SAMPLE_DATA_DIR / "sample_legitimate_university.eml").read_bytes(), "legit.eml", "E2")
    ranked = analyze_batch([legit, phish], predictor=predictor)

    assert ranked[0].email.sender_domain == "paypa1-secure-verify.xyz"
    assert ranked[0].risk_category == "HIGH RISK"
    assert ranked[0].ml_used_fallback is False
    assert ranked[0].ml_probability is not None
    assert ranked[-1].risk_category == "LOW RISK"
    assert set(ranked[0].features.keys()) == set(NUMERIC_FEATURE_NAMES)


def test_fallback_when_no_model(tmp_path: Path):
    predictor = PhishingMLPredictor(model_path=tmp_path / "does_not_exist.joblib")
    assert predictor.is_available is False
    phish = parse_eml_bytes((SAMPLE_DATA_DIR / "sample_phishing_paypal.eml").read_bytes(), "phish.eml", "E1")
    res = analyze_email(phish, predictor=predictor)
    assert res.ml_used_fallback is True
    assert res.ml_prediction == "RULE_FALLBACK"
    assert res.risk_category == "HIGH RISK"


def test_report_generation_pdf_csv_json(tmp_path: Path):
    vault = EvidenceVault(
        session_id="REP-TEST-01",
        base_evidence_dir=tmp_path / "evidence",
        base_parsed_dir=tmp_path / "parsed",
    )
    raw = (SAMPLE_DATA_DIR / "sample_phishing_paypal.eml").read_bytes()
    item = vault.ingest_bytes("sample_phishing_paypal.eml", raw)
    rec = parse_eml_bytes(raw, "sample_phishing_paypal.eml", item.evidence_id)
    results = analyze_batch([rec], predictor=None)
    integrity = vault.verify_all(stage="REPORT")

    pdf_bytes = generate_pdf_report(
        session_id=vault.session_id,
        results=results,
        manifest=vault.get_manifest_dict(),
        integrity_summary=integrity,
    )
    assert pdf_bytes.startswith(b"%PDF")
    assert len(pdf_bytes) > 1500

    csv_bytes = generate_csv_report(results)
    assert b"risk_score" in csv_bytes
    assert b"HIGH RISK" in csv_bytes

    json_bytes = generate_json_report(
        session_id=vault.session_id,
        results=results,
        manifest=vault.get_manifest_dict(),
        integrity_summary=integrity,
    )
    parsed = json.loads(json_bytes.decode("utf-8"))
    assert parsed["investigation_id"] == "REP-TEST-01"
    assert parsed["summary_counts"]["high_risk"] == 1
