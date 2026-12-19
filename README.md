# AI-Powered Email & Header Spoofing / Phishing Triage Analyzer

A modular, offline-first **Digital Forensics & Information Security** web application built with **Python, Scikit-learn, NLP (TF-IDF), Plotly, ReportLab, and Streamlit**. Designed for M.Sc. Digital Forensics academic projects, live demonstrations, and GitHub portfolios.

> **Disclaimer:** Risk scores assist forensic triage prioritization and do **not** constitute definitive proof of malicious intent without manual analyst corroboration.

---

## 1. Problem Statement & Research Objectives

Email remains the primary initial access vector for credential harvesting, business email compromise (BEC), and malware delivery. Manual header inspection is slow and error-prone during incident response.

**Objectives:**
1. Acquire `.eml`, `.json`, `.csv`, and `.zip` email evidence while preserving original files immutably via **SHA-256 hashing** and a **hash-chained audit trail**.
2. Detect multi-signal email header spoofing (SPF/DKIM/DMARC, From/Reply-To/Return-Path mismatches, display-name impersonation, routing anomalies, Message-ID syntax, loops).
3. Perform **offline-first** URL, HTML/plain-text, social-engineering, and safe attachment forensics (magic-byte mismatch, double extensions, macros, embedded URLs).
4. Combine deterministic forensic indicators with a **calibrated Scikit-learn ML + TF-IDF classifier** with explainable feature attributions and a transparent rule-based fallback.
5. Export court-ready triage documentation in **PDF, CSV, and JSON**.

---

## 2. Key Features

- **Immutable Evidence Vault**: Write-once storage, SHA-256 pre/post-analysis verification, tamper/missing-file detection, JSON manifest, and cryptographically hash-chained `chain_of_custody.jsonl`.
- **Header Spoofing Engine**: SPF/DKIM/DMARC parsing, From vs Reply-To & Return-Path alignment, brand display-name spoofing, lookalike/homograph domain detection, duplicate singleton headers, chronological `Received` hop tracing, timestamp-reversal & loop checks.
- **URL & Content Forensics**: Regex + BeautifulSoup extraction, IP-based URLs, shorteners, punycode/Unicode homographs, excessive subdomains, open redirects, misleading anchor text, hidden links, embedded password forms/scripts/iframes, urgency & credential cues, HTML vs plain-text mismatch. Optional opt-in `requests` HEAD redirect enrichment (OFF by default; rate-limited, cached, timeout-protected).
- **Safe Attachment Forensics**: SHA-256 hashing, magic-byte sniffing vs extension mismatch, double-extension & Unicode RTLO tricks, macro-enabled Office & executable flags, static embedded URL scan. **Zero execution, zero auto-extraction.**
- **ML Pipeline & Explainability**: Feature-engineered numeric signals + TF-IDF n-grams, selectable **Random Forest / Logistic Regression / Gradient Boosting**, sigmoid probability calibration, held-out evaluation (Accuracy, Precision, Recall, F1, ROC-AUC, Confusion Matrix), `joblib` persistence, and honest **rule-based fallback** when no model is loaded.
- **Forensic Reports**: Downloadable **PDF** (ReportLab), **CSV**, and **JSON** reports with evidence inventory, hashes, findings, ML assessment, and analyst recommendations.

---

## 3. System Architecture

```mermaid
flowchart TD
    A["Evidence Upload (.eml / .json / .csv / .zip)"] --> B["EvidenceVault (SHA-256, Read-Only Copy, Hash-Chained Audit Log)"]
    B --> C["Email Parser (RFC 5322, JSON, CSV, Safe ZIP)"]
    C --> D1["Header & Auth Analyzer (SPF/DKIM/DMARC, Hops)"]
    C --> D2["URL & Content Analyzer (Offline Heuristics + Optional HEAD)"]
    C --> D3["Attachment Forensics (SHA-256, Magic Bytes, Macros)"]
    D1 --> E["Feature Extractor (35 Numeric Signals + TF-IDF Text)"]
    D2 --> E
    D3 --> E
    E --> F["ML Classifier (RF / LR / GB + Calibration) or Rule Fallback"]
    D1 --> G["Risk Scorer & Prioritization (0-100, LOW/MEDIUM/HIGH)"]
    D2 --> G
    D3 --> G
    F --> G
    G --> H["Streamlit Forensic Dashboard (7 Pages)"]
    G --> I["Report Generator (PDF / CSV / JSON)"]
    B --> I
```

---

## 4. Technology Stack

- **UI & Visualization:** Streamlit, Plotly
- **Email & Content Parsing:** Python `email` stdlib, BeautifulSoup4, `tldextract` (offline mode), `zipfile`
- **Machine Learning & NLP:** Scikit-learn, Pandas, NumPy, Joblib
- **Networking (Optional Enrichment):** `requests` (disabled by default)
- **Reporting & Integrity:** ReportLab, `hashlib` (SHA-256)
- **Testing & CI:** Pytest, GitHub Actions

---

## 5. Repository Structure

```text
ai-email-phishing-forensics/
├── app.py                        # Main Streamlit entrypoint
├── requirements.txt              # Python dependencies
├── LICENSE                       # MIT License
├── .streamlit/config.toml        # Dark navy/charcoal/cyan theme
├── .github/workflows/ci.yml      # Automated pytest workflow
├── src/
│   ├── config.py                 # Relative paths, constants, thresholds
│   ├── models_schema.py          # Typed forensic dataclasses
│   ├── evidence_integrity.py     # Vault, SHA-256, manifest, hash-chained log
│   ├── email_parser.py           # .eml / .json / .csv / safe .zip parser
│   ├── header_analyzer.py        # Spoofing, auth & routing hop analyzer
│   ├── url_analyzer.py           # URL heuristics, HTML tricks & opt-in HEAD check
│   ├── attachment_analyzer.py    # Magic-byte, macro, double-ext & hash scanner
│   ├── feature_extractor.py      # 35 numeric features + NLP text builder
│   ├── dataset_manager.py        # Dataset import, dedup & synthetic demo generator
│   ├── ml_classifier.py          # Train/calibrate/eval/save/predict + fallback
│   ├── risk_scorer.py            # Rule + ML fusion, ranking & recommendations
│   ├── report_generator.py       # PDF, CSV & JSON forensic exports
│   └── ui/                       # Theme CSS, reusable cards & 7 dashboard pages
├── data/
│   ├── sample/                   # Clearly labeled synthetic demo evidence
│   └── datasets/README.md        # Open-source dataset sources & licenses
├── models/                       # Serialized model bundle & metadata
└── tests/test_forensics.py       # Automated pytest suite
```

---

## 6. Installation & Running (Windows)

```powershell
# 1. Clone the repository
git clone https://github.com/shreeja0304/ai-email-phishing-forensics.git
cd ai-email-phishing-forensics

# 2. Create and activate a virtual environment (Python 3.11+ recommended)
python -m venv .venv
.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the Streamlit dashboard
streamlit run app.py
```

Open the local URL printed by Streamlit (typically `http://localhost:8501`).

---

## 7. Dataset Acquisition & Model Training

Large public email corpora are **not bundled** in the repository. See [`data/datasets/README.md`](data/datasets/README.md) for source URLs and licenses:
- **Enron Email Corpus** (CMU) — legitimate baseline
- **Nazario Phishing Corpus** — phishing `.mbox`/`.eml`
- **Apache SpamAssassin Public Corpus** — spam/ham RFC 5322 emails
- **Digital Corpora** — digital forensics case email sets
- **CEAS 2008 / Kaggle Phishing Datasets** — labeled CSV/JSON datasets

**To train via the UI:**
1. Open the **Dataset & Model** page.
2. Upload your labeled `.csv`, `.json`, or `.eml` dataset (kept separate from investigation evidence), **or** click **Train on Synthetic Demo Dataset** for an offline test run.
3. Choose **Random Forest**, **Logistic Regression**, or **Gradient Boosting**, optionally enable **sigmoid calibration**, and click train.
4. Duplicates are removed via SHA-256 content hashing before stratified splitting to prevent data leakage.
5. Metrics from synthetic data are clearly watermarked and must **not** be reported as real-world benchmark accuracy.

---

## 8. Pushing to GitHub (`shreeja0304`)

Create a new empty repository named **`ai-email-phishing-forensics`** under https://github.com/shreeja0304 (preserving unrelated repositories like `Technoid2025` and `Technoid25`), then run:

```powershell
git init -b main
git add .
git commit -m "Initial commit: AI-Powered Email Forensics & Phishing Triage Analyzer"
git remote add origin https://github.com/shreeja0304/ai-email-phishing-forensics.git
git push -u origin main
```

---

## 9. Streamlit Community Cloud Deployment

1. Push the repository to `https://github.com/shreeja0304/ai-email-phishing-forensics`.
2. Visit [share.streamlit.io](https://share.streamlit.io/) and sign in with GitHub.
3. Click **New app**, choose:
   - **Repository:** `shreeja0304/ai-email-phishing-forensics`
   - **Branch:** `main`
   - **Main file path:** `app.py`
4. Click **Deploy!** (Streamlit reads `requirements.txt` and `.streamlit/config.toml` automatically).

---

## 10. Running Automated Tests

```powershell
pytest -v
```

Tests cover `.eml`/`.json`/`.csv`/`.zip` parsing, ZIP path-traversal blocking, spoofing detection, single-missing-header non-inflation, URL/HTML/content heuristics, attachment magic-byte mismatch & macro detection, SHA-256 integrity & tamper detection, ML training/prediction/fallback, and PDF/CSV/JSON report generation.

---

## 11. Live Demo Workflow (M.Sc. Practical / Viva)

1. **Start app:** `streamlit run app.py`
2. **Show Evidence Integrity concept:** Open **Dataset & Model** → click **Train on Synthetic Demo Dataset** to show live Scikit-learn training, confusion matrix, ROC-AUC, and feature importances (clearly note it is synthetic).
3. **Acquire Evidence:** Open **Evidence Upload** → click **Load Synthetic Demo Evidence** (or upload a sample `.eml` from `data/sample/`). Point out SHA-256 generation and read-only storage.
4. **Dashboard Overview:** Open **Dashboard** → walk through KPI cards, risk distribution charts, and SPF/DKIM/DMARC health.
5. **Deep Forensic Inspection:** Open **Email Investigation** → select the spoofed PayPal email → show Findings, Routing Hops, Raw Headers, URLs (`IP-based`, `misleading anchor`, `hidden link`), and Attachments.
6. **AI vs Rule Triage:** Open **AI Phishing Triage** → compare Rule Score vs ML Probability, show explainable feature contributions, and discuss why high score = triage priority (not definitive proof).
7. **Verify Integrity:** Open **Evidence Integrity** → click **Run Live Integrity Verification Now** → download manifest & hash-chained audit log.
8. **Export Reports:** Open **Reports** → download PDF, CSV, and JSON reports and open the PDF to display hashes, tables, and recommendations.

---

## 12. Screenshots

_Add screenshots after deployment:_
- Dashboard Overview (`docs/dashboard.png`)
- Email Investigation & Header Spoofing (`docs/investigation.png`)
- Evidence Integrity & Audit Trail (`docs/integrity.png`)
- Dataset & Model Evaluation (`docs/model.png`)

---

## 13. Limitations, Ethics & Future Scope

- **Limitations:** Synthetic demo data yields optimistic metrics and is solely for pipeline verification; offline analysis cannot inspect live DNS/SPF records, WHOIS domain age, or dynamic JS redirects; HTML-only/image-based phishing lures may evade lexical features.
- **Ethical Considerations:** Only investigate emails you are authorized to analyze. Never commit private mailboxes, credentials, or real case evidence (enforced by `.gitignore`). Optional online enrichment sends only HTTP HEAD requests and must be used responsibly.
- **Future Scope:** Live DNS/DMARC/WHOIS verification module, OCR extraction for image-based phishing, transformer-based NLP embeddings (e.g., DistilBERT), SHAP local explanations, and STIX/TAXII IOC export.

---

## 14. License

Released under the [MIT License](LICENSE). Third-party research datasets remain governed by their respective licenses.
