"""Central configuration and path management with no hardcoded user paths."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
SAMPLE_DATA_DIR = DATA_DIR / "sample"
DATASETS_DIR = DATA_DIR / "datasets"
EVIDENCE_DIR = DATA_DIR / "evidence"
PARSED_DIR = DATA_DIR / "parsed"
MODELS_DIR = BASE_DIR / "models"
REPORTS_DIR = BASE_DIR / "reports"

DEFAULT_MODEL_PATH = MODELS_DIR / "phishing_classifier.joblib"
DEFAULT_MODEL_META_PATH = MODELS_DIR / "model_metadata.json"

SUPPORTED_UPLOAD_EXTENSIONS = (".eml", ".json", ".csv", ".zip")

# Safety limits for archive and attachment handling
MAX_ZIP_MEMBERS = 250
MAX_ZIP_UNCOMPRESSED_BYTES = 50 * 1024 * 1024  # 50 MB
MAX_ATTACHMENT_SCAN_BYTES = 10 * 1024 * 1024  # 10 MB

# Online enrichment guardrails (disabled by default; strictly offline by default)
DEFAULT_HTTP_TIMEOUT_SECONDS = 5
DEFAULT_ENRICHMENT_RATE_LIMIT_SECONDS = 1.0
MAX_ENRICHMENT_URLS_PER_EMAIL = 5

# Risk scoring thresholds (0-100)
RISK_LOW_MAX = 34
RISK_MEDIUM_MAX = 69

# Known URL shortener domains
URL_SHORTENERS = frozenset({
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "rebrand.ly", "rb.gy", "cutt.ly", "shorturl.at", "tiny.cc", "lnkd.in",
    "soo.gd", "s.id", "clck.ru", "v.gd", "trib.al", "bl.ink", "snip.ly",
    "shorte.st", "adf.ly", "bc.vc", "qr.ae", "urlz.fr",
})

# High-risk file extensions (never execute)
HIGH_RISK_EXTENSIONS = frozenset({
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse",
    ".wsf", ".wsh", ".hta", ".msi", ".msp", ".com", ".pif", ".cpl", ".jar",
    ".dll", ".sys", ".reg", ".lnk", ".iso", ".img", ".vhd", ".vhdx", ".apk",
    ".app", ".sh", ".py", ".rb", ".pl", ".chm", ".scf", ".url",
})

MACRO_OFFICE_EXTENSIONS = frozenset({
    ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm", ".xlam", ".ppam",
    ".xlsb",
})

ARCHIVE_EXTENSIONS = frozenset({
    ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz", ".cab",
})

FREE_EMAIL_PROVIDERS = frozenset({
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.in", "outlook.com",
    "hotmail.com", "live.com", "msn.com", "aol.com", "icloud.com", "me.com",
    "protonmail.com", "proton.me", "zoho.com", "yandex.com", "mail.com",
    "gmx.com", "rediffmail.com", "tutanota.com",
})

# Well-known brands commonly targeted in lookalike/display-name spoofing
PROTECTED_BRAND_DOMAINS = {
    "paypal": ("paypal.com",),
    "microsoft": ("microsoft.com", "office.com", "live.com", "outlook.com", "microsoftonline.com"),
    "google": ("google.com", "gmail.com", "youtube.com"),
    "apple": ("apple.com", "icloud.com"),
    "amazon": ("amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com"),
    "netflix": ("netflix.com",),
    "meta": ("facebook.com", "meta.com", "instagram.com", "whatsapp.com"),
    "facebook": ("facebook.com",),
    "linkedin": ("linkedin.com",),
    "dropbox": ("dropbox.com",),
    "docusign": ("docusign.com", "docusign.net"),
    "dhl": ("dhl.com",),
    "fedex": ("fedex.com",),
    "ups": ("ups.com",),
    "chase": ("chase.com",),
    "bankofamerica": ("bankofamerica.com",),
    "wellsfargo": ("wellsfargo.com",),
    "citibank": ("citi.com", "citibank.com"),
    "hdfcbank": ("hdfcbank.com",),
    "icicibank": ("icicibank.com",),
    "sbi": ("sbi.co.in", "onlinesbi.sbi"),
    "irs": ("irs.gov",),
    "github": ("github.com",),
    "adobe": ("adobe.com",),
}


def ensure_runtime_dirs() -> None:
    """Create required runtime directories if missing."""
    for path in (EVIDENCE_DIR, PARSED_DIR, MODELS_DIR, REPORTS_DIR, SAMPLE_DATA_DIR, DATASETS_DIR):
        path.mkdir(parents=True, exist_ok=True)
