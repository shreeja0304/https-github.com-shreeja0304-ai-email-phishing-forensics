"""Custom dark digital-forensics cybersecurity CSS theme for Streamlit."""

FORENSIC_CSS = """
<style>
    /* Global layout & dark navy backdrop */
    .stApp {
        background: radial-gradient(circle at 12% 8%, #101d35 0%, #0b1220 48%, #080d17 100%);
        color: #e2e8f0;
    }
    section[data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0d1628 0%, #09101d 100%);
        border-right: 1px solid #1e2d45;
    }
    .block-container {
        padding-top: 1.4rem;
        padding-bottom: 2.5rem;
        max-width: 1400px;
    }

    /* Brand banner */
    .forensic-banner {
        background: linear-gradient(135deg, rgba(17, 27, 46, 0.96), rgba(12, 24, 42, 0.92));
        border: 1px solid #1e3a5f;
        border-left: 4px solid #22d3ee;
        border-radius: 12px;
        padding: 1.15rem 1.4rem;
        margin-bottom: 1.1rem;
        box-shadow: 0 8px 24px rgba(0, 0, 0, 0.28);
    }
    .forensic-banner h1 {
        margin: 0;
        font-size: 1.55rem;
        font-weight: 700;
        color: #f8fafc;
        letter-spacing: -0.01em;
    }
    .forensic-banner p {
        margin: 0.3rem 0 0 0;
        font-size: 0.88rem;
        color: #94a3b8;
    }

    /* KPI metric cards */
    .kpi-card {
        background: linear-gradient(160deg, #111b2e 0%, #0f172a 100%);
        border: 1px solid #1e2f4a;
        border-radius: 10px;
        padding: 0.9rem 1rem;
        margin-bottom: 0.6rem;
        box-shadow: 0 4px 14px rgba(0, 0, 0, 0.22);
    }
    .kpi-label {
        font-size: 0.72rem;
        text-transform: uppercase;
        letter-spacing: 0.06em;
        color: #94a3b8;
        margin-bottom: 0.25rem;
    }
    .kpi-value {
        font-size: 1.65rem;
        font-weight: 700;
        line-height: 1.1;
        color: #f1f5f9;
    }
    .kpi-sub {
        font-size: 0.72rem;
        color: #64748b;
        margin-top: 0.25rem;
    }
    .kpi-cyan { border-top: 3px solid #22d3ee; }
    .kpi-red { border-top: 3px solid #ef4444; }
    .kpi-amber { border-top: 3px solid #f59e0b; }
    .kpi-green { border-top: 3px solid #10b981; }

    /* Risk badges */
    .badge {
        display: inline-block;
        padding: 0.18rem 0.55rem;
        border-radius: 999px;
        font-size: 0.72rem;
        font-weight: 700;
        letter-spacing: 0.04em;
        text-transform: uppercase;
    }
    .badge-high {
        background: rgba(239, 68, 68, 0.16);
        color: #fca5a5;
        border: 1px solid rgba(239, 68, 68, 0.45);
    }
    .badge-medium {
        background: rgba(245, 158, 11, 0.16);
        color: #fcd34d;
        border: 1px solid rgba(245, 158, 11, 0.45);
    }
    .badge-low {
        background: rgba(16, 185, 129, 0.15);
        color: #6ee7b7;
        border: 1px solid rgba(16, 185, 129, 0.4);
    }
    .badge-info {
        background: rgba(34, 211, 238, 0.12);
        color: #67e8f9;
        border: 1px solid rgba(34, 211, 238, 0.35);
    }

    /* Finding cards */
    .finding-card {
        background: #0f182a;
        border: 1px solid #1e2f4a;
        border-left: 3px solid #22d3ee;
        border-radius: 8px;
        padding: 0.72rem 0.9rem;
        margin-bottom: 0.55rem;
    }
    .finding-high { border-left-color: #ef4444; }
    .finding-medium { border-left-color: #f59e0b; }
    .finding-low { border-left-color: #10b981; }
    .finding-title {
        font-weight: 600;
        font-size: 0.9rem;
        color: #f1f5f9;
        margin-bottom: 0.2rem;
    }
    .finding-desc {
        font-size: 0.82rem;
        color: #cbd5e1;
        margin-bottom: 0.25rem;
    }
    .finding-ev {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.74rem;
        color: #7dd3fc;
        background: rgba(15, 23, 42, 0.8);
        padding: 0.25rem 0.45rem;
        border-radius: 4px;
        word-break: break-all;
    }

    /* Integrity bar */
    .integrity-ok {
        background: rgba(16, 185, 129, 0.1);
        border: 1px solid rgba(16, 185, 129, 0.4);
        border-radius: 8px;
        padding: 0.65rem 0.95rem;
        color: #a7f3d0;
        font-size: 0.85rem;
        margin-bottom: 0.9rem;
    }
    .integrity-fail {
        background: rgba(239, 68, 68, 0.14);
        border: 1px solid rgba(239, 68, 68, 0.55);
        border-radius: 8px;
        padding: 0.65rem 0.95rem;
        color: #fecaca;
        font-size: 0.85rem;
        margin-bottom: 0.9rem;
    }
    .integrity-idle {
        background: rgba(34, 211, 238, 0.08);
        border: 1px solid rgba(34, 211, 238, 0.28);
        border-radius: 8px;
        padding: 0.65rem 0.95rem;
        color: #bae6fd;
        font-size: 0.85rem;
        margin-bottom: 0.9rem;
    }

    /* Improve table & tab readability */
    .stTabs [data-baseweb="tab-list"] {
        gap: 0.4rem;
    }
    .stTabs [data-baseweb="tab"] {
        background: #111b2e;
        border: 1px solid #1e2f4a;
        border-radius: 8px 8px 0 0;
        padding: 0.4rem 0.9rem;
        color: #cbd5e1;
    }
    .stTabs [aria-selected="true"] {
        background: #162640;
        border-bottom: 2px solid #22d3ee;
        color: #22d3ee;
    }
    .mono-box {
        font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
        font-size: 0.78rem;
        background: #0a101d;
        border: 1px solid #1e2f4a;
        border-radius: 8px;
        padding: 0.75rem;
        color: #cbd5e1;
        overflow-x: auto;
        white-space: pre-wrap;
        word-break: break-word;
    }
</style>
"""
