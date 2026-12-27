"""
Container Security Platform — Streamlit Dashboard
"""

from __future__ import annotations

import datetime
import html
import json
import os
import sys
from typing import Any

import pandas as pd
import plotly.express as px
import streamlit as st

# Ensure project root is on sys.path when launched via `streamlit run dashboard/app.py`
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from dashboard.api_client import APIClient

# ─────────────────────────────────────────────
# Page config (must be first Streamlit call)
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="Container Security Platform",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────
# Theme palettes & CSS generator
# ─────────────────────────────────────────────
THEMES: dict[str, dict[str, str]] = {
    "Light": {
        "scheme": "light",
        "bg": "#f8fafc",
        "surface": "#ffffff",
        "surface_alt": "#f1f5f9",
        "border": "#e2e8f0",
        "border_strong": "#cbd5e1",
        "text": "#0f172a",
        "text_muted": "#64748b",
        "text_body": "#334155",
        "primary": "#2563eb",
        "primary_hover": "#1d4ed8",
        "danger_text": "#b91c1c",
        "grid": "#e2e8f0",
        "online_bg": "#f0fdf4",
        "online_fg": "#166534",
        "online_border": "#bbf7d0",
        "offline_bg": "#fef2f2",
        "offline_fg": "#991b1b",
        "offline_border": "#fecaca",
        "code_bg": "#f1f5f9",
    },
    "Dark": {
        "scheme": "dark",
        "bg": "#0b1120",
        "surface": "#111827",
        "surface_alt": "#1e293b",
        "border": "#1f2937",
        "border_strong": "#334155",
        "text": "#f1f5f9",
        "text_muted": "#94a3b8",
        "text_body": "#cbd5e1",
        "primary": "#3b82f6",
        "primary_hover": "#60a5fa",
        "danger_text": "#f87171",
        "grid": "#1f2937",
        "online_bg": "rgba(22, 163, 74, 0.16)",
        "online_fg": "#86efac",
        "online_border": "rgba(34, 197, 94, 0.35)",
        "offline_bg": "rgba(220, 38, 38, 0.16)",
        "offline_fg": "#fca5a5",
        "offline_border": "rgba(248, 113, 113, 0.35)",
        "code_bg": "#0f172a",
    },
}


def apply_theme(mode: str) -> dict[str, str]:
    t = THEMES.get(mode, THEMES["Light"])
    st.markdown(
        f"""
        <style>
        :root {{
            color-scheme: {t["scheme"]};
            --primary-color: {t["primary"]};
            --background-color: {t["bg"]};
            --secondary-background-color: {t["surface"]};
            --text-color: {t["text"]};
        }}

        /* App background & header */
        .stApp, [data-testid="stAppViewContainer"], [data-testid="stMain"] {{
            background-color: {t["bg"]};
            color: {t["text"]};
        }}
        [data-testid="stHeader"] {{
            background-color: {t["bg"]};
        }}

        /* Typography & page spacing */
        html, body, [class*="css"] {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
        }}
        .block-container {{
            padding-top: 2rem;
            padding-bottom: 3rem;
            max-width: 1280px;
        }}
        p, span, label, li, [data-testid="stMarkdownContainer"] {{
            color: {t["text_body"]};
        }}
        h1, h2, h3, h4, strong {{
            color: {t["text"]};
        }}
        [data-testid="stCaptionContainer"], .stCaption {{
            color: {t["text_muted"]} !important;
        }}

        /* Sidebar polish */
        section[data-testid="stSidebar"] {{
            background-color: {t["surface"]};
            border-right: 1px solid {t["border"]};
        }}
        section[data-testid="stSidebar"] .block-container {{
            padding-top: 1.5rem;
        }}
        .brand-title {{
            font-size: 1.05rem;
            font-weight: 700;
            color: {t["text"]};
            letter-spacing: -0.01em;
            margin: 0;
        }}
        .brand-sub {{
            font-size: 0.78rem;
            color: {t["text_muted"]};
            margin: 0.15rem 0 0 0;
        }}
        .status-row {{
            display: inline-flex;
            align-items: center;
            gap: 0.45rem;
            font-size: 0.8rem;
            font-weight: 500;
            padding: 0.25rem 0.6rem;
            border-radius: 999px;
            margin-top: 0.75rem;
        }}
        .status-online {{
            background: {t["online_bg"]};
            color: {t["online_fg"]};
            border: 1px solid {t["online_border"]};
        }}
        .status-offline {{
            background: {t["offline_bg"]};
            color: {t["offline_fg"]};
            border: 1px solid {t["offline_border"]};
        }}
        .status-dot {{
            width: 7px;
            height: 7px;
            border-radius: 50%;
            display: inline-block;
        }}

        /* Page header */
        .page-title {{
            font-size: 1.65rem;
            font-weight: 700;
            color: {t["text"]};
            letter-spacing: -0.02em;
            margin: 0 0 0.2rem 0;
        }}
        .page-subtitle {{
            font-size: 0.92rem;
            color: {t["text_muted"]};
            margin: 0 0 1.25rem 0;
        }}

        /* Metric cards */
        .kpi-card {{
            background: {t["surface"]};
            border: 1px solid {t["border"]};
            border-radius: 10px;
            padding: 1rem 1.15rem;
            height: 100%;
        }}
        .kpi-label {{
            font-size: 0.78rem;
            font-weight: 600;
            color: {t["text_muted"]};
            text-transform: uppercase;
            letter-spacing: 0.04em;
            margin-bottom: 0.35rem;
        }}
        .kpi-value {{
            font-size: 1.85rem;
            font-weight: 700;
            color: {t["text"]};
            line-height: 1.15;
        }}
        .kpi-note {{
            font-size: 0.78rem;
            color: {t["text_muted"]};
            margin-top: 0.35rem;
        }}
        .kpi-danger {{
            color: {t["danger_text"]};
        }}

        /* Soft panel cards */
        .section-heading {{
            font-size: 0.98rem;
            font-weight: 600;
            color: {t["text"]};
            margin: 0 0 0.25rem 0;
        }}
        .section-caption {{
            font-size: 0.82rem;
            color: {t["text_muted"]};
            margin: 0 0 0.85rem 0;
        }}

        /* Style native bordered containers as crisp cards */
        div[data-testid="stVerticalBlockBorderWrapper"] {{
            background: {t["surface"]};
            border-color: {t["border"]};
            border-radius: 10px;
        }}

        /* Soft tinted badges */
        .pill {{
            display: inline-block;
            padding: 2px 9px;
            border-radius: 999px;
            font-size: 0.73rem;
            font-weight: 600;
            letter-spacing: 0.02em;
            line-height: 1.45;
        }}

        /* Empty state box */
        .empty-state {{
            background: {t["surface"]};
            border: 1px dashed {t["border_strong"]};
            border-radius: 10px;
            padding: 2rem 1.5rem;
            text-align: center;
            color: {t["text_muted"]};
            margin: 0.5rem 0 1rem 0;
        }}
        .empty-state strong {{
            color: {t["text"]};
            display: block;
            font-size: 0.98rem;
            margin-bottom: 0.3rem;
        }}

        /* Expanders, code blocks, and tabs */
        div[data-testid="stExpander"] {{
            background: {t["surface"]};
            border: 1px solid {t["border"]};
            border-radius: 8px;
            margin-bottom: 0.5rem;
        }}
        div[data-testid="stExpander"] details summary,
        div[data-testid="stExpander"] details summary p {{
            font-weight: 500;
            color: {t["text"]};
        }}
        code, pre, [data-testid="stCodeBlock"] pre {{
            background-color: {t["code_bg"]} !important;
            color: {t["text"]} !important;
        }}
        button[data-baseweb="tab"] {{
            font-size: 0.88rem;
            font-weight: 500;
            color: {t["text_muted"]};
        }}
        button[data-baseweb="tab"][aria-selected="true"] {{
            color: {t["text"]};
        }}

        /* Inputs, selects & secondary buttons */
        [data-baseweb="input"] > div,
        [data-baseweb="select"] > div,
        [data-baseweb="base-input"] {{
            background-color: {t["surface"]} !important;
            color: {t["text"]} !important;
            border-color: {t["border_strong"]} !important;
        }}
        input {{
            color: {t["text"]} !important;
        }}
        button[kind="secondary"] {{
            background-color: {t["surface"]} !important;
            color: {t["text"]} !important;
            border: 1px solid {t["border_strong"]} !important;
        }}
        button[kind="secondary"]:hover {{
            background-color: {t["surface_alt"]} !important;
            border-color: {t["primary"]} !important;
        }}
        button[kind="primary"] {{
            background-color: {t["primary"]} !important;
            border-color: {t["primary"]} !important;
            color: #ffffff !important;
        }}
        button[kind="primary"] p, button[kind="primary"] span {{
            color: #ffffff !important;
        }}
        button[kind="primary"]:hover {{
            background-color: {t["primary_hover"]} !important;
        }}

        /* Sidebar radio look like crisp nav links */
        div[role="radiogroup"] label {{
            padding: 0.38rem 0.6rem;
            border-radius: 6px;
            margin-bottom: 0.1rem;
        }}
        div[role="radiogroup"] label:hover {{
            background-color: {t["surface_alt"]};
        }}
        div[role="radiogroup"] label p {{
            color: {t["text_body"]};
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )
    return t

# ─────────────────────────────────────────────
# Singleton API client & cached fetchers
# ─────────────────────────────────────────────


@st.cache_resource
def get_client() -> APIClient:
    return APIClient()


client = get_client()


@st.cache_data(ttl=30)
def fetch_scans() -> list[dict]:
    return client.get_scans()


@st.cache_data(ttl=30)
def fetch_findings(
    scan_id: str | None = None,
    severity: str | None = None,
    rule_id: str | None = None,
) -> list[dict]:
    return client.get_findings(scan_id=scan_id, severity=severity, rule_id=rule_id)


@st.cache_data(ttl=30)
def fetch_vulnerabilities(
    scan_id: str | None = None,
    severity: str | None = None,
) -> list[dict]:
    return client.get_vulnerabilities(scan_id=scan_id, severity=severity)


@st.cache_data(ttl=30)
def fetch_risk_summary(scan_id: str | None = None) -> dict:
    return client.get_risk_summary(scan_id=scan_id)


@st.cache_data(ttl=30)
def fetch_risk_assessments(scan_id: str | None = None) -> list[dict]:
    return client.get_risk_assessments(scan_id=scan_id)


@st.cache_data(ttl=30)
def fetch_report(scan_id: str, save: bool = False) -> dict:
    return client.get_report(scan_id, save=save)


# ─────────────────────────────────────────────
# Formatting & UI helpers
# ─────────────────────────────────────────────
SEVERITY_COLORS = {
    "CRITICAL": "#b91c1c",
    "HIGH": "#c2410c",
    "MEDIUM": "#a16207",
    "LOW": "#1d4ed8",
    "INFO": "#475569",
    "UNKNOWN": "#64748b",
}

SEVERITY_PILL_STYLES_LIGHT = {
    "CRITICAL": ("#fef2f2", "#991b1b", "#fecaca"),
    "HIGH": ("#fff7ed", "#9a3412", "#fed7aa"),
    "MEDIUM": ("#fefce8", "#854d0e", "#fef08a"),
    "LOW": ("#eff6ff", "#1e40af", "#bfdbfe"),
    "INFO": ("#f1f5f9", "#334155", "#cbd5e1"),
    "UNKNOWN": ("#f1f5f9", "#475569", "#cbd5e1"),
}

SEVERITY_PILL_STYLES_DARK = {
    "CRITICAL": ("rgba(220,38,38,0.18)", "#fca5a5", "rgba(248,113,113,0.35)"),
    "HIGH": ("rgba(234,88,12,0.18)", "#fdba74", "rgba(251,146,60,0.35)"),
    "MEDIUM": ("rgba(202,138,4,0.18)", "#fde047", "rgba(250,204,21,0.35)"),
    "LOW": ("rgba(37,99,235,0.20)", "#93c5fd", "rgba(96,165,250,0.35)"),
    "INFO": ("rgba(100,116,139,0.22)", "#cbd5e1", "rgba(148,163,184,0.35)"),
    "UNKNOWN": ("rgba(100,116,139,0.22)", "#cbd5e1", "rgba(148,163,184,0.35)"),
}

STATUS_PILL_STYLES = {
    "completed": ("#f0fdf4", "#166534", "#bbf7d0"),
    "running": ("#eff6ff", "#1e40af", "#bfdbfe"),
    "failed": ("#fef2f2", "#991b1b", "#fecaca"),
    "pending": ("#fefce8", "#854d0e", "#fef08a"),
}

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO", "UNKNOWN"]
ACTIVE_THEME: dict[str, str] = THEMES["Light"]
ACTIVE_MODE: str = "Light"


def render_pill(label: str, styles: dict[str, tuple[str, str, str]], upper: bool = False) -> str:
    key = label.upper() if upper else label.lower()
    bg, fg, border = styles.get(key, ("#f1f5f9", "#334155", "#cbd5e1"))
    safe_label = html.escape(label.title() if not upper else label.title())
    return (
        f'<span class="pill" style="background:{bg};color:{fg};border:1px solid {border};">'
        f"{safe_label}</span>"
    )


def severity_pill(severity: str) -> str:
    palette = SEVERITY_PILL_STYLES_DARK if ACTIVE_MODE == "Dark" else SEVERITY_PILL_STYLES_LIGHT
    return render_pill(str(severity or "UNKNOWN").upper(), palette, upper=True)


def status_pill(status: str) -> str:
    return render_pill(str(status or "unknown").lower(), STATUS_PILL_STYLES, upper=False)


def short_id(value: Any, length: int = 8) -> str:
    text = str(value or "")
    return text[:length] if len(text) > length else (text or "—")


def format_timestamp(value: Any) -> str:
    if not value:
        return "—"
    text = str(value)
    try:
        dt = datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))
        return dt.strftime("%b %d, %Y · %H:%M")
    except ValueError:
        return text[:16].replace("T", " ")


def render_page_header(title: str, subtitle: str) -> None:
    st.markdown(f'<h1 class="page-title">{html.escape(title)}</h1>', unsafe_allow_html=True)
    st.markdown(f'<p class="page-subtitle">{html.escape(subtitle)}</p>', unsafe_allow_html=True)


def render_kpi(label: str, value: Any, note: str = "", danger: bool = False) -> None:
    value_cls = "kpi-value kpi-danger" if danger else "kpi-value"
    note_html = f'<div class="kpi-note">{html.escape(note)}</div>' if note else ""
    st.markdown(
        f"""
        <div class="kpi-card">
            <div class="kpi-label">{html.escape(label)}</div>
            <div class="{value_cls}">{html.escape(str(value))}</div>
            {note_html}
        </div>
        """,
        unsafe_allow_html=True,
    )


def render_empty(title: str, body: str) -> None:
    st.markdown(
        f"""
        <div class="empty-state">
            <strong>{html.escape(title)}</strong>
            <span>{html.escape(body)}</span>
        </div>
        """,
        unsafe_allow_html=True,
    )


def scan_label_map(scans: list[dict]) -> dict[str, str]:
    labels: dict[str, str] = {"All": "All scans"}
    for s in scans:
        sid = str(s.get("id", ""))
        if not sid:
            continue
        stype = str(s.get("scan_type") or s.get("type") or "scan").capitalize()
        status = str(s.get("status") or "").capitalize()
        when = format_timestamp(s.get("started_at"))
        labels[sid] = f"{stype} · {short_id(sid)} · {status} ({when})"
    return labels


def clean_plotly_layout(fig: Any, height: int = 320) -> Any:
    fig.update_layout(
        height=height,
        margin=dict(l=12, r=12, t=20, b=12),
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font=dict(
            family="-apple-system, BlinkMacSystemFont, Segoe UI, Inter, sans-serif",
            color=ACTIVE_THEME["text_body"],
        ),
    )
    fig.update_xaxes(showgrid=True, gridcolor=ACTIVE_THEME["grid"], zeroline=False)
    fig.update_yaxes(showgrid=False, zeroline=False)
    return fig


def color_severity_cell(val: Any) -> str:
    key = str(val).upper()
    if ACTIVE_MODE == "Dark":
        dark_colors = {
            "CRITICAL": "#f87171",
            "HIGH": "#fb923c",
            "MEDIUM": "#facc15",
            "LOW": "#60a5fa",
            "INFO": "#cbd5e1",
            "UNKNOWN": "#94a3b8",
        }
        color = dark_colors.get(key, "#cbd5e1")
    else:
        color = SEVERITY_COLORS.get(key, "#475569")
    return f"color: {color}; font-weight: 600;"


def trigger_scan(kind: str, alive: bool, namespace: str = "default", include_vulns: bool = True) -> None:
    if not alive:
        st.error("Backend API is offline. Start the server on port 8000 and try again.")
        return
    with st.spinner(f"Starting {kind} scan..."):
        if kind == "Docker":
            result = client.start_docker_scan(include_vulnerabilities=include_vulns)
        else:
            result = client.start_kubernetes_scan(namespace=namespace.strip() or "default")
    if result and result.get("scan_id"):
        st.cache_data.clear()
        st.success(f"{kind} scan queued ({short_id(result['scan_id'])}). Refresh in a few seconds for results.")
    else:
        detail = f" Details: {client.last_error}" if client.last_error else ""
        st.error(f"Could not start {kind} scan.{detail}")


# ─────────────────────────────────────────────
# Sidebar navigation
# ─────────────────────────────────────────────
NAV_PAGES = ["Overview", "Scans", "Findings", "Vulnerabilities", "Risk Analysis", "Reports"]

with st.sidebar:
    st.markdown(
        """
        <p class="brand-title">Container Security</p>
        <p class="brand-sub">Assessment Platform</p>
        """,
        unsafe_allow_html=True,
    )

    alive = client.is_backend_alive()
    if alive:
        st.markdown(
            '<div class="status-row status-online">'
            '<span class="status-dot" style="background:#16a34a;"></span>API Connected</div>',
            unsafe_allow_html=True,
        )
    else:
        st.markdown(
            '<div class="status-row status-offline">'
            '<span class="status-dot" style="background:#dc2626;"></span>API Offline</div>',
            unsafe_allow_html=True,
        )

    st.markdown("<div style='height:1rem;'></div>", unsafe_allow_html=True)

    page = st.radio("Navigation", NAV_PAGES, label_visibility="collapsed")

    st.markdown("<div style='height:1.25rem;'></div>", unsafe_allow_html=True)
    if "theme_mode" not in st.session_state:
        st.session_state["theme_mode"] = "Light"

    selected_mode = st.segmented_control(
        "Appearance",
        ["Light", "Dark"],
        default=st.session_state["theme_mode"],
        key="appearance_toggle",
        width="stretch",
    )
    if selected_mode in THEMES:
        st.session_state["theme_mode"] = selected_mode

    ACTIVE_MODE = st.session_state["theme_mode"]
    ACTIVE_THEME = apply_theme(ACTIVE_MODE)

    st.markdown("<div style='height:0.5rem;'></div>", unsafe_allow_html=True)
    if st.button("Refresh data", width="stretch"):
        st.cache_data.clear()
        st.rerun()

    st.caption(f"Updated {datetime.datetime.now().strftime('%H:%M:%S')}")

# Subtle top banner if backend is unreachable
if not alive:
    st.warning(
        "Backend API is not reachable at http://localhost:8000. "
        "Start it with `uvicorn backend.main:app --port 8000` and click Refresh data."
    )


# ═════════════════════════════════════════════
# PAGE: Overview
# ═════════════════════════════════════════════
if page == "Overview":
    head_col, act1, act2 = st.columns([3.5, 1, 1.15])
    with head_col:
        render_page_header(
            "Security Overview",
            "Posture summary across Docker containers and Kubernetes resources.",
        )
    with act1:
        st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)
        if st.button("Scan Docker", type="primary", width="stretch"):
            trigger_scan("Docker", alive)
    with act2:
        st.markdown("<div style='height:0.65rem;'></div>", unsafe_allow_html=True)
        if st.button("Scan Kubernetes", width="stretch"):
            trigger_scan("Kubernetes", alive)

    scans = fetch_scans()
    findings = fetch_findings()
    vulnerabilities = fetch_vulnerabilities()
    risk_assessments = fetch_risk_assessments()

    completed_scans = sum(1 for s in scans if str(s.get("status", "")).lower() == "completed")
    critical_findings = sum(1 for f in findings if str(f.get("severity", "")).upper() == "CRITICAL")
    critical_vulns = sum(1 for v in vulnerabilities if str(v.get("severity", "")).upper() == "CRITICAL")
    kev_count = sum(1 for v in vulnerabilities if v.get("is_kev") or v.get("exploited_in_wild"))

    c1, c2, c3, c4 = st.columns(4)
    with c1:
        render_kpi("Scans", len(scans), f"{completed_scans} completed")
    with c2:
        render_kpi("Misconfigurations", len(findings), f"{critical_findings} critical")
    with c3:
        render_kpi("Vulnerabilities", len(vulnerabilities), f"{kev_count} actively exploited (KEV)")
    with c4:
        total_critical = critical_findings + critical_vulns
        render_kpi(
            "Critical Issues",
            total_critical,
            "Needs immediate action" if total_critical else "None detected",
            danger=total_critical > 0,
        )

    st.markdown("<div style='height:1rem;'></div>", unsafe_allow_html=True)

    left, right = st.columns(2)
    with left:
        with st.container(border=True):
            st.markdown(
                '<p class="section-heading">Findings by severity</p>'
                '<p class="section-caption">Distribution of detected configuration issues</p>',
                unsafe_allow_html=True,
            )
            sev_counts: dict[str, int] = {}
            for f in findings:
                sev = str(f.get("severity", "UNKNOWN")).upper()
                sev_counts[sev] = sev_counts.get(sev, 0) + 1

            if sev_counts:
                ordered = [s for s in SEVERITY_ORDER if s in sev_counts]
                pie_df = pd.DataFrame(
                    {"Severity": ordered, "Count": [sev_counts[s] for s in ordered]}
                )
                fig = px.pie(
                    pie_df,
                    names="Severity",
                    values="Count",
                    color="Severity",
                    color_discrete_map=SEVERITY_COLORS,
                    hole=0.58,
                )
                fig.update_traces(textinfo="label+value", textposition="outside")
                fig.update_layout(showlegend=False)
                st.plotly_chart(clean_plotly_layout(fig, height=300), width="stretch")
            else:
                render_empty("No findings yet", "Run a Docker or Kubernetes scan to see severity breakdown.")

    with right:
        with st.container(border=True):
            st.markdown(
                '<p class="section-heading">Highest-risk items</p>'
                '<p class="section-caption">Top 10 scored resources and findings</p>',
                unsafe_allow_html=True,
            )
            if risk_assessments:
                df_risk = pd.DataFrame(risk_assessments)
                if "risk_score" in df_risk.columns and "resource_name" in df_risk.columns:
                    top10 = df_risk.nlargest(10, "risk_score").copy()
                    top10["label"] = top10.apply(
                        lambda r: f"{r.get('resource_name') or 'unknown'} ({(r.get('details') or {}).get('rule_id', '')})"
                        if isinstance(r.get("details"), dict) and (r.get("details") or {}).get("rule_id")
                        else str(r.get("resource_name") or "unknown"),
                        axis=1,
                    )
                    fig_bar = px.bar(
                        top10,
                        x="risk_score",
                        y="label",
                        orientation="h",
                        color="risk_level" if "risk_level" in top10.columns else None,
                        color_discrete_map=SEVERITY_COLORS,
                        labels={"label": "", "risk_score": "Risk score (0–100)", "risk_level": "Level"},
                    )
                    fig_bar.update_layout(yaxis=dict(autorange="reversed"), legend_title_text="")
                    st.plotly_chart(clean_plotly_layout(fig_bar, height=300), width="stretch")
                else:
                    render_empty("No scored items", "Run a scan to calculate risk scores.")
            else:
                render_empty("No risk scores yet", "Risk prioritization runs automatically with every scan.")

    # Recent scans table
    st.markdown(
        '<p class="section-heading" style="margin-top:0.5rem;">Recent scans</p>',
        unsafe_allow_html=True,
    )
    if scans:
        recent_rows = [
            {
                "Scan ID": short_id(s.get("id")),
                "Type": str(s.get("scan_type") or s.get("type") or "—").capitalize(),
                "Status": str(s.get("status") or "—").capitalize(),
                "Resources": s.get("total_containers", 0),
                "Findings": s.get("total_findings", 0),
                "CVEs": s.get("total_vulnerabilities", 0),
                "Started": format_timestamp(s.get("started_at")),
                "Completed": format_timestamp(s.get("completed_at")),
            }
            for s in scans[:10]
        ]
        st.dataframe(pd.DataFrame(recent_rows), width="stretch", hide_index=True)
    else:
        render_empty(
            "No scans recorded yet",
            "Use Scan Docker or Scan Kubernetes above to start your first assessment.",
        )


# ═════════════════════════════════════════════
# PAGE: Scans
# ═════════════════════════════════════════════
elif page == "Scans":
    render_page_header(
        "Scans",
        "Run new assessments and review previous scan history.",
    )

    col_d, col_k = st.columns(2)
    with col_d:
        with st.container(border=True):
            st.markdown('<p class="section-heading">Docker assessment</p>', unsafe_allow_html=True)
            st.markdown(
                '<p class="section-caption">Inspects local containers, images, mounts, capabilities, and optional CVEs.</p>',
                unsafe_allow_html=True,
            )
            include_vulns = st.checkbox("Include package CVE scan (NVD / OSV / KEV)", value=True)
            if st.button("Start Docker scan", type="primary", width="stretch"):
                trigger_scan("Docker", alive, include_vulns=include_vulns)

    with col_k:
        with st.container(border=True):
            st.markdown('<p class="section-heading">Kubernetes assessment</p>', unsafe_allow_html=True)
            st.markdown(
                '<p class="section-caption">Inspects pods, deployments, services, RBAC policies, and network policies.</p>',
                unsafe_allow_html=True,
            )
            k8s_ns = st.text_input("Namespace", value="default", placeholder="default")
            if st.button("Start Kubernetes scan", width="stretch"):
                trigger_scan("Kubernetes", alive, namespace=k8s_ns)

    st.markdown("<div style='height:1rem;'></div>", unsafe_allow_html=True)
    st.markdown('<p class="section-heading">Scan history</p>', unsafe_allow_html=True)

    scans = fetch_scans()
    if not scans:
        render_empty("No scans yet", "Start a Docker or Kubernetes scan above.")
    else:
        rows = [
            {
                "ID": short_id(s.get("id")),
                "Type": str(s.get("scan_type") or s.get("type") or "—").capitalize(),
                "Status": str(s.get("status") or "—").capitalize(),
                "Resources": s.get("total_containers", 0),
                "Findings": s.get("total_findings", 0),
                "CVEs": s.get("total_vulnerabilities", 0),
                "Started": format_timestamp(s.get("started_at")),
                "Completed": format_timestamp(s.get("completed_at")),
            }
            for s in scans
        ]
        st.dataframe(pd.DataFrame(rows), width="stretch", hide_index=True)

        labels = scan_label_map(scans)
        options = [str(s.get("id")) for s in scans if s.get("id")]
        selected = st.selectbox(
            "Inspect scan details",
            options,
            format_func=lambda sid: labels.get(sid, sid),
        )
        if selected:
            detail = client.get_scan(selected)
            if detail:
                d1, d2, d3, d4 = st.columns(4)
                with d1:
                    render_kpi("Status", str(detail.get("status", "—")).capitalize())
                with d2:
                    render_kpi("Resources", detail.get("total_containers", 0))
                with d3:
                    render_kpi("Findings", detail.get("total_findings", 0))
                with d4:
                    render_kpi("Vulnerabilities", detail.get("total_vulnerabilities", 0))

                st.markdown("<div style='height:0.5rem;'></div>", unsafe_allow_html=True)
                summary = detail.get("summary") or {}
                if summary.get("error"):
                    st.error(f"Scan error: {summary['error']}")
                with st.expander("View raw JSON", expanded=False):
                    st.json(detail)


# ═════════════════════════════════════════════
# PAGE: Findings
# ═════════════════════════════════════════════
elif page == "Findings":
    render_page_header(
        "Findings",
        "Detected Docker and Kubernetes misconfigurations with remediation guidance.",
    )

    scans = fetch_scans()
    labels = scan_label_map(scans)
    scan_options = ["All"] + [str(s.get("id", "")) for s in scans if s.get("id")]

    # Inline filters right at the top for fast access
    with st.container(border=True):
        f1, f2, f3 = st.columns([2, 1.5, 1.5])
        selected_scan = f1.selectbox(
            "Scan",
            scan_options,
            format_func=lambda sid: labels.get(sid, sid),
        )
        selected_severities = f2.multiselect(
            "Severity",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
            default=[],
            placeholder="All severities",
        )
        search_query = f3.text_input(
            "Search",
            placeholder="Rule ID, resource, or keyword...",
        )

    scan_id_arg = None if selected_scan == "All" else selected_scan
    sev_arg = selected_severities[0] if len(selected_severities) == 1 else None
    all_findings = fetch_findings(scan_id=scan_id_arg, severity=sev_arg)

    findings = list(all_findings)
    if selected_severities:
        findings = [f for f in findings if str(f.get("severity", "")).upper() in selected_severities]
    if search_query.strip():
        q = search_query.strip().lower()
        findings = [
            f
            for f in findings
            if q in str(f.get("rule_id", "")).lower()
            or q in str(f.get("resource_name", "")).lower()
            or q in str(f.get("title", "")).lower()
            or q in str(f.get("description", "")).lower()
        ]

    # Sort highest severity first
    sev_rank = {s: idx for idx, s in enumerate(SEVERITY_ORDER)}
    findings.sort(key=lambda f: sev_rank.get(str(f.get("severity", "UNKNOWN")).upper(), 99))

    bar_left, bar_right = st.columns([3, 1])
    bar_left.caption(f"Showing {len(findings)} of {len(all_findings)} findings")
    if findings:
        export_df = pd.DataFrame(findings)
        bar_right.download_button(
            "Download CSV",
            data=export_df.to_csv(index=False),
            file_name="findings.csv",
            mime="text/csv",
            width="stretch",
        )

    if not findings:
        render_empty(
            "No matching findings",
            "Try clearing filters, or run a new scan from the Overview or Scans page.",
        )
    else:
        for finding in findings:
            sev = str(finding.get("severity", "INFO")).upper()
            resource = finding.get("resource_name") or "unknown"
            rule_id = finding.get("rule_id") or "—"
            title = finding.get("title") or "Untitled finding"
            header = f"{sev.title()}  ·  {rule_id}  ·  {resource}  —  {title}"

            with st.expander(header, expanded=False):
                st.markdown(severity_pill(sev), unsafe_allow_html=True)
                meta1, meta2, meta3 = st.columns(3)
                meta1.markdown(f"**Rule ID:** `{rule_id}`")
                meta2.markdown(f"**Resource:** `{resource}` ({finding.get('resource_type') or '—'})")
                meta3.markdown(f"**Scan:** `{short_id(finding.get('scan_id'))}`")

                st.markdown("**What was found**")
                st.write(finding.get("description") or "No description provided.")

                evidence_raw = finding.get("evidence")
                if evidence_raw:
                    st.markdown("**Evidence**")
                    st.code(str(evidence_raw), language="text")

                remediation = finding.get("remediation") or finding.get("recommendation")
                if remediation:
                    st.markdown("**Recommended fix**")
                    st.info(remediation)


# ═════════════════════════════════════════════
# PAGE: Vulnerabilities
# ═════════════════════════════════════════════
elif page == "Vulnerabilities":
    render_page_header(
        "Vulnerabilities",
        "Known CVEs matched against installed container packages (NVD, OSV, and CISA KEV).",
    )

    scans = fetch_scans()
    labels = scan_label_map(scans)
    scan_options = ["All"] + [str(s.get("id", "")) for s in scans if s.get("id")]

    with st.container(border=True):
        v1, v2, v3, v4 = st.columns([2, 1.4, 1.4, 0.9])
        v_scan = v1.selectbox(
            "Scan",
            scan_options,
            format_func=lambda sid: labels.get(sid, sid),
            key="vuln_scan",
        )
        v_sevs = v2.multiselect(
            "Severity",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"],
            default=[],
            placeholder="All severities",
            key="vuln_sev",
        )
        v_query = v3.text_input("Search", placeholder="CVE ID or package name...", key="vuln_q")
        kev_only = v4.checkbox("KEV only", value=False)

    v_scan_arg = None if v_scan == "All" else v_scan
    v_sev_arg = v_sevs[0] if len(v_sevs) == 1 else None
    all_vulns = fetch_vulnerabilities(scan_id=v_scan_arg, severity=v_sev_arg)

    vulns = list(all_vulns)
    if v_sevs:
        vulns = [v for v in vulns if str(v.get("severity", "")).upper() in v_sevs]
    if kev_only:
        vulns = [v for v in vulns if v.get("is_kev") or v.get("exploited_in_wild")]
    if v_query.strip():
        q = v_query.strip().lower()
        vulns = [
            v
            for v in vulns
            if q in str(v.get("cve_id", "")).lower()
            or q in str(v.get("package_name", "")).lower()
            or q in str(v.get("container_name", "")).lower()
        ]

    bar_left, bar_right = st.columns([3, 1])
    bar_left.caption(f"Showing {len(vulns)} of {len(all_vulns)} vulnerabilities")

    if not vulns:
        render_empty(
            "No vulnerabilities found",
            "Vulnerability scanning runs on running Docker containers when package CVE scan is enabled.",
        )
    else:
        rows = [
            {
                "CVE": v.get("cve_id") or "—",
                "Package": v.get("package_name") or "—",
                "Installed": v.get("installed_version") or "—",
                "Fixed in": v.get("fixed_version") or "—",
                "Severity": str(v.get("severity") or "UNKNOWN").upper(),
                "CVSS": v.get("cvss_score") if v.get("cvss_score") is not None else "—",
                "KEV": "Yes" if (v.get("is_kev") or v.get("exploited_in_wild")) else "No",
                "Container": v.get("container_name") or "—",
                "Source": str(v.get("source") or "—").upper(),
                "Scan": short_id(v.get("scan_id")),
            }
            for v in vulns
        ]
        df_vulns = pd.DataFrame(rows)
        bar_right.download_button(
            "Download CSV",
            data=df_vulns.to_csv(index=False),
            file_name="vulnerabilities.csv",
            mime="text/csv",
            width="stretch",
        )
        styled = df_vulns.style.map(color_severity_cell, subset=["Severity"])
        st.dataframe(styled, width="stretch", hide_index=True, height=540)


# ═════════════════════════════════════════════
# PAGE: Risk Analysis
# ═════════════════════════════════════════════
elif page == "Risk Analysis":
    render_page_header(
        "Risk Analysis",
        "Weighted prioritization combining severity, exposure, exploitability, impact, and KEV status.",
    )

    scans = fetch_scans()
    labels = scan_label_map(scans)
    scan_options = ["All"] + [str(s.get("id", "")) for s in scans if s.get("id")]
    r_scan = st.selectbox(
        "Scope",
        scan_options,
        format_func=lambda sid: labels.get(sid, sid),
        key="risk_scan",
    )
    r_scan_arg = None if r_scan == "All" else r_scan

    risk_assessments = fetch_risk_assessments(scan_id=r_scan_arg)
    risk_summary = fetch_risk_summary(scan_id=r_scan_arg)

    if not risk_assessments:
        render_empty(
            "No risk assessments yet",
            "Run a scan to score and prioritize misconfigurations and vulnerabilities.",
        )
    else:
        by_level = risk_summary.get("by_level", {}) if isinstance(risk_summary, dict) else {}
        m1, m2, m3, m4 = st.columns(4)
        with m1:
            render_kpi("Average score", risk_summary.get("avg_risk_score", 0.0), "Out of 100")
        with m2:
            max_score = risk_summary.get("max_risk_score", 0.0)
            render_kpi("Highest score", max_score, "Top prioritized item", danger=float(max_score or 0) >= 80)
        with m3:
            render_kpi("Critical level", by_level.get("CRITICAL", 0), "Score 80–100")
        with m4:
            render_kpi("High level", by_level.get("HIGH", 0), "Score 60–79")

        st.markdown("<div style='height:1rem;'></div>", unsafe_allow_html=True)

        df_risk = pd.DataFrame(risk_assessments)
        df_risk["rule_id"] = df_risk["details"].apply(
            lambda d: d.get("rule_id", "—") if isinstance(d, dict) else "—"
        ) if "details" in df_risk.columns else "—"

        c_left, c_right = st.columns(2)
        with c_left:
            with st.container(border=True):
                st.markdown(
                    '<p class="section-heading">Score distribution</p>'
                    '<p class="section-caption">How findings cluster across the 0–100 risk scale</p>',
                    unsafe_allow_html=True,
                )
                fig_hist = px.histogram(
                    df_risk,
                    x="risk_score",
                    nbins=15,
                    color_discrete_sequence=["#2563eb"],
                    labels={"risk_score": "Risk score", "count": "Items"},
                )
                fig_hist.update_layout(bargap=0.08)
                st.plotly_chart(clean_plotly_layout(fig_hist, height=290), width="stretch")

        with c_right:
            with st.container(border=True):
                st.markdown(
                    '<p class="section-heading">Exposure vs risk score</p>'
                    '<p class="section-caption">Exposed workloads with high scores should be fixed first</p>',
                    unsafe_allow_html=True,
                )
                if "exposure_score" in df_risk.columns:
                    fig_scatter = px.scatter(
                        df_risk,
                        x="exposure_score",
                        y="risk_score",
                        color="risk_level" if "risk_level" in df_risk.columns else None,
                        hover_data=[c for c in ["resource_name", "rule_id"] if c in df_risk.columns],
                        color_discrete_map=SEVERITY_COLORS,
                        labels={"exposure_score": "Exposure score", "risk_score": "Risk score", "risk_level": "Level"},
                    )
                    fig_scatter.update_traces(marker=dict(size=10, opacity=0.85))
                    st.plotly_chart(clean_plotly_layout(fig_scatter, height=290), width="stretch")
                else:
                    render_empty("No exposure data", "Run a scan to capture resource exposure metrics.")

        st.markdown('<p class="section-heading">Risk breakdown</p>', unsafe_allow_html=True)
        table_df = pd.DataFrame(
            {
                "Resource": df_risk.get("resource_name", "—"),
                "Rule / CVE": df_risk.get("rule_id", "—"),
                "Risk score": df_risk.get("risk_score", 0.0),
                "Level": df_risk.get("risk_level", "LOW").astype(str).str.upper(),
                "Severity": df_risk.get("severity_score", 0.0),
                "Exposure": df_risk.get("exposure_score", 0.0),
                "Exploitability": df_risk.get("exploitability_score", 0.0),
                "Impact": df_risk.get("impact_score", 0.0),
                "KEV": df_risk.get("known_exploit_score", 0.0),
            }
        ).sort_values("Risk score", ascending=False)
        styled = table_df.style.map(color_severity_cell, subset=["Level"])
        st.dataframe(styled, width="stretch", hide_index=True, height=400)


# ═════════════════════════════════════════════
# PAGE: Reports
# ═════════════════════════════════════════════
elif page == "Reports":
    render_page_header(
        "Reports",
        "Generate structured assessment reports and export them for sharing.",
    )

    scans = fetch_scans()
    if not scans:
        render_empty("No scans available", "Run a Docker or Kubernetes scan before generating a report.")
    else:
        labels = scan_label_map(scans)
        options = [str(s.get("id", "")) for s in scans if s.get("id")]

        with st.container(border=True):
            sel_col, btn_col = st.columns([3, 1])
            selected_scan_id = sel_col.selectbox(
                "Select scan",
                options,
                format_func=lambda sid: labels.get(sid, sid),
            )
            btn_col.markdown("<div style='height:1.65rem;'></div>", unsafe_allow_html=True)
            generate = btn_col.button("Generate report", type="primary", width="stretch")

        if generate:
            if not alive:
                st.error("Backend API is offline.")
            else:
                with st.spinner("Building and saving report..."):
                    report_data = fetch_report(selected_scan_id, save=True)
                    if report_data:
                        st.session_state["report_data"] = report_data
                        st.session_state["report_scan_id"] = selected_scan_id
                        saved = report_data.get("saved_files")
                        if saved:
                            st.caption(
                                f"Saved to reports/: `{saved.get('html', '')}` and `{saved.get('json', '')}`"
                            )
                    else:
                        detail = f" ({client.last_error})" if client.last_error else ""
                        st.error(f"Failed to generate report{detail}")

        report_data = (
            st.session_state.get("report_data")
            if st.session_state.get("report_scan_id") == selected_scan_id
            else None
        )

        if report_data:
            findings_data = report_data.get("findings", [])
            vulns_data = report_data.get("vulnerabilities", [])
            top_risks = report_data.get("top_risks") or report_data.get("top_10_risks", [])
            remediations = report_data.get("remediations") or report_data.get("remediation_recommendations", [])
            meta = report_data.get("scan") or report_data.get("metadata", {})
            risk_sum = report_data.get("risk_summary", {})

            html_bytes = client.download_report_file(selected_scan_id, fmt="html")
            dl1, dl2, dl3, _ = st.columns([1.2, 1.2, 1.35, 1.8])
            if html_bytes:
                dl1.download_button(
                    "Download HTML",
                    data=html_bytes,
                    file_name=f"report_{short_id(selected_scan_id)}.html",
                    mime="text/html",
                    width="stretch",
                )
            else:
                dl1.button(
                    "Download HTML",
                    disabled=True,
                    help=client.last_error or "HTML report unavailable",
                    width="stretch",
                )
            dl2.download_button(
                "Download JSON",
                data=json.dumps(report_data, indent=2, default=str),
                file_name=f"report_{short_id(selected_scan_id)}.json",
                mime="application/json",
                width="stretch",
            )
            if findings_data:
                dl3.download_button(
                    "Download Findings CSV",
                    data=pd.DataFrame(findings_data).to_csv(index=False),
                    file_name=f"findings_{short_id(selected_scan_id)}.csv",
                    mime="text/csv",
                    width="stretch",
                )

            st.markdown("<div style='height:0.5rem;'></div>", unsafe_allow_html=True)

            t_sum, t_find, t_vuln, t_risk, t_rem, t_raw = st.tabs(
                ["Summary", "Findings", "Vulnerabilities", "Top Risks", "Remediation", "Raw JSON"]
            )

            with t_sum:
                s1, s2, s3, s4 = st.columns(4)
                with s1:
                    render_kpi("Scan type", str(meta.get("scan_type") or meta.get("type") or "—").capitalize())
                with s2:
                    render_kpi("Status", str(meta.get("status") or "—").capitalize())
                with s3:
                    render_kpi("Findings", len(findings_data))
                with s4:
                    render_kpi("Vulnerabilities", len(vulns_data))

                st.markdown("<div style='height:0.75rem;'></div>", unsafe_allow_html=True)
                st.markdown(f"**Scan ID:** `{meta.get('id', selected_scan_id)}`")
                st.markdown(f"**Started:** {format_timestamp(meta.get('started_at'))}")
                st.markdown(f"**Completed:** {format_timestamp(meta.get('completed_at'))}")
                if risk_sum:
                    by_lvl = risk_sum.get("by_level", {})
                    st.markdown(
                        f"**Risk summary:** Avg score `{risk_sum.get('avg_risk_score', 0)}` · "
                        f"Max score `{risk_sum.get('max_risk_score', 0)}` · "
                        f"Critical `{by_lvl.get('CRITICAL', 0)}` · "
                        f"High `{by_lvl.get('HIGH', 0)}` · "
                        f"Medium `{by_lvl.get('MEDIUM', 0)}` · "
                        f"Low `{by_lvl.get('LOW', 0)}`"
                    )

            with t_find:
                if findings_data:
                    df_f = pd.DataFrame(
                        [
                            {
                                "Rule": f.get("rule_id") or "—",
                                "Severity": str(f.get("severity") or "UNKNOWN").upper(),
                                "Resource": f.get("resource_name") or "—",
                                "Title": f.get("title") or "—",
                            }
                            for f in findings_data
                        ]
                    )
                    st.dataframe(
                        df_f.style.map(color_severity_cell, subset=["Severity"]),
                        width="stretch",
                        hide_index=True,
                    )
                else:
                    render_empty("No findings", "This scan did not detect any misconfigurations.")

            with t_vuln:
                if vulns_data:
                    df_v = pd.DataFrame(
                        [
                            {
                                "CVE": v.get("cve_id") or "—",
                                "Package": v.get("package_name") or "—",
                                "Severity": str(v.get("severity") or "UNKNOWN").upper(),
                                "CVSS": v.get("cvss_score") if v.get("cvss_score") is not None else "—",
                                "KEV": "Yes" if (v.get("is_kev") or v.get("exploited_in_wild")) else "No",
                            }
                            for v in vulns_data
                        ]
                    )
                    st.dataframe(
                        df_v.style.map(color_severity_cell, subset=["Severity"]),
                        width="stretch",
                        hide_index=True,
                    )
                else:
                    render_empty("No vulnerabilities", "No CVEs were recorded for this scan.")

            with t_risk:
                if top_risks:
                    df_top = pd.DataFrame(
                        [
                            {
                                "Resource": r.get("resource_name") or "—",
                                "Rule / CVE": r.get("rule_id") or "—",
                                "Score": r.get("risk_score", 0.0),
                                "Level": str(r.get("risk_level") or "LOW").upper(),
                                "Exposure": r.get("exposure_score", 0.0),
                                "Impact": r.get("impact_score", 0.0),
                            }
                            for r in top_risks
                        ]
                    )
                    st.dataframe(
                        df_top.style.map(color_severity_cell, subset=["Level"]),
                        width="stretch",
                        hide_index=True,
                    )
                else:
                    render_empty("No risk rankings", "No risk assessments were stored for this scan.")

            with t_rem:
                if remediations:
                    seen: set[tuple[str, str]] = set()
                    for rec in remediations:
                        if not isinstance(rec, dict):
                            st.write(rec)
                            continue
                        rule_id = rec.get("rule_id", "")
                        res_name = rec.get("resource_name", "")
                        key = (rule_id, res_name)
                        if key in seen:
                            continue
                        seen.add(key)
                        priority = str(rec.get("priority") or rec.get("severity") or "MEDIUM").upper()
                        with st.container(border=True):
                            st.markdown(
                                f"{severity_pill(priority)} &nbsp; **{html.escape(rule_id)} — {html.escape(rec.get('title', 'Remediation'))}**"
                                + (f" · `{res_name}`" if res_name else ""),
                                unsafe_allow_html=True,
                            )
                            if rec.get("recommendation") or rec.get("description"):
                                st.write(rec.get("recommendation") or rec.get("description"))
                            example = rec.get("secure_config_example")
                            if example:
                                st.caption("Secure example")
                                st.code(example, language="yaml")
                            refs = rec.get("references") or []
                            if refs:
                                links = " · ".join(f"[Reference {i + 1}]({url})" for i, url in enumerate(refs[:3]))
                                st.markdown(links)
                else:
                    render_empty("No remediation items", "Run a scan with findings to generate fix guidance.")

            with t_raw:
                st.json(report_data)
        else:
            render_empty(
                "Ready to generate",
                "Select a scan above and click Generate report to inspect or export it.",
            )
