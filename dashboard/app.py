"""
Container Security Assessment Platform — Streamlit Dashboard
"""

import sys
import os
import json
import datetime
import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

# Ensure project root is on sys.path when launched via `streamlit run dashboard/app.py`
_PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from dashboard.api_client import APIClient

# ─────────────────────────────────────────────
# Page config (must be first Streamlit call)
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="🛡️ Container Security Platform",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────
# Singleton API client
# ─────────────────────────────────────────────
@st.cache_resource
def get_client() -> APIClient:
    return APIClient()


client = get_client()

# ─────────────────────────────────────────────
# Cached data-fetching helpers (ttl=30 s)
# ─────────────────────────────────────────────
@st.cache_data(ttl=30)
def fetch_scans():
    return client.get_scans()


@st.cache_data(ttl=30)
def fetch_findings(scan_id=None, severity=None, rule_id=None):
    return client.get_findings(scan_id=scan_id, severity=severity, rule_id=rule_id)


@st.cache_data(ttl=30)
def fetch_vulnerabilities(scan_id=None, severity=None):
    return client.get_vulnerabilities(scan_id=scan_id, severity=severity)


@st.cache_data(ttl=30)
def fetch_risk_summary(scan_id=None):
    return client.get_risk_summary(scan_id=scan_id)


@st.cache_data(ttl=30)
def fetch_risk_assessments(scan_id=None):
    return client.get_risk_assessments(scan_id=scan_id)


@st.cache_data(ttl=30)
def fetch_report(scan_id):
    return client.get_report(scan_id)


# ─────────────────────────────────────────────
# Styling helpers
# ─────────────────────────────────────────────
SEVERITY_COLORS = {
    "CRITICAL": "#dc2626",
    "HIGH": "#ea580c",
    "MEDIUM": "#ca8a04",
    "LOW": "#2563eb",
    "INFO": "#6b7280",
}

STATUS_COLORS = {
    "completed": "#16a34a",
    "running": "#2563eb",
    "failed": "#dc2626",
    "pending": "#ca8a04",
}


def severity_badge(severity: str) -> str:
    color = SEVERITY_COLORS.get(severity.upper(), "#6b7280")
    return f'<span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-size:0.8em;font-weight:600;">{severity}</span>'


def status_badge(status: str) -> str:
    color = STATUS_COLORS.get(status.lower(), "#6b7280")
    return f'<span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-size:0.8em;font-weight:600;">{status.upper()}</span>'


# ─────────────────────────────────────────────
# Sidebar
# ─────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🛡️ Container Security")
    st.markdown("**Assessment Platform**")
    st.markdown("---")

    # Backend status indicator
    alive = client.is_backend_alive()
    if alive:
        st.success("🟢 Backend Online", icon=None)
    else:
        st.error("🔴 Backend Offline", icon=None)

    st.markdown("---")

    page = st.radio(
        "Navigation",
        ["Overview", "Scans", "Findings", "Vulnerabilities", "Risk Analysis", "Reports"],
        label_visibility="collapsed",
    )

    st.markdown("---")

    if st.button("🔄 Refresh Data", use_container_width=True):
        st.cache_data.clear()
        st.rerun()

    st.markdown("---")
    st.caption(f"Last refreshed: {datetime.datetime.now().strftime('%H:%M:%S')}")

# ─────────────────────────────────────────────
# Guard: warn if backend unreachable
# ─────────────────────────────────────────────
if not alive:
    st.warning(
        "⚠️ Cannot reach backend at http://localhost:8000. "
        "Start the FastAPI server and refresh.",
        icon="⚠️",
    )


# ═════════════════════════════════════════════
# PAGE: Overview
# ═════════════════════════════════════════════
if page == "Overview":
    st.title("📊 Security Overview")

    scans = fetch_scans()
    findings = fetch_findings()
    vulnerabilities = fetch_vulnerabilities()
    risk_summary = fetch_risk_summary()

    # ── Metric cards ──────────────────────────
    col1, col2, col3, col4 = st.columns(4)
    total_scans = len(scans)
    total_findings = len(findings)
    total_vulns = len(vulnerabilities)
    critical_issues = sum(
        1
        for f in findings
        if str(f.get("severity", "")).upper() == "CRITICAL"
    ) + sum(
        1
        for v in vulnerabilities
        if str(v.get("severity", "")).upper() == "CRITICAL"
    )

    col1.metric("🔍 Total Scans", total_scans)
    col2.metric("🚨 Total Findings", total_findings)
    col3.metric("🐛 Total Vulnerabilities", total_vulns)
    col4.metric("💀 Critical Issues", critical_issues)

    st.markdown("---")

    # ── Charts row ────────────────────────────
    left, right = st.columns(2)

    with left:
        st.subheader("Risk Distribution")
        severity_counts = {}
        for f in findings:
            sev = str(f.get("severity", "UNKNOWN")).upper()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        if severity_counts:
            pie_df = pd.DataFrame(
                {"Severity": list(severity_counts.keys()), "Count": list(severity_counts.values())}
            )
            color_map = {
                "CRITICAL": "#dc2626",
                "HIGH": "#ea580c",
                "MEDIUM": "#ca8a04",
                "LOW": "#2563eb",
                "UNKNOWN": "#6b7280",
            }
            fig = px.pie(
                pie_df,
                names="Severity",
                values="Count",
                color="Severity",
                color_discrete_map=color_map,
                hole=0.4,
            )
            fig.update_traces(textinfo="label+percent")
            st.plotly_chart(fig, use_container_width=True)
        else:
            st.info("No findings data available yet.")

    with right:
        st.subheader("Top 10 Risks")
        risk_assessments = fetch_risk_assessments()
        if risk_assessments:
            df_risk = pd.DataFrame(risk_assessments)
            if "risk_score" in df_risk.columns and "resource_name" in df_risk.columns:
                top10 = df_risk.nlargest(10, "risk_score")[["resource_name", "risk_score"]]
                fig_bar = px.bar(
                    top10,
                    x="risk_score",
                    y="resource_name",
                    orientation="h",
                    color="risk_score",
                    color_continuous_scale="Reds",
                    labels={"resource_name": "Resource", "risk_score": "Risk Score"},
                )
                fig_bar.update_layout(yaxis=dict(autorange="reversed"))
                st.plotly_chart(fig_bar, use_container_width=True)
            else:
                st.info("Risk assessment data has unexpected format.")
        else:
            st.info("No risk assessment data available yet.")

    st.markdown("---")

    # ── Recent scans table ────────────────────
    st.subheader("Recent Scans")
    if scans:
        df_scans = pd.DataFrame(scans)
        display_cols = [c for c in ["id", "scan_type", "type", "status", "started_at", "completed_at"] if c in df_scans.columns]
        if "scan_type" in display_cols and "type" in display_cols:
            display_cols.remove("type")
        st.dataframe(df_scans[display_cols] if display_cols else df_scans, use_container_width=True)
    else:
        st.info("No scans have been run yet. Go to the **Scans** page to start one.")


# ═════════════════════════════════════════════
# PAGE: Scans
# ═════════════════════════════════════════════
elif page == "Scans":
    st.title("🔍 Scans")

    # ── Trigger new scan ──────────────────────
    st.subheader("Start a New Scan")
    btn_col1, btn_col2 = st.columns(2)

    with btn_col1:
        if st.button("🐳 Start Docker Scan", use_container_width=True):
            if not alive:
                st.error("Backend is offline. Cannot start scan.")
            else:
                with st.spinner("Triggering Docker scan…"):
                    result = client.start_docker_scan()
                if result:
                    st.success(f"Docker scan started! Scan ID: `{result.get('scan_id', result)}`")
                    st.cache_data.clear()
                else:
                    st.error("Failed to start Docker scan. Check backend logs.")

    with btn_col2:
        if st.button("☸️ Start Kubernetes Scan", use_container_width=True):
            if not alive:
                st.error("Backend is offline. Cannot start scan.")
            else:
                with st.spinner("Triggering Kubernetes scan…"):
                    result = client.start_kubernetes_scan()
                if result:
                    st.success(f"Kubernetes scan started! Scan ID: `{result.get('scan_id', result)}`")
                    st.cache_data.clear()
                else:
                    st.error("Failed to start Kubernetes scan. Check backend logs.")

    st.markdown("---")

    # ── All scans table ───────────────────────
    st.subheader("All Scans")
    scans = fetch_scans()

    if not scans:
        st.info("No scans found. Start a scan above.")
    else:
        df = pd.DataFrame(scans)

        # Build display table with status badges
        for i, row in df.iterrows():
            scan_type_val = row.get("scan_type") or row.get("type", "N/A")
            with st.expander(
                f"📋 Scan `{row.get('id', i)}` — Type: {scan_type_val} — Status: {row.get('status', 'N/A')}",
                expanded=False,
            ):
                detail_col1, detail_col2, detail_col3 = st.columns(3)
                detail_col1.metric("Type", scan_type_val)
                detail_col2.metric("Status", row.get("status", "N/A"))
                detail_col3.metric("Started", str(row.get("started_at", "N/A"))[:19])

                # Fetch full scan details
                scan_id = row.get("id")
                if scan_id:
                    scan_detail = client.get_scan(str(scan_id))
                    if scan_detail:
                        st.json(scan_detail)


# ═════════════════════════════════════════════
# PAGE: Findings
# ═════════════════════════════════════════════
elif page == "Findings":
    st.title("🚨 Findings")

    # ── Filters ───────────────────────────────
    with st.sidebar:
        st.markdown("### Filters")
        scans = fetch_scans()
        scan_options = ["All"] + [str(s.get("id", "")) for s in scans if s.get("id")]
        selected_scan = st.selectbox("Scan ID", scan_options)
        selected_severities = st.multiselect(
            "Severity",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=[],
        )
        rule_id_filter = st.text_input("Rule ID (e.g. D001)")

    # Build filter args
    scan_id_arg = None if selected_scan == "All" else selected_scan
    sev_arg = selected_severities[0] if len(selected_severities) == 1 else None  # API accepts single
    rule_arg = rule_id_filter.strip() or None

    findings = fetch_findings(scan_id=scan_id_arg, severity=sev_arg, rule_id=rule_arg)

    # Client-side multi-severity filter
    if selected_severities:
        findings = [f for f in findings if str(f.get("severity", "")).upper() in selected_severities]

    if not findings:
        st.info("No findings match the current filters.")
    else:
        st.markdown(f"**{len(findings)} finding(s) found**")

        for finding in findings:
            sev = str(finding.get("severity", "INFO")).upper()
            color = SEVERITY_COLORS.get(sev, "#6b7280")
            resource = finding.get("resource_name") or finding.get("container_name") or "Unknown"
            rule_id = finding.get("rule_id", "N/A")
            title = finding.get("title", "No title")
            evidence_raw = finding.get("evidence")
            evidence = str(evidence_raw)[:120] if evidence_raw else ""

            with st.expander(
                f"[{sev}] {resource} — {rule_id}: {title}",
                expanded=False,
            ):
                badge_col, _ = st.columns([1, 5])
                badge_col.markdown(severity_badge(sev), unsafe_allow_html=True)

                f_col1, f_col2 = st.columns(2)
                f_col1.markdown(f"**Rule ID:** `{rule_id}`")
                f_col1.markdown(f"**Resource:** {resource}")
                f_col2.markdown(f"**Scan ID:** {finding.get('scan_id', 'N/A')}")
                f_col2.markdown(f"**Finding ID:** {finding.get('id', 'N/A')}")

                st.markdown("**Description:**")
                st.write(finding.get("description", "No description available."))

                if evidence:
                    st.markdown("**Evidence:**")
                    st.code(evidence, language="json")

                remediation = finding.get("remediation") or finding.get("recommendation")
                if remediation:
                    st.markdown("**Remediation:**")
                    st.info(remediation)


# ═════════════════════════════════════════════
# PAGE: Vulnerabilities
# ═════════════════════════════════════════════
elif page == "Vulnerabilities":
    st.title("🐛 Vulnerabilities")

    # ── Filters ───────────────────────────────
    with st.sidebar:
        st.markdown("### Filters")
        scans = fetch_scans()
        scan_options = ["All"] + [str(s.get("id", "")) for s in scans if s.get("id")]
        v_selected_scan = st.selectbox("Scan ID", scan_options, key="vuln_scan")
        v_selected_severities = st.multiselect(
            "Severity",
            ["CRITICAL", "HIGH", "MEDIUM", "LOW"],
            default=[],
            key="vuln_sev",
        )

    v_scan_id = None if v_selected_scan == "All" else v_selected_scan
    v_sev_arg = v_selected_severities[0] if len(v_selected_severities) == 1 else None

    vulnerabilities = fetch_vulnerabilities(scan_id=v_scan_id, severity=v_sev_arg)

    if v_selected_severities:
        vulnerabilities = [
            v for v in vulnerabilities if str(v.get("severity", "")).upper() in v_selected_severities
        ]

    if not vulnerabilities:
        st.info("No vulnerabilities match the current filters.")
    else:
        st.markdown(f"**{len(vulnerabilities)} vulnerability/ies found**")

        rows = []
        for v in vulnerabilities:
            rows.append(
                {
                    "CVE ID": v.get("cve_id", "N/A"),
                    "Package": v.get("package_name", "N/A"),
                    "Version": v.get("installed_version", "N/A"),
                    "Fixed In": v.get("fixed_version", "N/A"),
                    "Severity": v.get("severity", "N/A"),
                    "CVSS": v.get("cvss_score", "N/A"),
                    "KEV": "⚠️ Yes" if (v.get("is_kev") or v.get("exploited_in_wild")) else "No",
                    "Scan ID": v.get("scan_id", "N/A"),
                }
            )

        df_vulns = pd.DataFrame(rows)

        # Apply color styling to Severity column
        def color_severity(val):
            color = SEVERITY_COLORS.get(str(val).upper(), "#6b7280")
            return f"color: {color}; font-weight: bold;"

        styled = df_vulns.style.map(color_severity, subset=["Severity"])
        st.dataframe(styled, use_container_width=True, height=600)


# ═════════════════════════════════════════════
# PAGE: Risk Analysis
# ═════════════════════════════════════════════
elif page == "Risk Analysis":
    st.title("📈 Risk Analysis")

    risk_assessments = fetch_risk_assessments()

    if not risk_assessments:
        st.info("No risk assessment data available. Run a scan first.")
    else:
        df_risk = pd.DataFrame(risk_assessments)

        # ── Histogram: risk score distribution ──
        st.subheader("Risk Score Distribution")
        if "risk_score" in df_risk.columns:
            fig_hist = px.histogram(
                df_risk,
                x="risk_score",
                nbins=20,
                color_discrete_sequence=["#dc2626"],
                labels={"risk_score": "Risk Score"},
            )
            st.plotly_chart(fig_hist, use_container_width=True)

        st.markdown("---")

        chart_col1, chart_col2 = st.columns(2)

        # ── Scatter: Exposure vs Risk ──────────
        with chart_col1:
            st.subheader("Exposure Score vs Risk Score")
            if "exposure_score" in df_risk.columns and "risk_score" in df_risk.columns:
                color_col = "risk_level" if "risk_level" in df_risk.columns else None
                fig_scatter = px.scatter(
                    df_risk,
                    x="exposure_score",
                    y="risk_score",
                    color=color_col,
                    hover_data=["resource_name"] if "resource_name" in df_risk.columns else None,
                    color_discrete_map={
                        "CRITICAL": "#dc2626",
                        "HIGH": "#ea580c",
                        "MEDIUM": "#ca8a04",
                        "LOW": "#2563eb",
                    },
                    labels={"exposure_score": "Exposure Score", "risk_score": "Risk Score"},
                )
                st.plotly_chart(fig_scatter, use_container_width=True)
            else:
                st.info("Exposure score data not available.")

        # ── Top 10 riskiest resources ──────────
        with chart_col2:
            st.subheader("Top 10 Riskiest Resources")
            if "risk_score" in df_risk.columns and "resource_name" in df_risk.columns:
                top10 = df_risk.nlargest(10, "risk_score")[["resource_name", "risk_score"]]
                fig_top = px.bar(
                    top10,
                    x="risk_score",
                    y="resource_name",
                    orientation="h",
                    color="risk_score",
                    color_continuous_scale="Reds",
                    labels={"resource_name": "Resource", "risk_score": "Risk Score"},
                )
                fig_top.update_layout(yaxis=dict(autorange="reversed"))
                st.plotly_chart(fig_top, use_container_width=True)

        st.markdown("---")

        # ── Risk breakdown table ──────────────
        st.subheader("Risk Breakdown Table")
        display_cols = [
            c
            for c in [
                "resource_name",
                "resource_type",
                "risk_score",
                "exposure_score",
                "risk_level",
                "finding_count",
                "critical_count",
                "high_count",
            ]
            if c in df_risk.columns
        ]
        if display_cols:
            st.dataframe(
                df_risk[display_cols].sort_values("risk_score", ascending=False)
                if "risk_score" in display_cols
                else df_risk[display_cols],
                use_container_width=True,
                height=400,
            )
        else:
            st.dataframe(df_risk, use_container_width=True)


# ═════════════════════════════════════════════
# PAGE: Reports
# ═════════════════════════════════════════════
elif page == "Reports":
    st.title("📄 Reports")

    scans = fetch_scans()

    if not scans:
        st.info("No scans available. Run a scan first.")
    else:
        scan_options = {str(s.get("id", i)): s for i, s in enumerate(scans)}
        selected_scan_id = st.selectbox(
            "Select Scan",
            list(scan_options.keys()),
            format_func=lambda sid: (
                f"Scan {sid} — {scan_options[sid].get('scan_type') or scan_options[sid].get('type', 'N/A')} — {scan_options[sid].get('status', 'N/A')}"
            ),
        )

        col_gen, col_dl = st.columns([2, 1])

        generate = col_gen.button("📊 Generate Report", use_container_width=True)
        report_data = st.session_state.get("report_data")

        if generate:
            if not alive:
                st.error("Backend is offline.")
            else:
                with st.spinner("Generating report…"):
                    report_data = fetch_report(selected_scan_id)
                    st.session_state["report_data"] = report_data

        if report_data:
            col_dl.download_button(
                label="⬇️ Download JSON",
                data=json.dumps(report_data, indent=2, default=str),
                file_name=f"report_{selected_scan_id}.json",
                mime="application/json",
                use_container_width=True,
            )

            st.markdown("---")
            st.subheader("Report Summary")

            # ── Scan metadata ──────────────────
            with st.expander("🔍 Scan Metadata", expanded=True):
                meta = report_data.get("scan", report_data.get("metadata", {}))
                if meta:
                    m1, m2, m3 = st.columns(3)
                    m1.metric("Scan ID", meta.get("id", selected_scan_id))
                    m2.metric("Type", meta.get("scan_type") or meta.get("type", "N/A"))
                    m3.metric("Status", meta.get("status", "N/A"))

            # ── Findings by severity ───────────
            with st.expander("🚨 Findings by Severity", expanded=False):
                findings_data = report_data.get("findings", [])
                if findings_data:
                    sev_counts: dict = {}
                    for f in findings_data:
                        s = str(f.get("severity", "UNKNOWN")).upper()
                        sev_counts[s] = sev_counts.get(s, 0) + 1
                    for sev, cnt in sorted(sev_counts.items()):
                        st.markdown(
                            f"{severity_badge(sev)} **{cnt}** findings",
                            unsafe_allow_html=True,
                        )
                    df_f = pd.DataFrame(findings_data)
                    show_cols = [c for c in ["rule_id", "title", "severity", "resource_name"] if c in df_f.columns]
                    st.dataframe(df_f[show_cols] if show_cols else df_f, use_container_width=True)
                else:
                    st.info("No findings in this report.")

            # ── Vulnerabilities ────────────────
            with st.expander("🐛 Vulnerabilities", expanded=False):
                vulns_data = report_data.get("vulnerabilities", [])
                if vulns_data:
                    df_v = pd.DataFrame(vulns_data)
                    show_cols = [c for c in ["cve_id", "package_name", "severity", "cvss_score", "is_kev"] if c in df_v.columns]
                    st.dataframe(df_v[show_cols] if show_cols else df_v, use_container_width=True)
                else:
                    st.info("No vulnerabilities in this report.")

            # ── Risk Summary ───────────────────
            with st.expander("📈 Risk Summary", expanded=False):
                risk_sum = report_data.get("risk_summary", {})
                if risk_sum:
                    st.json(risk_sum)
                else:
                    st.info("No risk summary in this report.")

            # ── Top 10 Risks ───────────────────
            with st.expander("🏆 Top 10 Risks", expanded=False):
                top_risks = report_data.get("top_risks") or report_data.get("top_10_risks", [])
                if top_risks:
                    df_top = pd.DataFrame(top_risks)
                    st.dataframe(df_top, use_container_width=True)
                else:
                    st.info("No top risks data.")

            # ── Remediation recommendations ────
            with st.expander("🛠️ Remediation Recommendations", expanded=False):
                remediations = report_data.get("remediations", report_data.get("remediation_recommendations", []))
                if remediations:
                    if isinstance(remediations, list):
                        for rec in remediations:
                            if isinstance(rec, dict):
                                st.markdown(f"**{rec.get('rule_id', '')} — {rec.get('title', '')}**")
                                st.write(rec.get("recommendation") or rec.get("description", ""))
                                st.markdown("---")
                            else:
                                st.write(rec)
                    elif isinstance(remediations, dict):
                        for rule_id, rec in remediations.items():
                            st.markdown(f"**{rule_id}**")
                            if isinstance(rec, dict):
                                st.write(rec.get("recommendation") or rec.get("description", ""))
                            else:
                                st.write(rec)
                            st.markdown("---")
                else:
                    st.info("No remediation data in this report.")
