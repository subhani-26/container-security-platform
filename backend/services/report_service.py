"""
Report builder and exporter service.

Builds structured assessment reports from database records and exports them
as JSON and standalone printable HTML files (via Jinja2) into ``reports/``.
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from jinja2 import Environment, select_autoescape
from sqlalchemy.orm import Session

from database.models import (
    Container,
    Finding,
    KubernetesResource,
    RiskAssessment,
    Scan,
    Vulnerability,
)
from remediation.recommendations import RemediationEngine
from risk_engine.prioritization import RiskPrioritizer

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
REPORTS_DIR = PROJECT_ROOT / "reports"

_SAFE_ID_RE = re.compile(r"[^a-zA-Z0-9_-]")

_HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Assessment Report — {{ scan.id[:8] }}</title>
<style>
  body {
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, sans-serif;
    background: #f8fafc;
    color: #0f172a;
    margin: 0;
    padding: 2rem;
    line-height: 1.5;
  }
  .container { max-width: 1080px; margin: 0 auto; }
  header {
    border-bottom: 1px solid #e2e8f0;
    padding-bottom: 1rem;
    margin-bottom: 1.5rem;
  }
  h1 { margin: 0 0 0.25rem 0; font-size: 1.65rem; letter-spacing: -0.02em; }
  h2 { font-size: 1.15rem; margin: 2rem 0 0.75rem 0; color: #0f172a; }
  .meta { color: #64748b; font-size: 0.88rem; }
  .kpis {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 1rem;
    margin-bottom: 1.5rem;
  }
  .kpi {
    background: #fff;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
    padding: 1rem 1.1rem;
  }
  .kpi-label {
    font-size: 0.74rem;
    text-transform: uppercase;
    letter-spacing: 0.04em;
    color: #64748b;
    font-weight: 600;
  }
  .kpi-value { font-size: 1.7rem; font-weight: 700; margin-top: 0.2rem; }
  .kpi-danger { color: #b91c1c; }
  table {
    width: 100%;
    border-collapse: collapse;
    background: #fff;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
    overflow: hidden;
    font-size: 0.88rem;
  }
  th, td {
    text-align: left;
    padding: 0.65rem 0.8rem;
    border-bottom: 1px solid #f1f5f9;
    vertical-align: top;
  }
  th {
    background: #f8fafc;
    font-size: 0.76rem;
    text-transform: uppercase;
    letter-spacing: 0.03em;
    color: #475569;
  }
  tr:last-child td { border-bottom: none; }
  .pill {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 0.73rem;
    font-weight: 600;
  }
  .sev-CRITICAL { background: #fef2f2; color: #991b1b; border: 1px solid #fecaca; }
  .sev-HIGH { background: #fff7ed; color: #9a3412; border: 1px solid #fed7aa; }
  .sev-MEDIUM { background: #fefce8; color: #854d0e; border: 1px solid #fef08a; }
  .sev-LOW { background: #eff6ff; color: #1e40af; border: 1px solid #bfdbfe; }
  .sev-INFO, .sev-UNKNOWN { background: #f1f5f9; color: #334155; border: 1px solid #cbd5e1; }
  .card {
    background: #fff;
    border: 1px solid #e2e8f0;
    border-radius: 10px;
    padding: 1rem 1.15rem;
    margin-bottom: 0.75rem;
  }
  .card-head { font-weight: 600; margin-bottom: 0.45rem; }
  pre {
    background: #f1f5f9;
    padding: 0.75rem;
    border-radius: 6px;
    overflow-x: auto;
    font-size: 0.82rem;
    white-space: pre-wrap;
  }
  .empty {
    background: #fff;
    border: 1px dashed #cbd5e1;
    border-radius: 10px;
    padding: 1.25rem;
    color: #64748b;
    font-size: 0.9rem;
  }
  a { color: #2563eb; text-decoration: none; }
  a:hover { text-decoration: underline; }
  footer {
    margin-top: 2.5rem;
    padding-top: 1rem;
    border-top: 1px solid #e2e8f0;
    color: #64748b;
    font-size: 0.8rem;
  }
  @media print {
    body { background: #fff; padding: 0; }
    .card, table { break-inside: avoid; }
  }
</style>
</head>
<body>
<div class="container">
  <header>
    <h1>Container Security Assessment Report</h1>
    <div class="meta">
      Scan ID: <code>{{ scan.id }}</code> &middot;
      Type: {{ (scan.scan_type or scan.type or "unknown")|capitalize }} &middot;
      Status: {{ (scan.status or "unknown")|capitalize }} &middot;
      Generated: {{ generated_at }}
    </div>
  </header>

  <section class="kpis">
    <div class="kpi">
      <div class="kpi-label">Resources</div>
      <div class="kpi-value">{{ scan.total_containers or (containers|length) or (kubernetes_resources|length) }}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Misconfigurations</div>
      <div class="kpi-value">{{ findings|length }}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Vulnerabilities</div>
      <div class="kpi-value">{{ vulnerabilities|length }}</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Max Risk Score</div>
      <div class="kpi-value {% if (risk_summary.max_risk_score or 0) >= 80 %}kpi-danger{% endif %}">
        {{ "%.1f"|format(risk_summary.max_risk_score or 0) }}
      </div>
    </div>
  </section>

  <h2>Findings ({{ findings|length }})</h2>
  {% if findings %}
  <table>
    <thead>
      <tr><th>Rule</th><th>Severity</th><th>Resource</th><th>Title</th><th>Evidence</th></tr>
    </thead>
    <tbody>
      {% for f in findings %}
      <tr>
        <td><code>{{ f.rule_id or "—" }}</code></td>
        <td><span class="pill sev-{{ f.severity }}">{{ f.severity }}</span></td>
        <td>{{ f.resource_name or "—" }}</td>
        <td>{{ f.title or "—" }}</td>
        <td>{{ (f.evidence or "")[:140] }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <div class="empty">No misconfiguration findings recorded for this scan.</div>
  {% endif %}

  <h2>Vulnerabilities ({{ vulnerabilities|length }})</h2>
  {% if vulnerabilities %}
  <table>
    <thead>
      <tr><th>CVE</th><th>Package</th><th>Installed</th><th>Fixed In</th><th>Severity</th><th>CVSS</th><th>KEV</th></tr>
    </thead>
    <tbody>
      {% for v in vulnerabilities %}
      <tr>
        <td><code>{{ v.cve_id or "—" }}</code></td>
        <td>{{ v.package_name or "—" }}</td>
        <td>{{ v.installed_version or "—" }}</td>
        <td>{{ v.fixed_version or "—" }}</td>
        <td><span class="pill sev-{{ v.severity }}">{{ v.severity }}</span></td>
        <td>{{ v.cvss_score if v.cvss_score is not none else "—" }}</td>
        <td>{{ "Yes" if (v.is_kev or v.exploited_in_wild) else "No" }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <div class="empty">No vulnerabilities recorded for this scan.</div>
  {% endif %}

  <h2>Top Risks ({{ top_10_risks|length }})</h2>
  {% if top_10_risks %}
  <table>
    <thead>
      <tr><th>Resource</th><th>Rule / CVE</th><th>Score</th><th>Level</th><th>Exposure</th><th>Impact</th><th>KEV</th></tr>
    </thead>
    <tbody>
      {% for r in top_10_risks %}
      <tr>
        <td>{{ r.resource_name or "—" }}</td>
        <td><code>{{ r.rule_id or "—" }}</code></td>
        <td><strong>{{ "%.2f"|format(r.risk_score or 0) }}</strong></td>
        <td><span class="pill sev-{{ r.risk_level }}">{{ r.risk_level }}</span></td>
        <td>{{ "%.1f"|format(r.exposure_score or 0) }}</td>
        <td>{{ "%.1f"|format(r.impact_score or 0) }}</td>
        <td>{{ "%.1f"|format(r.known_exploit_score or 0) }}</td>
      </tr>
      {% endfor %}
    </tbody>
  </table>
  {% else %}
  <div class="empty">No risk assessments recorded for this scan.</div>
  {% endif %}

  <h2>Remediation Guidance</h2>
  {% if remediations %}
    {% set ns = namespace(seen=[]) %}
    {% for rec in remediations %}
      {% set key = (rec.rule_id or '') ~ '::' ~ (rec.resource_name or '') %}
      {% if key not in ns.seen %}
        {% set ns.seen = ns.seen + [key] %}
        <div class="card">
          <div class="card-head">
            <span class="pill sev-{{ (rec.priority or rec.severity or 'MEDIUM')|upper }}">{{ (rec.priority or rec.severity or 'MEDIUM')|upper }}</span>
            &nbsp;<code>{{ rec.rule_id }}</code> — {{ rec.title or "Remediation" }}
            {% if rec.resource_name %}<span class="meta">({{ rec.resource_name }})</span>{% endif %}
          </div>
          {% if rec.recommendation %}
            <div style="white-space: pre-line; font-size: 0.9rem;">{{ rec.recommendation }}</div>
          {% elif rec.description %}
            <p style="margin: 0.35rem 0; font-size: 0.9rem;">{{ rec.description }}</p>
          {% endif %}
          {% if rec.secure_config_example %}
            <pre>{{ rec.secure_config_example }}</pre>
          {% endif %}
          {% if rec.references %}
            <div class="meta">
              {% for url in rec.references[:3] %}
                <a href="{{ url }}" target="_blank" rel="noopener noreferrer">Reference {{ loop.index }}</a>{% if not loop.last %} &middot; {% endif %}
              {% endfor %}
            </div>
          {% endif %}
        </div>
      {% endif %}
    {% endfor %}
  {% else %}
  <div class="empty">No remediation guidance available for this scan.</div>
  {% endif %}

  <footer>
    Container Security Assessment Platform &middot; Risk formula: R = 0.35&times;S + 0.20&times;E + 0.20&times;X + 0.15&times;I + 0.10&times;K
  </footer>
</div>
</body>
</html>
"""

_jinja_env = Environment(autoescape=select_autoescape(["html", "xml"]))


def _parse_json(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default


def _group_by_severity(items: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for item in items:
        sev = str(item.get("severity") or "UNKNOWN").upper()
        grouped.setdefault(sev, []).append(item)
    return grouped


def sanitize_scan_id(scan_id: str) -> str:
    """Restrict scan IDs used in output filenames to safe characters."""
    cleaned = _SAFE_ID_RE.sub("", str(scan_id or ""))
    return cleaned or "unknown"


def build_report_data(db: Session, scan_id: str) -> Optional[Dict[str, Any]]:
    """Build the full structured report dictionary for a scan, or None if missing."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        return None

    scan_meta = {
        "id": scan.id,
        "scan_type": scan.scan_type,
        "type": scan.scan_type,
        "status": scan.status,
        "started_at": scan.started_at,
        "completed_at": scan.completed_at,
        "total_containers": scan.total_containers,
        "total_findings": scan.total_findings,
        "total_vulnerabilities": scan.total_vulnerabilities,
        "summary": _parse_json(scan.summary_json, {}),
    }

    containers_rows = db.query(Container).filter(Container.scan_id == scan_id).all()
    containers_list = [
        {
            "id": c.id,
            "scan_id": c.scan_id,
            "container_id": c.container_id,
            "name": c.name,
            "image": c.image,
            "tag": c.tag,
            "status": c.status,
            "network_mode": c.network_mode,
            "privileged": c.privileged,
            "pid_mode": c.pid_mode,
            "user": c.user,
            "capabilities": _parse_json(c.capabilities_json, None),
            "ports": _parse_json(c.ports_json, None),
            "mounts": _parse_json(c.mounts_json, []),
            "labels": _parse_json(c.labels_json, {}),
            "config": _parse_json(c.raw_config_json, {}),
            "created_at": c.created_at,
        }
        for c in containers_rows
    ]

    k8s_rows = (
        db.query(KubernetesResource)
        .filter(KubernetesResource.scan_id == scan_id)
        .all()
    )
    k8s_resources = [
        {
            "id": r.id,
            "scan_id": r.scan_id,
            "resource_type": r.resource_type,
            "name": r.name,
            "namespace": r.namespace,
            "labels": _parse_json(r.labels_json, {}),
            "annotations": _parse_json(r.annotations_json, {}),
            "spec": _parse_json(r.spec_json, {}),
            "status": r.status_field,
            "created_at": r.created_at,
        }
        for r in k8s_rows
    ]

    findings_rows = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    findings_data = [
        {
            "id": f.id,
            "scan_id": f.scan_id,
            "rule_id": f.rule_id,
            "resource_type": f.resource_type,
            "resource_name": f.resource_name,
            "severity": (f.severity or "UNKNOWN").upper(),
            "title": f.title,
            "description": f.description,
            "evidence": f.evidence,
            "remediation": f.remediation,
            "category": f.category,
            "created_at": f.created_at,
        }
        for f in findings_rows
    ]
    findings_by_severity = _group_by_severity(findings_data)

    vulns_rows = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()
    vulns_data = [
        {
            "id": v.id,
            "scan_id": v.scan_id,
            "container_name": v.container_name,
            "package_name": v.package_name,
            "installed_version": v.installed_version,
            "fixed_version": v.fixed_version,
            "cve_id": v.cve_id,
            "severity": (v.severity or "UNKNOWN").upper(),
            "cvss_score": v.cvss_score,
            "description": v.description,
            "source": v.source,
            "exploited_in_wild": bool(v.exploited_in_wild),
            "is_kev": bool(v.exploited_in_wild),
            "url": v.url,
            "created_at": v.created_at,
        }
        for v in vulns_rows
    ]
    vulnerabilities_by_severity = _group_by_severity(vulns_data)

    prioritizer = RiskPrioritizer()
    risk_rows = (
        db.query(RiskAssessment)
        .filter(RiskAssessment.scan_id == scan_id)
        .order_by(RiskAssessment.risk_score.desc())
        .all()
    )
    if risk_rows:
        prioritized = []
        for ra in risk_rows:
            details = _parse_json(ra.details_json, {})
            prioritized.append(
                {
                    "id": ra.id,
                    "scan_id": ra.scan_id,
                    "finding_id": ra.finding_id,
                    "vulnerability_id": ra.vulnerability_id,
                    "resource_name": ra.resource_name or details.get("resource_name", ""),
                    "rule_id": details.get("rule_id", "N/A"),
                    "title": details.get("title", ""),
                    "severity": details.get("severity", ""),
                    "risk_score": float(ra.risk_score or 0.0),
                    "risk_level": (ra.risk_level or "LOW").upper(),
                    "severity_score": float(ra.severity_score or 0.0),
                    "exposure_score": float(ra.exposure_score or 0.0),
                    "exploitability_score": float(ra.exploitability_score or 0.0),
                    "impact_score": float(ra.impact_score or 0.0),
                    "known_exploit_score": float(ra.known_exploit_score or 0.0),
                    "details": details,
                    "created_at": ra.created_at,
                }
            )
    else:
        prioritized = prioritizer.prioritize_findings(findings_data, vulnerabilities=vulns_data or None)

    risk_summary = prioritizer.generate_risk_summary(prioritized)
    top_10_risks = prioritized[:10]

    remediation_engine = RemediationEngine()
    remediation_list: List[Dict[str, Any]] = []
    for finding in findings_data:
        rule_id = finding.get("rule_id") or ""
        try:
            rec = remediation_engine.get_recommendation(rule_id)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to retrieve remediation for %s: %s", rule_id, exc)
            rec = {}

        if rec:
            remediation_list.append(
                {
                    "rule_id": rule_id,
                    "resource_name": finding.get("resource_name"),
                    "severity": finding.get("severity"),
                    "title": rec.get("title", finding.get("title")),
                    "description": rec.get("description", ""),
                    "impact_description": rec.get("impact_description", ""),
                    "recommendation": rec.get("recommendation", finding.get("remediation", "")),
                    "secure_config_example": rec.get("secure_config_example", ""),
                    "references": rec.get("references", []),
                    "priority": rec.get("priority", finding.get("severity")),
                }
            )
        elif finding.get("remediation"):
            remediation_list.append(
                {
                    "rule_id": rule_id,
                    "resource_name": finding.get("resource_name"),
                    "severity": finding.get("severity"),
                    "title": finding.get("title"),
                    "description": finding.get("description", ""),
                    "recommendation": finding.get("remediation", ""),
                    "priority": finding.get("severity"),
                }
            )

    return {
        "scan": scan_meta,
        "containers": containers_list,
        "kubernetes_resources": k8s_resources,
        "findings": findings_data,
        "findings_by_severity": findings_by_severity,
        "vulnerabilities": vulns_data,
        "vulnerabilities_by_severity": vulnerabilities_by_severity,
        "risk_summary": risk_summary,
        "top_10_risks": top_10_risks,
        "top_risks": top_10_risks,
        "remediations": remediation_list,
        "remediation_recommendations": remediation_list,
    }


def render_html_report(report_data: Dict[str, Any]) -> str:
    """Render a standalone, printable HTML security report."""
    template = _jinja_env.from_string(_HTML_TEMPLATE)
    return template.render(
        **report_data,
        generated_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
    )


def save_json_report(
    report_data: Dict[str, Any],
    scan_id: str,
    output_dir: Optional[Path] = None,
) -> Path:
    """Persist report JSON into ``reports/`` and return the file path."""
    target_dir = output_dir or REPORTS_DIR
    os.makedirs(target_dir, exist_ok=True)
    safe_id = sanitize_scan_id(scan_id)
    out_path = target_dir / f"report_{safe_id}.json"
    out_path.write_text(json.dumps(report_data, indent=2, default=str), encoding="utf-8")
    return out_path


def save_html_report(
    report_data: Dict[str, Any],
    scan_id: str,
    output_dir: Optional[Path] = None,
) -> Path:
    """Persist standalone HTML report into ``reports/`` and return the file path."""
    target_dir = output_dir or REPORTS_DIR
    os.makedirs(target_dir, exist_ok=True)
    safe_id = sanitize_scan_id(scan_id)
    out_path = target_dir / f"report_{safe_id}.html"
    out_path.write_text(render_html_report(report_data), encoding="utf-8")
    return out_path


def list_saved_reports(output_dir: Optional[Path] = None) -> List[Dict[str, Any]]:
    """List previously saved JSON/HTML report files in ``reports/``."""
    target_dir = output_dir or REPORTS_DIR
    if not target_dir.exists():
        return []
    files: List[Dict[str, Any]] = []
    for p in sorted(target_dir.iterdir(), key=lambda x: x.stat().st_mtime, reverse=True):
        if p.is_file() and p.suffix in (".json", ".html"):
            stat = p.stat()
            files.append(
                {
                    "filename": p.name,
                    "format": p.suffix.lstrip("."),
                    "size_bytes": stat.st_size,
                    "modified_at": datetime.fromtimestamp(stat.st_mtime, tz=timezone.utc).isoformat(),
                }
            )
    return files
