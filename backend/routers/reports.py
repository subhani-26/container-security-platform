"""
Reports router - GET /reports/{scan_id}
Generates a comprehensive JSON security report for a scan.
"""
from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from database.connection import get_db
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
router = APIRouter()


def _parse_json(raw: Optional[str], default: Any) -> Any:
    if not raw:
        return default
    try:
        return json.loads(raw)
    except (json.JSONDecodeError, TypeError):
        return default


def _group_by_severity(items: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
    """Group serialized dicts into a dict keyed by uppercase severity."""
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    for item in items:
        sev = str(item.get("severity") or "UNKNOWN").upper()
        grouped.setdefault(sev, []).append(item)
    return grouped


@router.get("/reports/{scan_id}")
def generate_report(scan_id: str, db: Session = Depends(get_db)):
    """
    Generate a comprehensive security report for a scan.

    Includes:
    - Scan metadata
    - Container / Kubernetes resource inventory
    - Findings (flat list and grouped by severity)
    - Vulnerabilities (flat list and grouped by severity)
    - Risk summary
    - Top 10 risks
    - Remediation recommendations per finding
    """
    # --- Scan metadata ---
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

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

    # --- Containers & Kubernetes resources ---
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

    # --- Findings ---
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

    # --- Vulnerabilities ---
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

    # --- Risk summary & top 10 risks ---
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
        prioritized = prioritizer.prioritize_findings(findings_data)

    risk_summary = prioritizer.generate_risk_summary(prioritized)
    top_10_risks = prioritized[:10]

    # --- Remediation recommendations per finding ---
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
