"""
Reports router – GET /reports/{scan_id}
Generates a comprehensive JSON security report for a completed scan.
"""
from __future__ import annotations

from typing import Any, Dict, List

from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import Container, Finding, RiskAssessment, Scan, Vulnerability
from remediation.recommendations import RemediationEngine
from risk_engine.prioritization import RiskPrioritizer

router = APIRouter()


def _group_by_severity(rows: list, severity_attr: str = "severity") -> Dict[str, List[Dict]]:
    """Group ORM rows into a dict keyed by severity."""
    grouped: Dict[str, List[Dict]] = {}
    for row in rows:
        sev = getattr(row, severity_attr, "UNKNOWN") or "UNKNOWN"
        grouped.setdefault(sev, []).append(
            {c.name: getattr(row, c.name) for c in row.__table__.columns}
        )
    return grouped


@router.get("/reports/{scan_id}")
def generate_report(scan_id: int, db: Session = Depends(get_db)):
    """
    Generate a comprehensive security report for a scan.

    Includes:
    - Scan metadata
    - Container list
    - Findings grouped by severity
    - Vulnerabilities grouped by severity
    - Risk summary
    - Top 10 risks
    - Remediation recommendations per finding
    """
    # --- Scan metadata ---
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    scan_meta = {c.name: getattr(scan, c.name) for c in scan.__table__.columns}

    # --- Containers ---
    containers = db.query(Container).filter(Container.scan_id == scan_id).all()
    containers_list = [
        {c.name: getattr(container, c.name) for c in container.__table__.columns}
        for container in containers
    ]

    # --- Findings ---
    findings_rows = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    findings_by_severity = _group_by_severity(findings_rows)

    # Build plain dicts for downstream engines
    findings_data = [
        {
            "rule_id": f.rule_id,
            "rule_name": f.rule_name,
            "severity": f.severity,
            "description": f.description,
            "details": f.details or {},
            "container_id": f.container_id,
            "scan_id": f.scan_id,
        }
        for f in findings_rows
    ]

    # --- Vulnerabilities ---
    vulns_rows = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).all()
    vulnerabilities_by_severity = _group_by_severity(vulns_rows)

    # --- Risk summary & top 10 risks ---
    prioritizer = RiskPrioritizer()
    risk_summary = prioritizer.generate_risk_summary(findings_data)

    risk_assessments = (
        db.query(RiskAssessment)
        .filter(RiskAssessment.scan_id == scan_id)
        .order_by(RiskAssessment.risk_score.desc())
        .limit(10)
        .all()
    )
    top_10_risks = [
        {c.name: getattr(ra, c.name) for c in ra.__table__.columns}
        for ra in risk_assessments
    ]

    # --- Remediation recommendations per finding ---
    remediation_engine = RemediationEngine()
    remediation_map: List[Dict[str, Any]] = []
    for finding in findings_data:
        try:
            recommendations = remediation_engine.get_recommendations(finding)
        except Exception:
            recommendations = []
        remediation_map.append(
            {
                "rule_id": finding.get("rule_id"),
                "rule_name": finding.get("rule_name"),
                "severity": finding.get("severity"),
                "recommendations": recommendations,
            }
        )

    return {
        "scan": scan_meta,
        "containers": containers_list,
        "findings_by_severity": findings_by_severity,
        "vulnerabilities_by_severity": vulnerabilities_by_severity,
        "risk_summary": risk_summary,
        "top_10_risks": top_10_risks,
        "remediation_recommendations": remediation_map,
    }
