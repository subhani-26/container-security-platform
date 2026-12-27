"""
Risk router - GET /risk-summary, GET /risk-assessments
"""
from __future__ import annotations

import json
from datetime import datetime
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import Finding, RiskAssessment
from risk_engine.prioritization import RiskPrioritizer

router = APIRouter()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _parse_json_dict(raw: Optional[str]) -> Dict[str, Any]:
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {}
    except (json.JSONDecodeError, TypeError):
        return {}


def _serialize_risk_assessment(ra: RiskAssessment) -> RiskAssessmentOut:
    return RiskAssessmentOut(
        id=ra.id,
        scan_id=ra.scan_id,
        finding_id=ra.finding_id,
        vulnerability_id=ra.vulnerability_id,
        resource_name=ra.resource_name,
        risk_score=ra.risk_score,
        risk_level=ra.risk_level,
        severity_score=ra.severity_score,
        exposure_score=ra.exposure_score,
        exploitability_score=ra.exploitability_score,
        impact_score=ra.impact_score,
        known_exploit_score=ra.known_exploit_score,
        details=_parse_json_dict(ra.details_json),
        created_at=ra.created_at,
    )


def _ra_to_prioritized_dict(ra: RiskAssessment) -> Dict[str, Any]:
    details = _parse_json_dict(ra.details_json)
    return {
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
    }


# ---------------------------------------------------------------------------
# Pydantic response models
# ---------------------------------------------------------------------------


class RiskAssessmentOut(BaseModel):
    id: int
    scan_id: str
    finding_id: Optional[int] = None
    vulnerability_id: Optional[int] = None
    resource_name: Optional[str] = None
    risk_score: Optional[float] = None
    risk_level: Optional[str] = None
    severity_score: Optional[float] = None
    exposure_score: Optional[float] = None
    exploitability_score: Optional[float] = None
    impact_score: Optional[float] = None
    known_exploit_score: Optional[float] = None
    details: Optional[Dict[str, Any]] = None
    created_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/risk-summary")
def get_risk_summary(scan_id: Optional[str] = None, db: Session = Depends(get_db)):
    """
    Aggregate risk summary. Optionally scoped to a specific scan.

    Uses persisted RiskAssessment rows when available; otherwise scores
    Finding rows dynamically before summarizing.
    """
    prioritizer = RiskPrioritizer()

    ra_q = db.query(RiskAssessment)
    if scan_id is not None:
        ra_q = ra_q.filter(RiskAssessment.scan_id == scan_id)
    ra_rows = ra_q.order_by(RiskAssessment.risk_score.desc()).all()

    if ra_rows:
        prioritized = [_ra_to_prioritized_dict(ra) for ra in ra_rows]
        return prioritizer.generate_risk_summary(prioritized)

    f_q = db.query(Finding)
    if scan_id is not None:
        f_q = f_q.filter(Finding.scan_id == scan_id)
    findings_rows = f_q.all()

    findings_data = [
        {
            "rule_id": f.rule_id,
            "resource_type": f.resource_type,
            "resource_name": f.resource_name,
            "severity": (f.severity or "MEDIUM").upper(),
            "title": f.title,
            "description": f.description,
            "evidence": f.evidence,
            "remediation": f.remediation,
            "category": f.category,
        }
        for f in findings_rows
    ]
    prioritized = prioritizer.prioritize_findings(findings_data)
    return prioritizer.generate_risk_summary(prioritized)


@router.get("/risk-assessments", response_model=List[RiskAssessmentOut])
def list_risk_assessments(
    scan_id: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """List risk assessments, optionally filtered by scan_id."""
    q = db.query(RiskAssessment)
    if scan_id is not None:
        q = q.filter(RiskAssessment.scan_id == scan_id)
    rows = q.order_by(RiskAssessment.risk_score.desc()).offset(skip).limit(limit).all()
    return [_serialize_risk_assessment(row) for row in rows]
