"""
Risk router – GET /risk-summary, GET /risk-assessments
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database.connection import get_db, SessionLocal
from database.models import Finding, RiskAssessment, Container
from risk_engine.prioritization import RiskPrioritizer

router = APIRouter()


# ---------------------------------------------------------------------------
# Pydantic response models
# ---------------------------------------------------------------------------


class RiskAssessmentOut(BaseModel):
    id: int
    scan_id: int
    resource_name: Optional[str] = None
    risk_score: Optional[float] = None
    risk_level: Optional[str] = None
    factors: Optional[Dict[str, Any]] = None
    recommendations: Optional[List[str]] = None

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/risk-summary")
def get_risk_summary(scan_id: Optional[int] = None, db: Session = Depends(get_db)):
    """
    Aggregate risk summary. Optionally scoped to a specific scan.
    Uses RiskPrioritizer.generate_risk_summary() on the findings from DB.
    """
    q = db.query(Finding)
    if scan_id is not None:
        q = q.filter(Finding.scan_id == scan_id)
    findings_rows = q.all()

    # Convert ORM rows to plain dicts for the prioritizer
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

    prioritizer = RiskPrioritizer()
    summary = prioritizer.generate_risk_summary(findings_data)
    return summary


@router.get("/risk-assessments", response_model=List[RiskAssessmentOut])
def list_risk_assessments(
    scan_id: Optional[int] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """List risk assessments, optionally filtered by scan_id."""
    q = db.query(RiskAssessment)
    if scan_id is not None:
        q = q.filter(RiskAssessment.scan_id == scan_id)
    return q.offset(skip).limit(limit).all()
