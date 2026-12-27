"""
Findings router - GET /findings, GET /findings/{id}
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import Finding

router = APIRouter()


# ---------------------------------------------------------------------------
# Pydantic response models
# ---------------------------------------------------------------------------


class FindingOut(BaseModel):
    id: int
    scan_id: str
    rule_id: Optional[str] = None
    resource_type: Optional[str] = None
    resource_name: Optional[str] = None
    severity: Optional[str] = None
    title: Optional[str] = None
    description: Optional[str] = None
    evidence: Optional[str] = None
    remediation: Optional[str] = None
    category: Optional[str] = None
    created_at: Optional[datetime] = None

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/findings", response_model=List[FindingOut])
def list_findings(
    scan_id: Optional[str] = None,
    severity: Optional[str] = None,
    rule_id: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """List findings with optional filters."""
    q = db.query(Finding)
    if scan_id is not None:
        q = q.filter(Finding.scan_id == scan_id)
    if severity is not None:
        q = q.filter(func.upper(Finding.severity) == severity.upper())
    if rule_id is not None:
        q = q.filter(Finding.rule_id == rule_id)
    return q.offset(skip).limit(limit).all()


@router.get("/findings/{finding_id}", response_model=FindingOut)
def get_finding(finding_id: int, db: Session = Depends(get_db)):
    """Get a single finding by ID."""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if not finding:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")
    return finding
