"""
Vulnerabilities router – GET /vulnerabilities, GET /vulnerabilities/{id}
"""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import Vulnerability

router = APIRouter()


# ---------------------------------------------------------------------------
# Pydantic response models
# ---------------------------------------------------------------------------


class VulnerabilityOut(BaseModel):
    id: int
    scan_id: int
    container_id: Optional[int] = None
    cve_id: Optional[str] = None
    package_name: Optional[str] = None
    package_version: Optional[str] = None
    fixed_version: Optional[str] = None
    severity: Optional[str] = None
    description: Optional[str] = None
    details: Optional[Dict[str, Any]] = None

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/vulnerabilities", response_model=List[VulnerabilityOut])
def list_vulnerabilities(
    scan_id: Optional[int] = None,
    severity: Optional[str] = None,
    skip: int = 0,
    limit: int = 100,
    db: Session = Depends(get_db),
):
    """List vulnerabilities with optional filters."""
    q = db.query(Vulnerability)
    if scan_id is not None:
        q = q.filter(Vulnerability.scan_id == scan_id)
    if severity is not None:
        q = q.filter(Vulnerability.severity == severity.upper())
    return q.offset(skip).limit(limit).all()


@router.get("/vulnerabilities/{vuln_id}", response_model=VulnerabilityOut)
def get_vulnerability(vuln_id: int, db: Session = Depends(get_db)):
    """Get a single vulnerability by ID."""
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail=f"Vulnerability {vuln_id} not found")
    return vuln
