"""
Vulnerabilities router - GET /vulnerabilities, GET /vulnerabilities/{id}
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func
from sqlalchemy.orm import Session

from database.connection import get_db
from database.models import Vulnerability

router = APIRouter()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _serialize_vulnerability(vuln: Vulnerability) -> VulnerabilityOut:
    return VulnerabilityOut(
        id=vuln.id,
        scan_id=vuln.scan_id,
        container_name=vuln.container_name,
        package_name=vuln.package_name,
        installed_version=vuln.installed_version,
        fixed_version=vuln.fixed_version,
        cve_id=vuln.cve_id,
        severity=vuln.severity,
        cvss_score=vuln.cvss_score,
        description=vuln.description,
        source=vuln.source,
        exploited_in_wild=bool(vuln.exploited_in_wild),
        is_kev=bool(vuln.exploited_in_wild),
        url=vuln.url,
        created_at=vuln.created_at,
    )


# ---------------------------------------------------------------------------
# Pydantic response models
# ---------------------------------------------------------------------------


class VulnerabilityOut(BaseModel):
    id: int
    scan_id: str
    container_name: Optional[str] = None
    package_name: Optional[str] = None
    installed_version: Optional[str] = None
    fixed_version: Optional[str] = None
    cve_id: Optional[str] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    description: Optional[str] = None
    source: Optional[str] = None
    exploited_in_wild: bool = False
    is_kev: bool = False
    url: Optional[str] = None
    created_at: Optional[datetime] = None


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/vulnerabilities", response_model=List[VulnerabilityOut])
def list_vulnerabilities(
    scan_id: Optional[str] = None,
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
        q = q.filter(func.upper(Vulnerability.severity) == severity.upper())
    rows = q.offset(skip).limit(limit).all()
    return [_serialize_vulnerability(row) for row in rows]


@router.get("/vulnerabilities/{vuln_id}", response_model=VulnerabilityOut)
def get_vulnerability(vuln_id: int, db: Session = Depends(get_db)):
    """Get a single vulnerability by ID."""
    vuln = db.query(Vulnerability).filter(Vulnerability.id == vuln_id).first()
    if not vuln:
        raise HTTPException(status_code=404, detail=f"Vulnerability {vuln_id} not found")
    return _serialize_vulnerability(vuln)
