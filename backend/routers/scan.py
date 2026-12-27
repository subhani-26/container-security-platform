"""
Scan router - POST /scan/docker, POST /scan/kubernetes, GET /scan/{id}, GET /scans
"""
from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session

from backend.services.scan_service import ScanService
from database.connection import SessionLocal, get_db
from database.models import (
    Container,
    Finding,
    KubernetesResource,
    Scan,
    Vulnerability,
)

logger = logging.getLogger(__name__)
router = APIRouter()

# ---------------------------------------------------------------------------
# Pydantic response models
# ---------------------------------------------------------------------------


class ScanResponse(BaseModel):
    scan_id: str
    status: str
    message: str


class ScanSummary(BaseModel):
    id: str
    scan_type: str
    type: str
    status: str
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    total_containers: int = 0
    total_findings: int = 0
    total_vulnerabilities: int = 0
    summary: Optional[Dict[str, Any]] = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _parse_json_dict(raw: Optional[str]) -> Optional[Dict[str, Any]]:
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None
    except (json.JSONDecodeError, TypeError):
        return None


def _build_scan_summary(db: Session, scan: Scan) -> ScanSummary:
    if scan.scan_type == "kubernetes":
        total_containers = (
            db.query(KubernetesResource)
            .filter(
                KubernetesResource.scan_id == scan.id,
                KubernetesResource.resource_type == "pod",
            )
            .count()
        )
    else:
        total_containers = db.query(Container).filter(Container.scan_id == scan.id).count()

    total_findings = db.query(Finding).filter(Finding.scan_id == scan.id).count()
    total_vulnerabilities = (
        db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).count()
    )

    return ScanSummary(
        id=scan.id,
        scan_type=scan.scan_type,
        type=scan.scan_type,
        status=scan.status,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        total_containers=total_containers or (scan.total_containers or 0),
        total_findings=total_findings or (scan.total_findings or 0),
        total_vulnerabilities=total_vulnerabilities or (scan.total_vulnerabilities or 0),
        summary=_parse_json_dict(scan.summary_json),
    )


# ---------------------------------------------------------------------------
# Background jobs
# ---------------------------------------------------------------------------


def _run_docker_scan_task(scan_id: str, include_vulnerabilities: bool = True) -> None:
    db = SessionLocal()
    try:
        service = ScanService()
        service.run_docker_scan(
            db,
            scan_id=scan_id,
            include_vulnerabilities=include_vulnerabilities,
        )
    except Exception:  # noqa: BLE001
        logger.exception("Background Docker scan task failed for scan %s", scan_id)
        db.rollback()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan is not None:
            scan.status = "failed"
            scan.completed_at = _utcnow()
            db.commit()
    finally:
        db.close()


def _run_kubernetes_scan_task(scan_id: str, namespace: str) -> None:
    db = SessionLocal()
    try:
        service = ScanService()
        service.run_kubernetes_scan(db, namespace=namespace, scan_id=scan_id)
    except Exception:  # noqa: BLE001
        logger.exception("Background Kubernetes scan task failed for scan %s", scan_id)
        db.rollback()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan is not None:
            scan.status = "failed"
            scan.completed_at = _utcnow()
            db.commit()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post("/scan/docker", response_model=ScanResponse, status_code=202)
def trigger_docker_scan(
    background_tasks: BackgroundTasks,
    include_vulnerabilities: bool = Query(
        default=True,
        description="Extract installed packages and correlate with NVD/OSV/CISA KEV",
    ),
    db: Session = Depends(get_db),
):
    """Trigger an asynchronous Docker container security scan."""
    scan = Scan(
        id=str(uuid.uuid4()),
        scan_type="docker",
        status="running",
        started_at=_utcnow(),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(_run_docker_scan_task, scan.id, include_vulnerabilities)
    return ScanResponse(scan_id=scan.id, status="running", message="Docker scan started")


@router.post("/scan/kubernetes", response_model=ScanResponse, status_code=202)
def trigger_kubernetes_scan(
    background_tasks: BackgroundTasks,
    namespace: str = Query(default="default", description="Target Kubernetes namespace"),
    db: Session = Depends(get_db),
):
    """Trigger an asynchronous Kubernetes resource security scan."""
    scan = Scan(
        id=str(uuid.uuid4()),
        scan_type="kubernetes",
        status="running",
        started_at=_utcnow(),
    )
    db.add(scan)
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(_run_kubernetes_scan_task, scan.id, namespace)
    return ScanResponse(
        scan_id=scan.id,
        status="running",
        message=f"Kubernetes scan started for namespace '{namespace}'",
    )


@router.get("/scan/{scan_id}", response_model=ScanSummary)
def get_scan(scan_id: str, db: Session = Depends(get_db)):
    """Get the status and summary of a specific scan."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    return _build_scan_summary(db, scan)


@router.get("/scans", response_model=List[ScanSummary])
def list_scans(db: Session = Depends(get_db)):
    """List all scans with their summary totals."""
    scans = db.query(Scan).order_by(Scan.started_at.desc()).all()
    return [_build_scan_summary(db, scan) for scan in scans]
