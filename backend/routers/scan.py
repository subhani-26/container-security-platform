"""
Scan router – POST /scan/docker, POST /scan/kubernetes, GET /scan/{id}, GET /scans
"""
from __future__ import annotations

import traceback
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.orm import Session

from database.connection import SessionLocal, get_db, init_db
from database.models import (
    Container,
    Finding,
    RiskAssessment,
    Scan,
    Vulnerability,
)
from detection.detection_engine import DetectionEngine
from detection.docker_rules import get_all_docker_rules
from detection.kubernetes_rules import get_all_kubernetes_rules
from discovery.docker_discovery import DockerDiscovery
from discovery.kubernetes_discovery import KubernetesDiscovery
from risk_engine.prioritization import RiskPrioritizer

router = APIRouter()

# ---------------------------------------------------------------------------
# Pydantic response models
# ---------------------------------------------------------------------------


class ScanResponse(BaseModel):
    scan_id: int
    status: str
    message: str


class ScanSummary(BaseModel):
    id: int
    type: str
    status: str
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    total_containers: Optional[int] = 0
    total_findings: Optional[int] = 0
    total_vulnerabilities: Optional[int] = 0

    class Config:
        from_attributes = True


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _save_containers(db: Session, scan_id: int, configs: list) -> dict[str, int]:
    """Persist container configs and return a mapping name->id."""
    name_to_id: dict[str, int] = {}
    for cfg in configs:
        name = cfg.get("name") or cfg.get("metadata", {}).get("name", "unknown")
        c = Container(
            scan_id=scan_id,
            name=name,
            image=cfg.get("image") or cfg.get("spec", {}).get("containers", [{}])[0].get("image", ""),
            config=cfg,
            status="running",
        )
        db.add(c)
        db.flush()
        name_to_id[name] = c.id
    return name_to_id


def _save_findings(db: Session, scan_id: int, findings_data: list, name_to_id: dict) -> None:
    for f in findings_data:
        container_name = f.get("container_name") or f.get("resource_name", "")
        container_id = name_to_id.get(container_name)
        finding = Finding(
            scan_id=scan_id,
            container_id=container_id,
            rule_id=f.get("rule_id", ""),
            rule_name=f.get("rule_name", ""),
            severity=f.get("severity", "UNKNOWN"),
            description=f.get("description", ""),
            details=f.get("details", {}),
        )
        db.add(finding)


def _save_risk_assessments(db: Session, scan_id: int, risk_data: list) -> None:
    for r in risk_data:
        ra = RiskAssessment(
            scan_id=scan_id,
            resource_name=r.get("resource_name", ""),
            risk_score=r.get("risk_score", 0.0),
            risk_level=r.get("risk_level", "LOW"),
            factors=r.get("factors", {}),
            recommendations=r.get("recommendations", []),
        )
        db.add(ra)


# ---------------------------------------------------------------------------
# Background jobs
# ---------------------------------------------------------------------------


def _run_docker_scan(scan_id: int) -> None:
    db = SessionLocal()
    try:
        # Discovery
        discovery = DockerDiscovery()
        configs = discovery.get_all_container_configs()

        # Detection
        engine = DetectionEngine(rules=get_all_docker_rules())
        findings_data = engine.analyze(configs)

        # Risk scoring
        prioritizer = RiskPrioritizer()
        risk_data = prioritizer.prioritize_findings(findings_data, configs)

        # Persist
        name_to_id = _save_containers(db, scan_id, configs)
        _save_findings(db, scan_id, findings_data, name_to_id)
        _save_risk_assessments(db, scan_id, risk_data)

        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = "completed"
            scan.completed_at = _utcnow()
        db.commit()
    except Exception:
        db.rollback()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = "failed"
            scan.completed_at = _utcnow()
            db.commit()
        traceback.print_exc()
    finally:
        db.close()


def _run_kubernetes_scan(scan_id: int) -> None:
    db = SessionLocal()
    try:
        # Discovery
        discovery = KubernetesDiscovery()
        configs = discovery.get_all_resource_configs()

        # Detection
        engine = DetectionEngine(rules=get_all_kubernetes_rules())
        findings_data = engine.analyze(configs)

        # Risk scoring
        prioritizer = RiskPrioritizer()
        risk_data = prioritizer.prioritize_findings(findings_data, configs)

        # Persist
        name_to_id = _save_containers(db, scan_id, configs)
        _save_findings(db, scan_id, findings_data, name_to_id)
        _save_risk_assessments(db, scan_id, risk_data)

        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = "completed"
            scan.completed_at = _utcnow()
        db.commit()
    except Exception:
        db.rollback()
        scan = db.query(Scan).filter(Scan.id == scan_id).first()
        if scan:
            scan.status = "failed"
            scan.completed_at = _utcnow()
            db.commit()
        traceback.print_exc()
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post("/scan/docker", response_model=ScanResponse, status_code=202)
def trigger_docker_scan(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    """Trigger an asynchronous Docker container security scan."""
    scan = Scan(type="docker", status="running", started_at=_utcnow())
    db.add(scan)
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(_run_docker_scan, scan.id)
    return ScanResponse(scan_id=scan.id, status="running", message="Docker scan started")


@router.post("/scan/kubernetes", response_model=ScanResponse, status_code=202)
def trigger_kubernetes_scan(background_tasks: BackgroundTasks, db: Session = Depends(get_db)):
    """Trigger an asynchronous Kubernetes resource security scan."""
    scan = Scan(type="kubernetes", status="running", started_at=_utcnow())
    db.add(scan)
    db.commit()
    db.refresh(scan)
    background_tasks.add_task(_run_kubernetes_scan, scan.id)
    return ScanResponse(scan_id=scan.id, status="running", message="Kubernetes scan started")


@router.get("/scan/{scan_id}", response_model=ScanSummary)
def get_scan(scan_id: int, db: Session = Depends(get_db)):
    """Get the status and summary of a specific scan."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    total_containers = db.query(Container).filter(Container.scan_id == scan_id).count()
    total_findings = db.query(Finding).filter(Finding.scan_id == scan_id).count()
    total_vulnerabilities = db.query(Vulnerability).filter(Vulnerability.scan_id == scan_id).count()

    return ScanSummary(
        id=scan.id,
        type=scan.type,
        status=scan.status,
        started_at=scan.started_at,
        completed_at=scan.completed_at,
        total_containers=total_containers,
        total_findings=total_findings,
        total_vulnerabilities=total_vulnerabilities,
    )


@router.get("/scans", response_model=List[ScanSummary])
def list_scans(db: Session = Depends(get_db)):
    """List all scans with their summary totals."""
    scans = db.query(Scan).order_by(Scan.id.desc()).all()
    result = []
    for scan in scans:
        total_containers = db.query(Container).filter(Container.scan_id == scan.id).count()
        total_findings = db.query(Finding).filter(Finding.scan_id == scan.id).count()
        total_vulnerabilities = db.query(Vulnerability).filter(Vulnerability.scan_id == scan.id).count()
        result.append(
            ScanSummary(
                id=scan.id,
                type=scan.type,
                status=scan.status,
                started_at=scan.started_at,
                completed_at=scan.completed_at,
                total_containers=total_containers,
                total_findings=total_findings,
                total_vulnerabilities=total_vulnerabilities,
            )
        )
    return result
