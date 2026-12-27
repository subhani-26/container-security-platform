"""
Scan orchestration service.

Coordinates the full scan pipeline: discovery -> detection -> risk assessment
-> remediation -> persistence.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

from sqlalchemy.orm import Session

from database.models import (
    Container,
    Finding,
    KubernetesResource,
    Remediation as RemediationRecord,
    RiskAssessment,
    Scan,
)
from detection.detection_engine import DetectionEngine
from detection.docker_rules import get_all_docker_rules
from detection.kubernetes_rules import get_all_kubernetes_rules
from discovery.docker_discovery import DockerDiscovery
from discovery.kubernetes_discovery import KubernetesDiscovery
from remediation.recommendations import RemediationEngine
from risk_engine.prioritization import RiskPrioritizer

logger = logging.getLogger(__name__)


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _split_image_tag(image: str) -> tuple[str, str]:
    """Split an image reference into (image_name, tag)."""
    if not image:
        return "", ""
    # Handle digests or registries with ports
    last_slash = image.rfind("/")
    last_colon = image.rfind(":")
    if last_colon > last_slash:
        return image[:last_colon], image[last_colon + 1 :]
    return image, ""


class ScanService:
    """Orchestrate security assessment scans."""

    def __init__(self) -> None:
        self.risk_prioritizer = RiskPrioritizer()
        self.remediation_engine = RemediationEngine()

    # ------------------------------------------------------------------ #
    # Docker scan
    # ------------------------------------------------------------------ #
    def run_docker_scan(self, db: Session, scan_id: Optional[str] = None) -> dict:
        """Run a full Docker security assessment pipeline.

        If ``scan_id`` is provided, updates that existing Scan record;
        otherwise creates a new Scan record.
        """
        scan = self._get_or_create_scan(db, scan_type="docker", scan_id=scan_id)
        active_scan_id = scan.id

        try:
            # 1. Discovery
            discovery = DockerDiscovery()
            if not discovery.is_connected():
                self._mark_scan_failed(db, scan, "Cannot connect to Docker Engine")
                return {
                    "scan_id": active_scan_id,
                    "status": "failed",
                    "error": "Docker not available",
                }

            inventory = discovery.discover_all()
            containers = inventory.get("containers", [])
            configs = list(inventory.get("container_configs", []))

            # Fallback if discover_all returned containers without configs
            if containers and not configs:
                for c in containers:
                    cid = c.get("full_id") or c.get("id", "")
                    if not cid:
                        continue
                    try:
                        cfg = discovery.get_container_config(cid)
                        if "error" not in cfg:
                            configs.append(cfg)
                    except Exception as exc:  # noqa: BLE001
                        logger.warning("Failed to get config for %s: %s", c.get("name"), exc)

            # Index configs by container name for enrichment & risk scoring
            configs_by_name: dict[str, dict[str, Any]] = {}
            for cfg in configs:
                cname = cfg.get("container_name") or cfg.get("name") or ""
                if cname:
                    configs_by_name[cname] = cfg

            # 2. Store containers (merged with full security config)
            self._store_containers(db, active_scan_id, containers, configs_by_name)

            # 3. Run detection engine
            engine = DetectionEngine(get_all_docker_rules())
            findings = engine.run_assessment(configs)

            # 4. Store findings and keep references for FK linking
            finding_map = self._store_findings(db, active_scan_id, findings, "docker")

            # 5. Risk assessment (with real configs for exposure/impact scoring)
            prioritized = self.risk_prioritizer.prioritize_findings(
                findings, configs=configs_by_name
            )
            self._store_risk_assessments(db, active_scan_id, prioritized, finding_map)

            # 6. Remediation recommendations
            remediations = self.remediation_engine.get_recommendations_for_findings(findings)
            self._store_remediations(db, remediations, finding_map)

            # 7. Finalise scan record
            summary = engine.get_summary(findings)
            scan.status = "completed"
            scan.completed_at = _utcnow()
            scan.total_containers = len(containers)
            scan.total_findings = len(findings)
            scan.total_vulnerabilities = 0
            scan.summary_json = json.dumps(summary)
            db.commit()

            return {
                "scan_id": active_scan_id,
                "status": "completed",
                "containers": len(containers),
                "findings": len(findings),
                "summary": summary,
            }

        except Exception as exc:  # noqa: BLE001
            logger.exception("Docker scan %s failed", active_scan_id)
            db.rollback()
            scan = db.query(Scan).filter(Scan.id == active_scan_id).first()
            if scan is not None:
                self._mark_scan_failed(db, scan, str(exc))
            return {"scan_id": active_scan_id, "status": "failed", "error": str(exc)}

    # ------------------------------------------------------------------ #
    # Kubernetes scan
    # ------------------------------------------------------------------ #
    def run_kubernetes_scan(
        self,
        db: Session,
        namespace: str = "default",
        scan_id: Optional[str] = None,
    ) -> dict:
        """Run a full Kubernetes security assessment pipeline.

        If ``scan_id`` is provided, updates that existing Scan record;
        otherwise creates a new Scan record.
        """
        scan = self._get_or_create_scan(db, scan_type="kubernetes", scan_id=scan_id)
        active_scan_id = scan.id

        try:
            # 1. Discovery
            discovery = KubernetesDiscovery()
            if not discovery.is_connected():
                self._mark_scan_failed(db, scan, "Cannot connect to Kubernetes cluster")
                return {
                    "scan_id": active_scan_id,
                    "status": "failed",
                    "error": "K8s not available",
                }

            inventory = discovery.discover_all(namespace=namespace)

            # Collect all resources including RBAC & network policies
            all_resources: list[dict] = []
            for key, default_type in (
                ("pods", "pod"),
                ("deployments", "deployment"),
                ("services", "service"),
                ("namespaces", "namespace"),
            ):
                for item in inventory.get(key, []):
                    item_copy = dict(item)
                    item_copy.setdefault("resource_type", default_type)
                    all_resources.append(item_copy)

            rbac = inventory.get("rbac", {}) or {}
            for rbac_key, default_type in (
                ("roles", "role"),
                ("cluster_roles", "clusterrole"),
                ("role_bindings", "rolebinding"),
                ("cluster_role_bindings", "clusterrolebinding"),
            ):
                for item in rbac.get(rbac_key, []):
                    item_copy = dict(item)
                    item_copy.setdefault("resource_type", default_type)
                    all_resources.append(item_copy)

            for item in inventory.get("network_policies", []):
                item_copy = dict(item)
                item_copy.setdefault("resource_type", "networkpolicy")
                all_resources.append(item_copy)

            # 2. Store K8s resources
            self._store_k8s_resources(db, active_scan_id, all_resources)

            # Index configs by resource name for risk scoring
            configs_by_name: dict[str, dict[str, Any]] = {}
            for res in all_resources:
                rname = res.get("name") or ""
                if rname:
                    configs_by_name[rname] = res

            # 3. Detection
            engine = DetectionEngine(get_all_kubernetes_rules())
            findings = engine.run_assessment(all_resources)

            # 4. Store findings
            finding_map = self._store_findings(db, active_scan_id, findings, "kubernetes")

            # 5. Risk assessment
            prioritized = self.risk_prioritizer.prioritize_findings(
                findings, configs=configs_by_name
            )
            self._store_risk_assessments(db, active_scan_id, prioritized, finding_map)

            # 6. Remediation
            remediations = self.remediation_engine.get_recommendations_for_findings(findings)
            self._store_remediations(db, remediations, finding_map)

            # 7. Finalise scan
            summary = engine.get_summary(findings)
            scan.status = "completed"
            scan.completed_at = _utcnow()
            scan.total_containers = len(inventory.get("pods", []))
            scan.total_findings = len(findings)
            scan.total_vulnerabilities = 0
            scan.summary_json = json.dumps(summary)
            db.commit()

            return {
                "scan_id": active_scan_id,
                "status": "completed",
                "resources": len(all_resources),
                "findings": len(findings),
                "summary": summary,
            }

        except Exception as exc:  # noqa: BLE001
            logger.exception("Kubernetes scan %s failed", active_scan_id)
            db.rollback()
            scan = db.query(Scan).filter(Scan.id == active_scan_id).first()
            if scan is not None:
                self._mark_scan_failed(db, scan, str(exc))
            return {"scan_id": active_scan_id, "status": "failed", "error": str(exc)}

    # ------------------------------------------------------------------ #
    # Scan lifecycle helpers
    # ------------------------------------------------------------------ #
    def _get_or_create_scan(
        self, db: Session, scan_type: str, scan_id: Optional[str] = None
    ) -> Scan:
        if scan_id:
            existing = db.query(Scan).filter(Scan.id == scan_id).first()
            if existing is not None:
                existing.status = "running"
                db.commit()
                return existing
        scan = Scan(
            id=scan_id or str(uuid.uuid4()),
            scan_type=scan_type,
            status="running",
            started_at=_utcnow(),
        )
        db.add(scan)
        db.commit()
        db.refresh(scan)
        return scan

    @staticmethod
    def _mark_scan_failed(db: Session, scan: Scan, error_message: str) -> None:
        scan.status = "failed"
        scan.completed_at = _utcnow()
        scan.summary_json = json.dumps({"error": error_message})
        db.commit()

    # ------------------------------------------------------------------ #
    # Storage helpers
    # ------------------------------------------------------------------ #
    def _store_containers(
        self,
        db: Session,
        scan_id: str,
        containers: list[dict],
        configs_by_name: Optional[dict[str, dict[str, Any]]] = None,
    ) -> None:
        configs_by_name = configs_by_name or {}
        for c in containers:
            name = c.get("name", "")
            cfg = configs_by_name.get(name, {})
            merged = {**c, **cfg}
            raw_image = merged.get("image", "")
            image_name, parsed_tag = _split_image_tag(raw_image)
            tag = merged.get("tag") or parsed_tag

            record = Container(
                scan_id=scan_id,
                container_id=merged.get("full_id") or merged.get("id") or merged.get("container_id", ""),
                name=name,
                image=image_name or raw_image,
                tag=tag,
                status=c.get("status", ""),
                network_mode=str(merged.get("network_mode", "")),
                privileged=bool(merged.get("privileged", False)),
                pid_mode=str(merged.get("pid_mode", "")),
                user=str(merged.get("user", "")),
                capabilities_json=json.dumps(merged.get("capabilities", {})),
                ports_json=json.dumps(merged.get("ports", {})),
                mounts_json=json.dumps(merged.get("mounts", [])),
                labels_json=json.dumps(merged.get("labels") or {}),
                raw_config_json=json.dumps(merged, default=str),
            )
            db.add(record)
        db.commit()

    def _store_k8s_resources(
        self, db: Session, scan_id: str, resources: list[dict]
    ) -> None:
        for r in resources:
            status_val = r.get("status", "")
            if not isinstance(status_val, str):
                status_val = json.dumps(status_val, default=str)
            record = KubernetesResource(
                scan_id=scan_id,
                resource_type=r.get("resource_type", "unknown"),
                name=r.get("name", ""),
                namespace=r.get("namespace", ""),
                labels_json=json.dumps(r.get("labels") or {}, default=str),
                annotations_json=json.dumps(r.get("annotations") or {}, default=str),
                spec_json=json.dumps(r.get("spec") or {}, default=str),
                status_field=status_val[:50],
                raw_config_json=json.dumps(r, default=str),
            )
            db.add(record)
        db.commit()

    def _store_findings(
        self,
        db: Session,
        scan_id: str,
        findings: list[dict],
        scan_type: str,
    ) -> dict[tuple[str, str], int]:
        finding_map: dict[tuple[str, str], int] = {}
        for f in findings:
            rule_id = f.get("rule_id", "")
            resource_name = f.get("resource_name", f.get("container_name", ""))
            severity = str(f.get("severity", "MEDIUM")).upper()
            record = Finding(
                scan_id=scan_id,
                rule_id=rule_id,
                resource_type=f.get("resource_type", scan_type),
                resource_name=resource_name,
                severity=severity,
                title=f.get("title", ""),
                description=f.get("description", ""),
                evidence=str(f.get("evidence", "")) if f.get("evidence") is not None else "",
                remediation=f.get("remediation", ""),
                category=f.get("category", scan_type),
            )
            db.add(record)
            db.flush()
            if rule_id and (rule_id, resource_name) not in finding_map:
                finding_map[(rule_id, resource_name)] = record.id
        db.commit()
        return finding_map

    def _store_risk_assessments(
        self,
        db: Session,
        scan_id: str,
        assessments: list[dict],
        finding_map: Optional[dict[tuple[str, str], int]] = None,
    ) -> None:
        finding_map = finding_map or {}
        for a in assessments:
            resource_name = a.get("resource_name", "")
            rule_id = a.get("rule_id", "")
            finding_id = finding_map.get((rule_id, resource_name))
            record = RiskAssessment(
                scan_id=scan_id,
                finding_id=finding_id,
                resource_name=resource_name,
                risk_score=a.get("risk_score", 0.0),
                risk_level=str(a.get("risk_level", "LOW")).upper(),
                severity_score=a.get("severity_score", 0.0),
                exposure_score=a.get("exposure_score", 0.0),
                exploitability_score=a.get("exploitability_score", 0.0),
                impact_score=a.get("impact_score", 0.0),
                known_exploit_score=a.get("known_exploit_score", 0.0),
                details_json=json.dumps(a, default=str),
            )
            db.add(record)
        db.commit()

    def _store_remediations(
        self,
        db: Session,
        remediations: list[dict],
        finding_map: Optional[dict[tuple[str, str], int]] = None,
    ) -> None:
        finding_map = finding_map or {}
        for r in remediations:
            rule_id = r.get("rule_id", "")
            resource_name = r.get("resource_name", "")
            finding_id = finding_map.get((rule_id, resource_name))
            record = RemediationRecord(
                finding_id=finding_id,
                rule_id=rule_id,
                title=r.get("title", ""),
                description=r.get("description", ""),
                impact_description=r.get("impact_description", ""),
                recommendation=r.get("recommendation", ""),
                secure_config_example=r.get("secure_config_example", ""),
                references_json=json.dumps(r.get("references", [])),
                priority=str(r.get("priority", "MEDIUM")).upper(),
            )
            db.add(record)
        db.commit()
