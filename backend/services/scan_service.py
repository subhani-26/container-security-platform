"""
Scan orchestration service.

Coordinates the full scan pipeline: discovery → detection → vulnerability →
risk assessment → remediation.
"""

from __future__ import annotations

import json
import uuid
import logging
from datetime import datetime
from typing import Any

from sqlalchemy.orm import Session

from database.models import (
    Scan,
    Container,
    KubernetesResource,
    Finding,
    Vulnerability,
    RiskAssessment,
    Remediation as RemediationRecord,
)
from discovery.docker_discovery import DockerDiscovery
from discovery.kubernetes_discovery import KubernetesDiscovery
from detection.docker_rules import get_all_docker_rules
from detection.kubernetes_rules import get_all_kubernetes_rules
from detection.detection_engine import DetectionEngine
from risk_engine.scoring import RiskScorer
from risk_engine.prioritization import RiskPrioritizer
from remediation.recommendations import RemediationEngine

logger = logging.getLogger(__name__)


class ScanService:
    """Orchestrate security assessment scans."""

    def __init__(self) -> None:
        self.risk_scorer = RiskScorer()
        self.risk_prioritizer = RiskPrioritizer()
        self.remediation_engine = RemediationEngine()

    # ------------------------------------------------------------------ #
    # Docker scan
    # ------------------------------------------------------------------ #
    def run_docker_scan(self, db: Session) -> dict:
        """Run a full Docker security assessment pipeline."""
        scan_id = str(uuid.uuid4())
        scan = Scan(id=scan_id, scan_type="docker", status="running")
        db.add(scan)
        db.commit()

        try:
            # 1. Discovery
            discovery = DockerDiscovery()
            if not discovery.is_connected():
                scan.status = "failed"
                scan.summary_json = json.dumps({"error": "Cannot connect to Docker Engine"})
                db.commit()
                return {"scan_id": scan_id, "status": "failed", "error": "Docker not available"}

            inventory = discovery.discover_all()
            containers = inventory.get("containers", [])

            # 2. Store containers
            self._store_containers(db, scan_id, containers)

            # 3. Collect configs & run detection
            configs = []
            for c in containers:
                try:
                    cfg = discovery.get_container_config(c.get("id", ""))
                    configs.append(cfg)
                except Exception as e:
                    logger.warning("Failed to get config for %s: %s", c.get("name"), e)

            engine = DetectionEngine(get_all_docker_rules())
            findings = engine.run_assessment(configs)

            # 4. Store findings
            self._store_findings(db, scan_id, findings, "docker")

            # 5. Risk assessment
            prioritized = self.risk_prioritizer.prioritize_findings(findings)
            self._store_risk_assessments(db, scan_id, prioritized)

            # 6. Remediation
            remediation_report = self.remediation_engine.generate_remediation_report(findings)
            self._store_remediations(db, scan_id, remediation_report)

            # 7. Update scan record
            summary = engine.get_summary(findings)
            scan.status = "completed"
            scan.completed_at = datetime.utcnow()
            scan.total_containers = len(containers)
            scan.total_findings = len(findings)
            scan.summary_json = json.dumps(summary)
            db.commit()

            return {
                "scan_id": scan_id,
                "status": "completed",
                "containers": len(containers),
                "findings": len(findings),
                "summary": summary,
            }

        except Exception as exc:
            logger.exception("Docker scan failed")
            scan.status = "failed"
            scan.summary_json = json.dumps({"error": str(exc)})
            db.commit()
            return {"scan_id": scan_id, "status": "failed", "error": str(exc)}

    # ------------------------------------------------------------------ #
    # Kubernetes scan
    # ------------------------------------------------------------------ #
    def run_kubernetes_scan(self, db: Session, namespace: str = "default") -> dict:
        """Run a full Kubernetes security assessment pipeline."""
        scan_id = str(uuid.uuid4())
        scan = Scan(id=scan_id, scan_type="kubernetes", status="running")
        db.add(scan)
        db.commit()

        try:
            # 1. Discovery
            discovery = KubernetesDiscovery()
            if not discovery.is_connected():
                scan.status = "failed"
                scan.summary_json = json.dumps({"error": "Cannot connect to Kubernetes cluster"})
                db.commit()
                return {"scan_id": scan_id, "status": "failed", "error": "K8s not available"}

            inventory = discovery.discover_all(namespace=namespace)

            # 2. Store K8s resources
            all_resources: list[dict] = []
            for key in ("pods", "deployments", "services", "namespaces"):
                all_resources.extend(inventory.get(key, []))
            self._store_k8s_resources(db, scan_id, all_resources)

            # 3. Detection
            configs = all_resources.copy()
            # Add RBAC resources
            rbac = inventory.get("rbac", {})
            for rbac_key in ("roles", "cluster_roles", "role_bindings", "cluster_role_bindings"):
                configs.extend(rbac.get(rbac_key, []))
            # Add network policies
            configs.extend(inventory.get("network_policies", []))

            engine = DetectionEngine(get_all_kubernetes_rules())
            findings = engine.run_assessment(configs)

            # 4. Store findings
            self._store_findings(db, scan_id, findings, "kubernetes")

            # 5. Risk assessment
            prioritized = self.risk_prioritizer.prioritize_findings(findings)
            self._store_risk_assessments(db, scan_id, prioritized)

            # 6. Remediation
            remediation_report = self.remediation_engine.generate_remediation_report(findings)
            self._store_remediations(db, scan_id, remediation_report)

            # 7. Update scan
            summary = engine.get_summary(findings)
            scan.status = "completed"
            scan.completed_at = datetime.utcnow()
            scan.total_containers = len(inventory.get("pods", []))
            scan.total_findings = len(findings)
            scan.summary_json = json.dumps(summary)
            db.commit()

            return {
                "scan_id": scan_id,
                "status": "completed",
                "resources": len(all_resources),
                "findings": len(findings),
                "summary": summary,
            }

        except Exception as exc:
            logger.exception("Kubernetes scan failed")
            scan.status = "failed"
            scan.summary_json = json.dumps({"error": str(exc)})
            db.commit()
            return {"scan_id": scan_id, "status": "failed", "error": str(exc)}

    # ------------------------------------------------------------------ #
    # Storage helpers
    # ------------------------------------------------------------------ #
    def _store_containers(self, db: Session, scan_id: str, containers: list[dict]) -> None:
        for c in containers:
            record = Container(
                scan_id=scan_id,
                container_id=c.get("id", ""),
                name=c.get("name", ""),
                image=c.get("image", ""),
                tag=c.get("tag", ""),
                status=c.get("status", ""),
                network_mode=c.get("network_mode", ""),
                privileged=c.get("privileged", False),
                pid_mode=c.get("pid_mode", ""),
                user=c.get("user", ""),
                capabilities_json=json.dumps(c.get("capabilities", [])),
                ports_json=json.dumps(c.get("ports", [])),
                mounts_json=json.dumps(c.get("mounts", [])),
                labels_json=json.dumps(c.get("labels", {})),
                raw_config_json=json.dumps(c),
            )
            db.add(record)
        db.commit()

    def _store_k8s_resources(self, db: Session, scan_id: str, resources: list[dict]) -> None:
        for r in resources:
            record = KubernetesResource(
                scan_id=scan_id,
                resource_type=r.get("resource_type", "unknown"),
                name=r.get("name", ""),
                namespace=r.get("namespace", ""),
                labels_json=json.dumps(r.get("labels", {})),
                annotations_json=json.dumps(r.get("annotations", {})),
                spec_json=json.dumps(r.get("spec", {})),
                status_field=r.get("status", ""),
                raw_config_json=json.dumps(r),
            )
            db.add(record)
        db.commit()

    def _store_findings(self, db: Session, scan_id: str, findings: list[dict], scan_type: str) -> None:
        for f in findings:
            record = Finding(
                scan_id=scan_id,
                rule_id=f.get("rule_id", ""),
                resource_type=f.get("resource_type", scan_type),
                resource_name=f.get("resource_name", f.get("container_name", "")),
                severity=f.get("severity", "MEDIUM"),
                title=f.get("title", ""),
                description=f.get("description", ""),
                evidence=f.get("evidence", ""),
                remediation=f.get("remediation", ""),
                category=f.get("category", scan_type),
            )
            db.add(record)
        db.commit()

    def _store_risk_assessments(self, db: Session, scan_id: str, assessments: list[dict]) -> None:
        for a in assessments:
            record = RiskAssessment(
                scan_id=scan_id,
                resource_name=a.get("resource_name", ""),
                risk_score=a.get("risk_score", 0.0),
                risk_level=a.get("risk_level", "LOW"),
                severity_score=a.get("severity_score", 0.0),
                exposure_score=a.get("exposure_score", 0.0),
                exploitability_score=a.get("exploitability_score", 0.0),
                impact_score=a.get("impact_score", 0.0),
                known_exploit_score=a.get("known_exploit_score", 0.0),
                details_json=json.dumps(a),
            )
            db.add(record)
        db.commit()

    def _store_remediations(self, db: Session, scan_id: str, remediations: list[dict]) -> None:
        for r in remediations:
            record = RemediationRecord(
                rule_id=r.get("rule_id", ""),
                title=r.get("title", ""),
                description=r.get("description", ""),
                impact_description=r.get("impact_description", ""),
                recommendation=r.get("recommendation", ""),
                secure_config_example=r.get("secure_config_example", ""),
                references_json=json.dumps(r.get("references", [])),
                priority=r.get("priority", "MEDIUM"),
            )
            db.add(record)
        db.commit()
