"""
SQLAlchemy ORM models for the Container Security Assessment Platform.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
)
from sqlalchemy.orm import declarative_base, relationship

Base = declarative_base()


def _generate_uuid() -> str:
    return str(uuid.uuid4())


class Scan(Base):
    __tablename__ = "scans"

    id = Column(String(36), primary_key=True, default=_generate_uuid)
    scan_type = Column(String(20), nullable=False)  # docker / kubernetes
    status = Column(String(20), nullable=False, default="running")  # running / completed / failed
    started_at = Column(DateTime, default=datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    total_containers = Column(Integer, default=0)
    total_findings = Column(Integer, default=0)
    total_vulnerabilities = Column(Integer, default=0)
    summary_json = Column(Text, nullable=True)

    # Relationships
    containers = relationship("Container", back_populates="scan", cascade="all, delete-orphan")
    kubernetes_resources = relationship("KubernetesResource", back_populates="scan", cascade="all, delete-orphan")
    findings = relationship("Finding", back_populates="scan", cascade="all, delete-orphan")
    vulnerabilities = relationship("Vulnerability", back_populates="scan", cascade="all, delete-orphan")
    risk_assessments = relationship("RiskAssessment", back_populates="scan", cascade="all, delete-orphan")


class Container(Base):
    __tablename__ = "containers"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)
    container_id = Column(String(64), nullable=True)  # Docker container ID
    name = Column(String(255), nullable=True)
    image = Column(String(255), nullable=True)
    tag = Column(String(128), nullable=True)
    status = Column(String(50), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)
    network_mode = Column(String(50), nullable=True)
    privileged = Column(Boolean, default=False)
    pid_mode = Column(String(50), nullable=True)
    user = Column(String(100), nullable=True)
    capabilities_json = Column(Text, nullable=True)
    ports_json = Column(Text, nullable=True)
    mounts_json = Column(Text, nullable=True)
    labels_json = Column(Text, nullable=True)
    raw_config_json = Column(Text, nullable=True)

    # Relationships
    scan = relationship("Scan", back_populates="containers")


class KubernetesResource(Base):
    __tablename__ = "kubernetes_resources"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)
    resource_type = Column(String(50), nullable=False)  # pod/deployment/service/namespace/role/rolebinding/networkpolicy
    name = Column(String(255), nullable=True)
    namespace = Column(String(255), nullable=True)
    labels_json = Column(Text, nullable=True)
    annotations_json = Column(Text, nullable=True)
    spec_json = Column(Text, nullable=True)
    status_field = Column(String(50), nullable=True)
    raw_config_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    scan = relationship("Scan", back_populates="kubernetes_resources")


class Finding(Base):
    __tablename__ = "findings"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)
    rule_id = Column(String(20), nullable=True)  # e.g. D001, K001
    resource_type = Column(String(50), nullable=True)
    resource_name = Column(String(255), nullable=True)
    severity = Column(String(20), nullable=False, default="info")  # critical/high/medium/low/info
    title = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    evidence = Column(Text, nullable=True)
    remediation = Column(Text, nullable=True)
    category = Column(String(100), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    scan = relationship("Scan", back_populates="findings")
    risk_assessments = relationship("RiskAssessment", back_populates="finding")
    remediations = relationship("Remediation", back_populates="finding")


class Vulnerability(Base):
    __tablename__ = "vulnerabilities"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)
    container_name = Column(String(255), nullable=True)
    package_name = Column(String(255), nullable=True)
    installed_version = Column(String(100), nullable=True)
    fixed_version = Column(String(100), nullable=True)
    cve_id = Column(String(20), nullable=True)
    severity = Column(String(20), nullable=True)  # critical/high/medium/low/info
    cvss_score = Column(Float, nullable=True)
    description = Column(Text, nullable=True)
    source = Column(String(20), nullable=True)  # nvd / osv / cisa_kev
    exploited_in_wild = Column(Boolean, default=False)
    url = Column(String(500), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    scan = relationship("Scan", back_populates="vulnerabilities")
    risk_assessments = relationship("RiskAssessment", back_populates="vulnerability")
    remediations = relationship("Remediation", back_populates="vulnerability")


class RiskAssessment(Base):
    __tablename__ = "risk_assessments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    scan_id = Column(String(36), ForeignKey("scans.id"), nullable=False)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=True)
    vulnerability_id = Column(Integer, ForeignKey("vulnerabilities.id"), nullable=True)
    resource_name = Column(String(255), nullable=True)
    risk_score = Column(Float, nullable=True)
    risk_level = Column(String(20), nullable=True)
    severity_score = Column(Float, nullable=True)
    exposure_score = Column(Float, nullable=True)
    exploitability_score = Column(Float, nullable=True)
    impact_score = Column(Float, nullable=True)
    known_exploit_score = Column(Float, nullable=True)
    details_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    scan = relationship("Scan", back_populates="risk_assessments")
    finding = relationship("Finding", back_populates="risk_assessments")
    vulnerability = relationship("Vulnerability", back_populates="risk_assessments")


class Remediation(Base):
    __tablename__ = "remediations"

    id = Column(Integer, primary_key=True, autoincrement=True)
    finding_id = Column(Integer, ForeignKey("findings.id"), nullable=True)
    vulnerability_id = Column(Integer, ForeignKey("vulnerabilities.id"), nullable=True)
    rule_id = Column(String(20), nullable=True)
    title = Column(String(255), nullable=True)
    description = Column(Text, nullable=True)
    impact_description = Column(Text, nullable=True)
    recommendation = Column(Text, nullable=True)
    secure_config_example = Column(Text, nullable=True)
    references_json = Column(Text, nullable=True)
    priority = Column(String(20), nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    # Relationships
    finding = relationship("Finding", back_populates="remediations")
    vulnerability = relationship("Vulnerability", back_populates="remediations")
