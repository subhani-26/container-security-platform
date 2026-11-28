"""
Pytest tests for the detection engine and docker rules.
"""

from __future__ import annotations

import pytest

from detection.docker_rules import (
    DOCKER_RULES,
    check_privileged,
    check_root_user,
    check_docker_socket,
    check_excessive_capabilities,
    check_host_network,
    check_sensitive_mounts,
    check_exposed_ports,
    check_missing_resource_limits,
    check_insecure_image,
    check_docker_api_exposure,
)
from detection.detection_engine import DetectionEngine


# ---------------------------------------------------------------------------
# D001 — Privileged container
# ---------------------------------------------------------------------------

def test_check_privileged_found():
    config = {"privileged": True, "container_name": "test-container"}
    result = check_privileged(config)
    assert result is not None
    assert result["rule_id"] == "D001"
    assert result["severity"] == "CRITICAL"


def test_check_privileged_not_found():
    config = {"privileged": False, "container_name": "test-container"}
    result = check_privileged(config)
    assert result is None


# ---------------------------------------------------------------------------
# D002 — Root user
# ---------------------------------------------------------------------------

def test_check_root_user_empty():
    config = {"user": "", "container_name": "test-container"}
    result = check_root_user(config)
    assert result is not None
    assert result["rule_id"] == "D002"


def test_check_root_user_explicit():
    config = {"user": "root", "container_name": "test-container"}
    result = check_root_user(config)
    assert result is not None
    assert result["rule_id"] == "D002"


def test_check_root_user_non_root():
    config = {"user": "1000", "container_name": "test-container"}
    result = check_root_user(config)
    assert result is None


# ---------------------------------------------------------------------------
# D003 — Docker socket
# ---------------------------------------------------------------------------

def test_check_docker_socket():
    config = {
        "container_name": "test-container",
        "mounts": [
            {"source": "/var/run/docker.sock", "destination": "/var/run/docker.sock", "type": "bind"}
        ],
    }
    result = check_docker_socket(config)
    assert result is not None
    assert result["rule_id"] == "D003"
    assert result["severity"] == "CRITICAL"


# ---------------------------------------------------------------------------
# D004 — Excessive capabilities
# ---------------------------------------------------------------------------

def test_check_excessive_capabilities():
    config = {
        "container_name": "test-container",
        "capabilities": {"add": ["SYS_ADMIN", "NET_BIND_SERVICE"]},
    }
    result = check_excessive_capabilities(config)
    assert result is not None
    assert result["rule_id"] == "D004"


# ---------------------------------------------------------------------------
# D005 — Host network
# ---------------------------------------------------------------------------

def test_check_host_network():
    config = {"network_mode": "host", "container_name": "test-container"}
    result = check_host_network(config)
    assert result is not None
    assert result["rule_id"] == "D005"


# ---------------------------------------------------------------------------
# D006 — Sensitive mounts
# ---------------------------------------------------------------------------

def test_check_sensitive_mounts():
    config = {
        "container_name": "test-container",
        "mounts": [{"source": "/etc", "destination": "/host-etc", "type": "bind"}],
    }
    result = check_sensitive_mounts(config)
    assert result is not None
    assert result["rule_id"] == "D006"


# ---------------------------------------------------------------------------
# D007 — Risky ports
# ---------------------------------------------------------------------------

def test_check_exposed_risky_ports():
    config = {
        "container_name": "test-container",
        "port_bindings": {"22/tcp": [{"HostPort": "22"}]},
        "ports": {},
    }
    result = check_exposed_ports(config)
    assert result is not None
    assert result["rule_id"] == "D007"


# ---------------------------------------------------------------------------
# D008 — Missing resource limits
# ---------------------------------------------------------------------------

def test_check_missing_resource_limits():
    config = {
        "container_name": "test-container",
        "resource_limits": {"memory": 0, "nano_cpus": 0, "cpu_shares": 0, "cpu_quota": 0},
    }
    result = check_missing_resource_limits(config)
    assert result is not None
    assert result["rule_id"] == "D008"


# ---------------------------------------------------------------------------
# D009 — Insecure image
# ---------------------------------------------------------------------------

def test_check_insecure_image_latest():
    config = {
        "container_name": "test-container",
        "image": "nginx:latest",
        "image_id": "sha256:abc123",
    }
    result = check_insecure_image(config)
    assert result is not None
    assert result["rule_id"] == "D009"


# ---------------------------------------------------------------------------
# D010 — Docker API exposure
# ---------------------------------------------------------------------------

def test_check_docker_api_exposure():
    config = {
        "container_name": "test-container",
        "port_bindings": {"2375/tcp": [{"HostPort": "2375"}]},
        "ports": {},
        "env": [],
        "labels": {},
    }
    result = check_docker_api_exposure(config)
    assert result is not None
    assert result["rule_id"] == "D010"
    assert result["severity"] == "CRITICAL"


# ---------------------------------------------------------------------------
# DetectionEngine integration tests
# ---------------------------------------------------------------------------

def test_detection_engine_runs_all_rules():
    """Engine runs all DOCKER_RULES and collects findings for a bad config."""
    config = {
        "container_name": "bad-container",
        "privileged": True,
        "user": "root",
        "network_mode": "host",
        "image": "nginx:latest",
        "image_id": "sha256:0001",
        "mounts": [
            {"source": "/var/run/docker.sock", "destination": "/var/run/docker.sock", "type": "bind"}
        ],
        "capabilities": {"add": ["SYS_ADMIN"]},
        "port_bindings": {"22/tcp": [{"HostPort": "22"}]},
        "ports": {},
        "env": [],
        "labels": {},
        "resource_limits": {"memory": 0, "nano_cpus": 0, "cpu_shares": 0, "cpu_quota": 0},
    }
    engine = DetectionEngine(DOCKER_RULES)
    findings = engine.run_assessment([config])
    rule_ids = {f["rule_id"] for f in findings}
    # At minimum these rules must have fired
    assert "D001" in rule_ids
    assert "D002" in rule_ids
    assert "D003" in rule_ids
    assert len(findings) >= len(DOCKER_RULES) - 1  # almost all rules should fire


def test_detection_engine_summary():
    """DetectionEngine.get_summary() returns correct counts."""
    findings = [
        {"rule_id": "D001", "severity": "CRITICAL"},
        {"rule_id": "D002", "severity": "HIGH"},
        {"rule_id": "D001", "severity": "CRITICAL"},
    ]
    summary = DetectionEngine.get_summary(findings)
    assert summary["total"] == 3
    assert summary["by_severity"]["CRITICAL"] == 2
    assert summary["by_severity"]["HIGH"] == 1
    assert summary["by_rule_id"]["D001"] == 2
    assert summary["by_rule_id"]["D002"] == 1


def test_detection_engine_handles_rule_exceptions():
    """A rule that raises an exception must not crash the engine."""

    def faulty_rule(config: dict):
        raise RuntimeError("simulated rule failure")

    engine = DetectionEngine([faulty_rule, check_privileged])
    config = {"container_name": "test", "privileged": True}
    # Should not raise; faulty rule is skipped, check_privileged fires
    findings = engine.run_single(config)
    assert len(findings) == 1
    assert findings[0]["rule_id"] == "D001"
