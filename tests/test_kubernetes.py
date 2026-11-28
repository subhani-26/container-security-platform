"""
Pytest tests for Kubernetes detection rules.
"""

from __future__ import annotations

import pytest

from detection.kubernetes_rules import (
    KUBERNETES_RULES,
    check_privileged_pod,
    check_root_user,
    check_hostpath_mounts,
    check_host_network,
    check_excessive_rbac,
    check_anonymous_access,
    check_missing_security_context,
    check_missing_network_policies,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------
@pytest.fixture
def secure_pod():
    return {
        "resource_type": "pod",
        "name": "secure-pod",
        "namespace": "production",
        "spec": {
            "securityContext": {"runAsNonRoot": True, "runAsUser": 1000},
            "containers": [
                {
                    "name": "app",
                    "image": "nginx:1.25.3",
                    "securityContext": {
                        "allowPrivilegeEscalation": False,
                        "readOnlyRootFilesystem": True,
                        "capabilities": {"drop": ["ALL"]},
                    },
                    "resources": {"limits": {"memory": "256Mi", "cpu": "500m"}},
                }
            ],
            "hostNetwork": False,
            "volumes": [{"name": "tmp", "emptyDir": {}}],
        },
    }


@pytest.fixture
def insecure_pod():
    return {
        "resource_type": "pod",
        "name": "insecure-pod",
        "namespace": "default",
        "spec": {
            "securityContext": {"runAsUser": 0},
            "containers": [
                {
                    "name": "app",
                    "image": "ubuntu:latest",
                    "securityContext": {"privileged": True},
                }
            ],
            "hostNetwork": True,
            "hostPID": True,
            "volumes": [
                {"name": "host-root", "hostPath": {"path": "/", "type": "Directory"}}
            ],
        },
    }


@pytest.fixture
def insecure_rbac():
    return {
        "resource_type": "role",
        "name": "admin-all",
        "namespace": "default",
        "spec": {
            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
        },
    }


@pytest.fixture
def anon_binding():
    return {
        "resource_type": "clusterrolebinding",
        "name": "anon-bind",
        "namespace": "",
        "spec": {
            "subjects": [
                {
                    "kind": "User",
                    "name": "system:anonymous",
                    "apiGroup": "rbac.authorization.k8s.io",
                }
            ],
            "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
        },
    }


@pytest.fixture
def no_secctx_pod():
    return {
        "resource_type": "pod",
        "name": "no-ctx-pod",
        "namespace": "default",
        "spec": {
            "containers": [{"name": "app", "image": "python:3.12"}]
        },
    }


# ---------------------------------------------------------------------------
# K001 — Privileged pod
# ---------------------------------------------------------------------------
def test_check_privileged_pod_found(insecure_pod):
    result = check_privileged_pod(insecure_pod)
    assert result is not None
    assert result["rule_id"] == "K001"
    assert result["severity"] == "CRITICAL"


def test_check_privileged_pod_not_found(secure_pod):
    result = check_privileged_pod(secure_pod)
    assert result is None


# ---------------------------------------------------------------------------
# K002 — Root user
# ---------------------------------------------------------------------------
def test_check_root_user_found(insecure_pod):
    result = check_root_user(insecure_pod)
    assert result is not None
    assert result["rule_id"] == "K002"


def test_check_root_user_not_found(secure_pod):
    result = check_root_user(secure_pod)
    assert result is None


# ---------------------------------------------------------------------------
# K003 — HostPath mounts
# ---------------------------------------------------------------------------
def test_check_hostpath_found(insecure_pod):
    result = check_hostpath_mounts(insecure_pod)
    assert result is not None
    assert result["rule_id"] == "K003"


def test_check_hostpath_not_found(secure_pod):
    result = check_hostpath_mounts(secure_pod)
    assert result is None


# ---------------------------------------------------------------------------
# K004 — Host network
# ---------------------------------------------------------------------------
def test_check_host_network_found(insecure_pod):
    result = check_host_network(insecure_pod)
    assert result is not None
    assert result["rule_id"] == "K004"


def test_check_host_network_not_found(secure_pod):
    result = check_host_network(secure_pod)
    assert result is None


# ---------------------------------------------------------------------------
# K005 — Excessive RBAC
# ---------------------------------------------------------------------------
def test_check_excessive_rbac_found(insecure_rbac):
    result = check_excessive_rbac(insecure_rbac)
    assert result is not None
    assert result["rule_id"] == "K005"
    assert result["severity"] == "CRITICAL"


# ---------------------------------------------------------------------------
# K006 — Anonymous access
# ---------------------------------------------------------------------------
def test_check_anonymous_access_found(anon_binding):
    result = check_anonymous_access(anon_binding)
    assert result is not None
    assert result["rule_id"] == "K006"


# ---------------------------------------------------------------------------
# K007 — Missing security context
# ---------------------------------------------------------------------------
def test_check_missing_security_context_found(no_secctx_pod):
    result = check_missing_security_context(no_secctx_pod)
    assert result is not None
    assert result["rule_id"] == "K007"


def test_check_missing_security_context_not_found(secure_pod):
    result = check_missing_security_context(secure_pod)
    assert result is None


# ---------------------------------------------------------------------------
# K008 — Missing network policies
# ---------------------------------------------------------------------------
def test_check_missing_network_policies():
    ns_config = {
        "resource_type": "namespace",
        "name": "default",
        "namespace": "default",
        "spec": {},
        "network_policies": [],
    }
    result = check_missing_network_policies(ns_config)
    assert result is not None
    assert result["rule_id"] == "K008"


# ---------------------------------------------------------------------------
# All rules list
# ---------------------------------------------------------------------------
def test_kubernetes_rules_list_not_empty():
    assert len(KUBERNETES_RULES) >= 8
    for rule_fn in KUBERNETES_RULES:
        assert callable(rule_fn)
