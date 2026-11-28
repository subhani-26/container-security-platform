"""
Pytest tests for Kubernetes detection rules.
"""

from __future__ import annotations

import pytest

from detection.kubernetes_rules import (
    KUBERNETES_RULES,
    check_privileged_pod,
    check_root_user,
    check_hostpath_volumes,
    check_host_namespaces,
    check_overpermissive_rbac,
    check_anonymous_access,
    check_missing_security_context,
    check_missing_network_policy,
    check_insecure_kubelet,
    check_insecure_image,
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
        "network_policy_count": 1,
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
        "network_policy_count": 0,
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
        "raw_config": {
            "rules": [{"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]}]
        },
    }


@pytest.fixture
def anon_service_account():
    return {
        "resource_type": "serviceaccount",
        "name": "default",
        "namespace": "default",
        "labels": {"kube-apiserver": "--anonymous-auth=true"},
        "annotations": {},
        "raw_config": {"automountServiceAccountToken": True},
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
# K003 — HostPath volumes
# ---------------------------------------------------------------------------
def test_check_hostpath_volumes_found(insecure_pod):
    result = check_hostpath_volumes(insecure_pod)
    assert result is not None
    assert result["rule_id"] == "K003"


def test_check_hostpath_volumes_not_found(secure_pod):
    result = check_hostpath_volumes(secure_pod)
    assert result is None


# ---------------------------------------------------------------------------
# K004 — Host namespaces
# ---------------------------------------------------------------------------
def test_check_host_namespaces_found(insecure_pod):
    result = check_host_namespaces(insecure_pod)
    assert result is not None
    assert result["rule_id"] == "K004"


def test_check_host_namespaces_not_found(secure_pod):
    result = check_host_namespaces(secure_pod)
    assert result is None


# ---------------------------------------------------------------------------
# K005 — Overpermissive RBAC
# ---------------------------------------------------------------------------
def test_check_overpermissive_rbac_found(insecure_rbac):
    result = check_overpermissive_rbac(insecure_rbac)
    assert result is not None
    assert result["rule_id"] == "K005"
    assert result["severity"] == "HIGH"


# ---------------------------------------------------------------------------
# K006 — Anonymous access
# ---------------------------------------------------------------------------
def test_check_anonymous_access_found(anon_service_account):
    result = check_anonymous_access(anon_service_account)
    assert result is not None
    assert result["rule_id"] == "K006"
    assert result["severity"] == "CRITICAL"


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
# K008 — Missing network policy
# ---------------------------------------------------------------------------
def test_check_missing_network_policy_found():
    ns_config = {
        "resource_type": "namespace",
        "name": "default",
        "namespace": "default",
        "spec": {},
        "network_policy_count": 0,
    }
    result = check_missing_network_policy(ns_config)
    assert result is not None
    assert result["rule_id"] == "K008"


def test_check_missing_network_policy_not_found(secure_pod):
    result = check_missing_network_policy(secure_pod)
    assert result is None


# ---------------------------------------------------------------------------
# K010 — Insecure image
# ---------------------------------------------------------------------------
def test_check_insecure_image_found(insecure_pod):
    result = check_insecure_image(insecure_pod)
    assert result is not None
    assert result["rule_id"] == "K010"


def test_check_insecure_image_not_found(secure_pod):
    result = check_insecure_image(secure_pod)
    assert result is None


# ---------------------------------------------------------------------------
# All rules list
# ---------------------------------------------------------------------------
def test_kubernetes_rules_list_not_empty():
    assert len(KUBERNETES_RULES) == 10
    for rule_fn in KUBERNETES_RULES:
        assert callable(rule_fn)
