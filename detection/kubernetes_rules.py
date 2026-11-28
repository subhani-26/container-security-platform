"""
Kubernetes misconfiguration detection rules.

Each rule is a plain function that receives a resource configuration dict
(as returned by ``KubernetesDiscovery``) and returns a *finding* dict when
the misconfiguration is present, or ``None`` otherwise.

A finding dict always has the keys:
    rule_id, title, severity, description, evidence, remediation

Resource config structure::

    {
        "resource_type": "pod|deployment|service|namespace|role|clusterrole|...",
        "name": "...",
        "namespace": "...",
        "spec": {...},
        "labels": {...},
        "annotations": {...},
        "raw_config": {...},
    }
"""

from __future__ import annotations

from typing import Any


def _spec(config: dict) -> dict:
    """Return spec dict (never None)."""
    return config.get("spec") or {}


# -----------------------------------------------------------------------
# K001 — Privileged pod
# -----------------------------------------------------------------------
def check_privileged_pod(config: dict) -> dict | None:
    """K001 — Detect pods/containers running in privileged mode."""
    spec = _spec(config)
    privileged_containers: list[str] = []

    for container in spec.get("containers", []) or []:
        sc = container.get("securityContext") or {}
        if sc.get("privileged") is True:
            privileged_containers.append(container.get("name", "unknown"))

    for container in spec.get("initContainers", []) or []:
        sc = container.get("securityContext") or {}
        if sc.get("privileged") is True:
            privileged_containers.append(f"initContainer:{container.get('name', 'unknown')}")

    if privileged_containers:
        name = config.get("name", "unknown")
        return {
            "rule_id": "K001",
            "title": "Privileged pod/container detected",
            "severity": "CRITICAL",
            "description": (
                "One or more containers are running in privileged mode. "
                "Privileged containers have almost unrestricted access to the "
                "host kernel and devices, making container escape trivial."
            ),
            "evidence": (
                f"Privileged containers in {name}: {privileged_containers}"
            ),
            "remediation": (
                "Remove securityContext.privileged: true from all container "
                "specs. Grant only the specific Linux capabilities the workload "
                "requires via securityContext.capabilities.add."
            ),
        }
    return None


# -----------------------------------------------------------------------
# K002 — Running as root user
# -----------------------------------------------------------------------
def check_root_user(config: dict) -> dict | None:
    """K002 — Detect pods or containers running as root (UID 0)."""
    spec = _spec(config)
    evidence_parts: list[str] = []

    # Pod-level security context
    pod_sc = spec.get("securityContext") or {}
    if pod_sc.get("runAsUser") == 0:
        evidence_parts.append("spec.securityContext.runAsUser=0")
    if pod_sc.get("runAsNonRoot") is False:
        evidence_parts.append("spec.securityContext.runAsNonRoot=false")

    # Container-level security contexts
    for container in spec.get("containers", []) or []:
        csc = container.get("securityContext") or {}
        cname = container.get("name", "unknown")
        if csc.get("runAsUser") == 0:
            evidence_parts.append(f"container '{cname}' runAsUser=0")
        if csc.get("runAsNonRoot") is False:
            evidence_parts.append(f"container '{cname}' runAsNonRoot=false")

    if evidence_parts:
        return {
            "rule_id": "K002",
            "title": "Container running as root user",
            "severity": "HIGH",
            "description": (
                "One or more containers are configured to run as root (UID 0) "
                "or with runAsNonRoot explicitly disabled. Running as root "
                "significantly broadens the blast radius of any container "
                "breakout."
            ),
            "evidence": "; ".join(evidence_parts),
            "remediation": (
                "Set spec.securityContext.runAsNonRoot: true and/or "
                "spec.securityContext.runAsUser to a non-zero UID in the Pod "
                "or container spec. Ensure the application image supports "
                "running as a non-root user."
            ),
        }
    return None


# -----------------------------------------------------------------------
# K003 — HostPath volume mounts
# -----------------------------------------------------------------------
def check_hostpath_volumes(config: dict) -> dict | None:
    """K003 — Detect hostPath volumes mounted into a pod."""
    spec = _spec(config)
    hostpath_mounts: list[str] = []

    for volume in spec.get("volumes", []) or []:
        hp = volume.get("hostPath")
        if hp:
            path = hp.get("path", "<unknown>")
            vname = volume.get("name", "unnamed")
            hostpath_mounts.append(f"{vname}:{path}")

    if hostpath_mounts:
        return {
            "rule_id": "K003",
            "title": "HostPath volume mounts detected",
            "severity": "HIGH",
            "description": (
                "The pod mounts one or more hostPath volumes, giving the "
                "container direct access to the host filesystem. This can be "
                "exploited to read sensitive host files or escape the container."
            ),
            "evidence": f"hostPath volumes: {hostpath_mounts}",
            "remediation": (
                "Replace hostPath volumes with PersistentVolumeClaims or "
                "emptyDir volumes. If host access is unavoidable, restrict "
                "the mount path and use readOnly: true."
            ),
        }
    return None


# -----------------------------------------------------------------------
# K004 — Host network or PID/IPC namespace
# -----------------------------------------------------------------------
def check_host_namespaces(config: dict) -> dict | None:
    """K004 — Detect pods sharing host network, PID, or IPC namespaces."""
    spec = _spec(config)
    flags: list[str] = []

    if spec.get("hostNetwork") is True:
        flags.append("hostNetwork=true")
    if spec.get("hostPID") is True:
        flags.append("hostPID=true")
    if spec.get("hostIPC") is True:
        flags.append("hostIPC=true")

    if flags:
        name = config.get("name", "unknown")
        return {
            "rule_id": "K004",
            "title": "Pod shares host network/PID/IPC namespace",
            "severity": "HIGH",
            "description": (
                "The pod is configured to share one or more host namespaces "
                "(network, PID, or IPC). This breaks isolation between the "
                "container and the host, potentially exposing host processes "
                "and network interfaces."
            ),
            "evidence": f"Resource '{name}': {', '.join(flags)}",
            "remediation": (
                "Set hostNetwork, hostPID, and hostIPC to false (or omit them) "
                "in the pod spec. Use Kubernetes Services and DNS for "
                "inter-pod communication instead of host networking."
            ),
        }
    return None


# -----------------------------------------------------------------------
# K005 — Overpermissive RBAC (wildcard rules)
# -----------------------------------------------------------------------
def check_overpermissive_rbac(config: dict) -> dict | None:
    """K005 — Detect Role/ClusterRole with wildcard verbs or resources."""
    resource_type = config.get("resource_type", "").lower()
    if resource_type not in ("role", "clusterrole"):
        return None

    raw = config.get("raw_config") or {}
    rules: list[dict] = raw.get("rules", []) or []

    wildcard_rules: list[str] = []

    for i, rule in enumerate(rules):
        verbs = rule.get("verbs", []) or []
        resources = rule.get("resources", []) or []
        api_groups = rule.get("apiGroups", []) or []

        issues: list[str] = []
        if "*" in verbs:
            issues.append("verbs=[*]")
        if "*" in resources:
            issues.append("resources=[*]")
        if "*" in api_groups and len(verbs) > 1:
            issues.append("apiGroups=[*] with broad verbs")

        if issues:
            wildcard_rules.append(f"rule[{i}]: {', '.join(issues)}")

    if wildcard_rules:
        name = config.get("name", "unknown")
        return {
            "rule_id": "K005",
            "title": "Overpermissive RBAC role (wildcard rules)",
            "severity": "HIGH",
            "description": (
                "The Role or ClusterRole contains rules with wildcard ('*') "
                "verbs or resources. Wildcard permissions grant broad access "
                "that violates the principle of least privilege and can allow "
                "privilege escalation."
            ),
            "evidence": f"Role '{name}': {'; '.join(wildcard_rules)}",
            "remediation": (
                "Replace wildcard rules with explicit, minimal permissions. "
                "List only the specific verbs (get, list, watch, etc.) and "
                "resources the workload requires. Prefer Roles over "
                "ClusterRoles where possible."
            ),
        }
    return None


# -----------------------------------------------------------------------
# K006 — Anonymous/unauthenticated API access
# -----------------------------------------------------------------------
_ANON_AUTH_INDICATORS = (
    "--anonymous-auth=true",
    "anonymous-auth=true",
    "anonymous_auth=true",
)


def check_anonymous_access(config: dict) -> dict | None:
    """K006 — Detect configuration hints that enable anonymous API access."""
    labels: dict = config.get("labels") or {}
    annotations: dict = config.get("annotations") or {}
    resource_type = config.get("resource_type", "").lower()
    name = config.get("name", "unknown")

    evidence_parts: list[str] = []

    # Check labels and annotations for anonymous-auth indicators
    for source, mapping in (("label", labels), ("annotation", annotations)):
        for key, value in mapping.items():
            combined = f"{key}={value}".lower()
            for indicator in _ANON_AUTH_INDICATORS:
                if indicator in combined:
                    evidence_parts.append(f"{source} '{key}' contains '{indicator}'")
                    break
            # Also flag any key/value that explicitly mentions anonymous access
            if "anonymous" in combined and "auth" in combined:
                hint = f"{source} '{key}={value}'"
                if hint not in evidence_parts:
                    evidence_parts.append(hint)

    # ServiceAccount: flag automountServiceAccountToken=true with no controls
    if resource_type == "serviceaccount":
        raw = config.get("raw_config") or {}
        if raw.get("automountServiceAccountToken") is True:
            spec = _spec(config)
            # Flag if there are no additional security controls visible
            evidence_parts.append(
                "automountServiceAccountToken=true on ServiceAccount "
                f"'{name}' with no pod-level controls observed"
            )

    if evidence_parts:
        return {
            "rule_id": "K006",
            "title": "Anonymous or unauthenticated API access enabled",
            "severity": "CRITICAL",
            "description": (
                "Configuration indicators suggest that anonymous or "
                "unauthenticated access to the Kubernetes API or kubelet is "
                "enabled. This can allow any network-reachable actor to query "
                "or manipulate cluster resources without credentials."
            ),
            "evidence": "; ".join(evidence_parts),
            "remediation": (
                "Set --anonymous-auth=false on the kube-apiserver and kubelet. "
                "Disable automountServiceAccountToken on ServiceAccounts and "
                "pods that do not need API access. Audit RBAC bindings for "
                "system:anonymous and system:unauthenticated groups."
            ),
        }
    return None


# -----------------------------------------------------------------------
# K007 — Missing security context
# -----------------------------------------------------------------------
_REQUIRED_POD_SC_FIELDS = ("runAsNonRoot",)
_REQUIRED_CONTAINER_SC_FIELDS = ("readOnlyRootFilesystem", "allowPrivilegeEscalation")


def check_missing_security_context(config: dict) -> dict | None:
    """K007 — Detect pods/containers with missing security context fields."""
    spec = _spec(config)
    missing: list[str] = []

    pod_sc = spec.get("securityContext") or {}

    # Check pod-level fields
    for field in _REQUIRED_POD_SC_FIELDS:
        if field not in pod_sc:
            missing.append(f"spec.securityContext.{field}")

    containers = spec.get("containers", []) or []

    # If there are no containers at all, skip (not a pod-like resource)
    if not containers:
        return None

    for container in containers:
        cname = container.get("name", "unknown")
        csc = container.get("securityContext") or {}
        for field in _REQUIRED_CONTAINER_SC_FIELDS:
            if field not in csc:
                missing.append(f"container '{cname}' securityContext.{field}")

    if missing:
        return {
            "rule_id": "K007",
            "title": "Missing security context fields",
            "severity": "MEDIUM",
            "description": (
                "One or more security context fields are absent from the pod "
                "or container spec. Without these controls, containers may "
                "run with excessive privileges, writable root filesystems, or "
                "allow privilege escalation."
            ),
            "evidence": f"Missing fields: {missing}",
            "remediation": (
                "Add a securityContext to the pod spec with runAsNonRoot: true. "
                "For each container set readOnlyRootFilesystem: true and "
                "allowPrivilegeEscalation: false. Use a PodSecurityAdmission "
                "policy (restricted) to enforce these baselines cluster-wide."
            ),
        }
    return None


# -----------------------------------------------------------------------
# K008 — Missing network policy
# -----------------------------------------------------------------------
def check_missing_network_policy(config: dict) -> dict | None:
    """K008 — Detect namespaces or pods without an associated NetworkPolicy."""
    resource_type = config.get("resource_type", "").lower()
    name = config.get("name", "unknown")
    namespace = config.get("namespace", "")

    # Only evaluate namespace and pod/deployment resources
    if resource_type not in ("namespace", "pod", "deployment", "replicaset",
                              "statefulset", "daemonset"):
        return None

    network_policy_count = config.get("network_policy_count", None)

    # Flag if explicitly zero or missing
    if network_policy_count is None or network_policy_count == 0:
        scope = f"namespace '{namespace or name}'"
        return {
            "rule_id": "K008",
            "title": "No NetworkPolicy found for namespace/workload",
            "severity": "MEDIUM",
            "description": (
                "No Kubernetes NetworkPolicy is associated with this namespace "
                "or workload. Without network policies, all pods can communicate "
                "freely with each other and with external endpoints, violating "
                "the principle of least-privilege networking."
            ),
            "evidence": (
                f"network_policy_count=0 (or absent) for {scope} "
                f"(resource: '{name}')"
            ),
            "remediation": (
                "Create a default-deny NetworkPolicy for the namespace and add "
                "explicit allow rules for required traffic. Use labels and "
                "podSelector/namespaceSelector to restrict ingress and egress "
                "to only the pods and namespaces that need it."
            ),
        }
    return None


# -----------------------------------------------------------------------
# K009 — Insecure kubelet configuration
# -----------------------------------------------------------------------
_KUBELET_INSECURE_FLAGS = (
    "--anonymous-auth",
    "--read-only-port",
    "anonymous-auth",
    "read-only-port",
    "readOnlyPort",
)


def check_insecure_kubelet(config: dict) -> dict | None:
    """K009 — Detect insecure kubelet configuration hints in node resources."""
    resource_type = config.get("resource_type", "").lower()
    labels: dict = config.get("labels") or {}
    annotations: dict = config.get("annotations") or {}
    name = config.get("name", "unknown")

    evidence_parts: list[str] = []

    for source, mapping in (("label", labels), ("annotation", annotations)):
        for key, value in mapping.items():
            combined = f"{key}={value}"
            for flag in _KUBELET_INSECURE_FLAGS:
                if flag in combined:
                    # Flag read-only-port only if set to non-zero
                    if "read-only-port" in flag or "readOnlyPort" in flag:
                        # Try to detect non-zero value
                        val_part = value.strip()
                        if val_part not in ("0", "false", ""):
                            evidence_parts.append(
                                f"{source} '{key}={value}' (read-only port enabled)"
                            )
                    elif "--anonymous-auth" in flag or "anonymous-auth" in flag:
                        # Flag if value is true
                        if "true" in value.lower():
                            evidence_parts.append(
                                f"{source} '{key}={value}' (anonymous auth enabled)"
                            )
                    else:
                        evidence_parts.append(f"{source} '{key}={value}'")
                    break

    # For node resources, flag if any concerning config is present
    if resource_type == "node":
        raw = config.get("raw_config") or {}
        node_info = (raw.get("status") or {}).get("nodeInfo") or {}
        # Check kubelet version for known vulnerable patterns (heuristic)
        kubelet_ver = node_info.get("kubeletVersion", "")
        if kubelet_ver:
            evidence_parts.append(f"node '{name}' kubeletVersion='{kubelet_ver}' — verify config")

    if evidence_parts:
        return {
            "rule_id": "K009",
            "title": "Insecure kubelet configuration detected",
            "severity": "HIGH",
            "description": (
                "Indicators of insecure kubelet settings were found, such as "
                "anonymous authentication enabled or the read-only port exposed. "
                "These misconfigurations can allow unauthenticated access to "
                "kubelet APIs, exposing pod metadata and exec capabilities."
            ),
            "evidence": "; ".join(evidence_parts),
            "remediation": (
                "Set --anonymous-auth=false and --read-only-port=0 in the "
                "kubelet configuration. Enable --authorization-mode=Webhook "
                "and --authentication-token-webhook=true. Restrict kubelet "
                "API access via firewall rules to the API server only."
            ),
        }
    return None


# -----------------------------------------------------------------------
# K010 — Container image without tag/digest (Kubernetes)
# -----------------------------------------------------------------------
def _image_is_insecure(image: str) -> bool:
    """Return True if the image uses :latest or has no explicit tag/digest."""
    if not image:
        return False
    if "@sha256:" in image:
        return False  # digest-pinned: safe
    if image.endswith(":latest"):
        return True
    if ":" not in image:
        return True  # no tag at all → implicitly :latest
    return False


def check_insecure_image(config: dict) -> dict | None:
    """K010 — Detect Kubernetes containers using :latest or untagged images."""
    spec = _spec(config)
    insecure_images: list[str] = []

    for container in spec.get("containers", []) or []:
        image = container.get("image", "")
        if _image_is_insecure(image):
            cname = container.get("name", "unknown")
            insecure_images.append(f"{cname}:{image or '<empty>'}")

    for container in spec.get("initContainers", []) or []:
        image = container.get("image", "")
        if _image_is_insecure(image):
            cname = container.get("name", "unknown")
            insecure_images.append(f"initContainer {cname}:{image or '<empty>'}")

    if insecure_images:
        return {
            "rule_id": "K010",
            "title": "Container image without explicit tag or digest",
            "severity": "MEDIUM",
            "description": (
                "One or more container images are referenced with the :latest "
                "tag or without any tag, making the deployment non-reproducible "
                "and vulnerable to supply-chain tag-mutation attacks."
            ),
            "evidence": f"Insecure image references: {insecure_images}",
            "remediation": (
                "Pin all container images to a specific immutable version tag "
                "and a sha256 digest, e.g. myimage:1.2.3@sha256:abc123... "
                "Use an admission controller (e.g. OPA/Gatekeeper) to enforce "
                "this policy cluster-wide."
            ),
        }
    return None


# -----------------------------------------------------------------------
# Rule registry
# -----------------------------------------------------------------------

KUBERNETES_RULES: list = [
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
]


def get_all_kubernetes_rules() -> list:
    """Return a copy of the full list of Kubernetes detection rule functions."""
    return list(KUBERNETES_RULES)
