"""
Docker misconfiguration detection rules.

Each rule is a plain function that receives a container configuration dict
(as returned by ``DockerDiscovery.get_container_config``) and returns a
*finding* dict when the misconfiguration is present, or ``None`` otherwise.

A finding dict always has the keys:
    rule_id, title, severity, description, evidence, remediation
"""

from __future__ import annotations

from typing import Any


# -----------------------------------------------------------------------
# D001 — Privileged container
# -----------------------------------------------------------------------
def check_privileged(config: dict) -> dict | None:
    """D001 — Detect containers running in privileged mode."""
    if config.get("privileged"):
        return {
            "rule_id": "D001",
            "title": "Privileged container detected",
            "severity": "CRITICAL",
            "description": (
                "The container is running in privileged mode, granting it "
                "almost all capabilities of the host and bypassing device "
                "cgroup restrictions. An attacker inside the container can "
                "trivially escape to the host."
            ),
            "evidence": f"privileged=True on container {config.get('container_name', 'unknown')}",
            "remediation": (
                "Remove the --privileged flag. Grant only the specific "
                "capabilities the workload requires via --cap-add."
            ),
        }
    return None


# -----------------------------------------------------------------------
# D002 — Running as root
# -----------------------------------------------------------------------
def check_root_user(config: dict) -> dict | None:
    """D002 — Detect containers running as the root user."""
    user = config.get("user", "")
    # Empty user string means the container defaults to root
    if user == "" or user == "root" or user == "0":
        return {
            "rule_id": "D002",
            "title": "Container running as root user",
            "severity": "HIGH",
            "description": (
                "The container is running as root (UID 0). If an attacker "
                "gains code execution they inherit root privileges, which "
                "significantly broadens the blast radius of an exploit."
            ),
            "evidence": f"user='{user}' (defaults to root)" if user == "" else f"user='{user}'",
            "remediation": (
                "Set a non-root USER in the Dockerfile or use --user <uid>:<gid> "
                "at runtime. Ensure the application works under the reduced "
                "privilege set."
            ),
        }
    return None


# -----------------------------------------------------------------------
# D003 — Docker socket mounted
# -----------------------------------------------------------------------
def check_docker_socket(config: dict) -> dict | None:
    """D003 — Detect Docker socket bind-mounted into a container."""
    mounts = config.get("mounts", [])
    socket_mounts = [
        m for m in mounts
        if "docker.sock" in m.get("source", "") or "docker.sock" in m.get("destination", "")
    ]
    if socket_mounts:
        sources = ", ".join(m.get("source", "") for m in socket_mounts)
        return {
            "rule_id": "D003",
            "title": "Docker socket mounted inside container",
            "severity": "CRITICAL",
            "description": (
                "The Docker daemon socket (/var/run/docker.sock) is mounted "
                "into the container. This effectively grants the container "
                "full control over the Docker host, including the ability to "
                "start privileged containers and access host filesystems."
            ),
            "evidence": f"docker.sock mount(s): {sources}",
            "remediation": (
                "Remove the docker.sock mount. If Docker API access is truly "
                "needed, use a TCP proxy with TLS mutual authentication and "
                "strict authorization policies."
            ),
        }
    return None


# -----------------------------------------------------------------------
# D004 — Excessive / dangerous capabilities
# -----------------------------------------------------------------------
_DANGEROUS_CAPABILITIES = {
    "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_RAWIO",
    "DAC_READ_SEARCH", "NET_RAW", "SYS_MODULE", "MKNOD",
    "AUDIT_WRITE", "SETUID", "SETGID", "ALL",
}


def check_excessive_capabilities(config: dict) -> dict | None:
    """D004 — Detect dangerous Linux capabilities added to a container."""
    caps_add: list[str] = config.get("capabilities", {}).get("add", [])
    dangerous = [c for c in caps_add if c.upper() in _DANGEROUS_CAPABILITIES]
    if dangerous:
        return {
            "rule_id": "D004",
            "title": "Excessive or dangerous capabilities granted",
            "severity": "HIGH",
            "description": (
                "The container has been granted Linux capabilities that "
                "expand its attack surface. Capabilities like SYS_ADMIN or "
                "ALL can enable container escape."
            ),
            "evidence": f"cap_add={dangerous}",
            "remediation": (
                "Drop all capabilities (--cap-drop ALL) and add back only "
                "those strictly required by the workload."
            ),
        }
    return None


# -----------------------------------------------------------------------
# D005 — Host network mode
# -----------------------------------------------------------------------
def check_host_network(config: dict) -> dict | None:
    """D005 — Detect containers using the host network namespace."""
    if config.get("network_mode") == "host":
        return {
            "rule_id": "D005",
            "title": "Container uses host network mode",
            "severity": "HIGH",
            "description": (
                "The container shares the host's network namespace. This "
                "exposes all host network interfaces and listening services "
                "to the container and removes network isolation."
            ),
            "evidence": f"network_mode='host' on container {config.get('container_name', 'unknown')}",
            "remediation": (
                "Use the default bridge network or a user-defined network. "
                "Publish only the ports the service needs with -p."
            ),
        }
    return None


# -----------------------------------------------------------------------
# D006 — Sensitive host path mounts
# -----------------------------------------------------------------------
_SENSITIVE_PATHS = ("/etc", "/root", "/var/run", "/proc", "/sys", "/dev")


def check_sensitive_mounts(config: dict) -> dict | None:
    """D006 — Detect bind mounts of sensitive host directories."""
    mounts = config.get("mounts", [])
    sensitive: list[str] = []
    for m in mounts:
        src = m.get("source", "")
        # Check if the source path starts with a sensitive prefix
        for sp in _SENSITIVE_PATHS:
            if src == sp or src.startswith(sp + "/"):
                sensitive.append(src)
                break
    if sensitive:
        return {
            "rule_id": "D006",
            "title": "Sensitive host paths mounted into container",
            "severity": "HIGH",
            "description": (
                "The container has bind mounts from sensitive host "
                "directories. An attacker inside the container could read "
                "or modify critical host files."
            ),
            "evidence": f"sensitive mounts: {sensitive}",
            "remediation": (
                "Avoid mounting sensitive host paths. Use named volumes or "
                "copy only the specific files the application requires."
            ),
        }
    return None


# -----------------------------------------------------------------------
# D007 — Unnecessary exposed ports
# -----------------------------------------------------------------------
_RISKY_PORTS = {"22", "23", "3389", "5900", "6379", "27017", "11211"}


def check_exposed_ports(config: dict) -> dict | None:
    """D007 — Detect commonly risky ports exposed to the host."""
    port_bindings: dict = config.get("port_bindings") or {}
    exposed_risky: list[str] = []
    for port_proto in port_bindings:
        port = port_proto.split("/")[0]
        if port in _RISKY_PORTS:
            exposed_risky.append(port_proto)

    # Also check the ports map from network settings
    ports_map: dict = config.get("ports") or {}
    for port_proto, bindings in ports_map.items():
        port = port_proto.split("/")[0]
        if port in _RISKY_PORTS and bindings:
            if port_proto not in exposed_risky:
                exposed_risky.append(port_proto)

    if exposed_risky:
        return {
            "rule_id": "D007",
            "title": "Unnecessary or risky ports exposed",
            "severity": "MEDIUM",
            "description": (
                "The container exposes ports commonly associated with "
                "administrative or insecure services (SSH, RDP, VNC, etc.)."
            ),
            "evidence": f"risky exposed ports: {exposed_risky}",
            "remediation": (
                "Remove port mappings that are not required. Use internal "
                "Docker networks for inter-container communication instead "
                "of publishing ports to the host."
            ),
        }
    return None


# -----------------------------------------------------------------------
# D008 — Missing resource limits
# -----------------------------------------------------------------------
def check_missing_resource_limits(config: dict) -> dict | None:
    """D008 — Detect containers without memory or CPU limits."""
    limits = config.get("resource_limits", {})
    memory = limits.get("memory", 0)
    nano_cpus = limits.get("nano_cpus", 0)
    cpu_shares = limits.get("cpu_shares", 0)
    cpu_quota = limits.get("cpu_quota", 0)

    no_memory = memory == 0
    no_cpu = nano_cpus == 0 and cpu_quota == 0 and cpu_shares in (0, 1024)

    if no_memory or no_cpu:
        missing: list[str] = []
        if no_memory:
            missing.append("memory")
        if no_cpu:
            missing.append("CPU")
        return {
            "rule_id": "D008",
            "title": "Missing container resource limits",
            "severity": "MEDIUM",
            "description": (
                "The container has no explicit memory and/or CPU limits. "
                "A resource-intensive or compromised container can starve "
                "other workloads and the host."
            ),
            "evidence": f"missing limits: {', '.join(missing)}",
            "remediation": (
                "Set --memory and --cpus (or --cpu-shares / --cpu-quota) "
                "to appropriate values for the workload."
            ),
        }
    return None


# -----------------------------------------------------------------------
# D009 — Insecure image reference
# -----------------------------------------------------------------------
def check_insecure_image(config: dict) -> dict | None:
    """D009 — Detect images referenced with :latest or without a digest."""
    image: str = config.get("image", "")
    image_id: str = config.get("image_id", "")

    uses_latest = image.endswith(":latest") or (":" not in image and "@" not in image)
    no_digest = "@sha256:" not in image and "@sha256:" not in image_id

    if uses_latest or no_digest:
        issues: list[str] = []
        if uses_latest:
            issues.append("uses :latest tag (or no tag)")
        if no_digest:
            issues.append("no image digest pinned")
        return {
            "rule_id": "D009",
            "title": "Insecure image reference",
            "severity": "MEDIUM",
            "description": (
                "The container image is referenced with the :latest tag or "
                "without a digest pin. This makes builds non-reproducible "
                "and vulnerable to tag-mutation attacks."
            ),
            "evidence": f"image='{image}', issues: {', '.join(issues)}",
            "remediation": (
                "Pin images to a specific version tag AND a sha256 digest, "
                "e.g. myimage:1.2.3@sha256:abc123..."
            ),
        }
    return None


# -----------------------------------------------------------------------
# D010 — Docker API exposure hints
# -----------------------------------------------------------------------
_TCP_SOCKET_INDICATORS = ("tcp://", "2375", "2376")


def check_docker_api_exposure(config: dict) -> dict | None:
    """D010 — Detect hints that the Docker API is exposed over TCP."""
    env_vars: list[str] = config.get("env", [])
    labels: dict = config.get("labels", {})

    evidence_parts: list[str] = []

    # Check environment variables
    for var in env_vars:
        for indicator in _TCP_SOCKET_INDICATORS:
            if indicator in var:
                evidence_parts.append(f"env: {var.split('=', 1)[0]}")
                break

    # Check port bindings for 2375/2376
    port_bindings: dict = config.get("port_bindings") or {}
    for port_proto in port_bindings:
        port = port_proto.split("/")[0]
        if port in ("2375", "2376"):
            evidence_parts.append(f"port binding: {port_proto}")

    ports_map: dict = config.get("ports") or {}
    for port_proto, bindings in ports_map.items():
        port = port_proto.split("/")[0]
        if port in ("2375", "2376") and bindings:
            evidence_parts.append(f"port: {port_proto}")

    # Check labels
    for key, value in labels.items():
        combined = f"{key}={value}"
        for indicator in _TCP_SOCKET_INDICATORS:
            if indicator in combined:
                evidence_parts.append(f"label: {key}")
                break

    if evidence_parts:
        return {
            "rule_id": "D010",
            "title": "Docker API may be exposed over TCP",
            "severity": "CRITICAL",
            "description": (
                "Indicators suggest the Docker daemon API may be accessible "
                "over TCP (ports 2375/2376). An unauthenticated TCP socket "
                "gives any network client full root-level control of the host."
            ),
            "evidence": "; ".join(evidence_parts),
            "remediation": (
                "Disable TCP socket exposure for the Docker daemon. If remote "
                "access is required, enable TLS mutual authentication and "
                "restrict access via firewall rules."
            ),
        }
    return None


# -----------------------------------------------------------------------
# Rule registry
# -----------------------------------------------------------------------

DOCKER_RULES: list = [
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
]


def get_all_docker_rules() -> list:
    """Return a copy of the full list of Docker detection rule functions."""
    return list(DOCKER_RULES)
