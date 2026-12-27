"""
Docker environment discovery module.

Connects to the local Docker Engine and inventories containers, images,
and their security-relevant configuration.
"""

from __future__ import annotations

import logging
from datetime import datetime
from typing import Any

try:
    import docker
    from docker.errors import DockerException, NotFound, APIError
except ImportError:
    docker = None  # type: ignore[assignment]
    DockerException = Exception  # type: ignore[misc,assignment]
    NotFound = Exception  # type: ignore[misc,assignment]
    APIError = Exception  # type: ignore[misc,assignment]

logger = logging.getLogger(__name__)

# Environment variable names that typically hold secrets — we redact their
# values in the output to avoid leaking credentials.
_SECRET_ENV_PREFIXES = (
    "PASSWORD", "SECRET", "TOKEN", "KEY", "CREDENTIAL", "API_KEY",
    "AWS_SECRET", "DB_PASS", "PRIVATE",
)


class DockerDiscovery:
    """Discovers and inventories the local Docker environment."""

    def __init__(self) -> None:
        """Attempt to connect to the Docker Engine via ``docker.from_env()``.

        If Docker is unavailable (daemon not running, library not installed,
        etc.) the instance is still created but ``is_connected()`` will return
        ``False``.
        """
        self.client: Any | None = None
        self._connected: bool = False

        if docker is None:
            logger.warning("docker Python package is not installed")
            return

        try:
            self.client = docker.from_env()
            # Quick connectivity check
            self.client.ping()
            self._connected = True
            logger.info("Connected to Docker Engine")
        except DockerException as exc:
            logger.warning("Could not connect to Docker Engine: %s", exc)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Unexpected error connecting to Docker: %s", exc)

    # ------------------------------------------------------------------
    # Public helpers
    # ------------------------------------------------------------------

    def is_connected(self) -> bool:
        """Return ``True`` when a working Docker Engine connection exists."""
        return self._connected

    # ------------------------------------------------------------------
    # Container enumeration
    # ------------------------------------------------------------------

    def get_containers(self, all_containers: bool = True) -> list[dict]:
        """Return a list of container summary dicts.

        Parameters
        ----------
        all_containers:
            When *True* (default) include stopped containers.
        """
        if not self._connected or self.client is None:
            logger.warning("Docker not connected — cannot list containers")
            return []

        try:
            containers = self.client.containers.list(all=all_containers)
            result: list[dict] = []
            for c in containers:
                network_settings = {}
                try:
                    network_settings = c.attrs.get("NetworkSettings", {})
                except Exception:  # noqa: BLE001
                    pass

                result.append({
                    "id": c.short_id,
                    "full_id": c.id,
                    "name": c.name,
                    "image": str(c.image.tags[0]) if c.image.tags else str(c.image.id),
                    "status": c.status,
                    "created": c.attrs.get("Created", ""),
                    "network_settings": {
                        "networks": list(network_settings.get("Networks", {}).keys()),
                        "ip_address": network_settings.get("IPAddress", ""),
                        "ports": network_settings.get("Ports", {}),
                    },
                })
            return result
        except DockerException as exc:
            logger.error("Error listing containers: %s", exc)
            return []

    def get_container_details(self, container_id: str) -> dict:
        """Return detailed information about a single container.

        Includes config, network settings, mounts, ports, capabilities,
        user, pid_mode, and privileged status.
        """
        if not self._connected or self.client is None:
            return {"error": "Docker not connected"}

        try:
            container = self.client.containers.get(container_id)
            attrs = container.attrs
            host_config = attrs.get("HostConfig", {})
            config = attrs.get("Config", {})
            network_settings = attrs.get("NetworkSettings", {})
            mounts = attrs.get("Mounts", [])

            return {
                "id": container.short_id,
                "full_id": container.id,
                "name": container.name,
                "image": config.get("Image", ""),
                "status": container.status,
                "created": attrs.get("Created", ""),
                "config": {
                    "hostname": config.get("Hostname", ""),
                    "user": config.get("User", ""),
                    "env": config.get("Env", []),
                    "cmd": config.get("Cmd", []),
                    "entrypoint": config.get("Entrypoint", []),
                    "labels": config.get("Labels", {}),
                    "working_dir": config.get("WorkingDir", ""),
                },
                "host_config": {
                    "privileged": host_config.get("Privileged", False),
                    "pid_mode": host_config.get("PidMode", ""),
                    "network_mode": host_config.get("NetworkMode", ""),
                    "cap_add": host_config.get("CapAdd") or [],
                    "cap_drop": host_config.get("CapDrop") or [],
                    "security_opt": host_config.get("SecurityOpt") or [],
                    "read_only_rootfs": host_config.get("ReadonlyRootfs", False),
                    "memory_limit": host_config.get("Memory", 0),
                    "cpu_shares": host_config.get("CpuShares", 0),
                    "nano_cpus": host_config.get("NanoCpus", 0),
                    "restart_policy": host_config.get("RestartPolicy", {}),
                },
                "network": {
                    "networks": list(network_settings.get("Networks", {}).keys()),
                    "ip_address": network_settings.get("IPAddress", ""),
                    "ports": network_settings.get("Ports", {}),
                },
                "mounts": [
                    {
                        "type": m.get("Type", ""),
                        "source": m.get("Source", ""),
                        "destination": m.get("Destination", ""),
                        "mode": m.get("Mode", ""),
                        "rw": m.get("RW", False),
                    }
                    for m in mounts
                ],
                "ports": host_config.get("PortBindings") or {},
            }
        except NotFound:
            return {"error": f"Container {container_id} not found"}
        except DockerException as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------------
    # Image enumeration
    # ------------------------------------------------------------------

    def get_images(self) -> list[dict]:
        """Return a list of image summary dicts."""
        if not self._connected or self.client is None:
            logger.warning("Docker not connected — cannot list images")
            return []

        try:
            images = self.client.images.list()
            result: list[dict] = []
            for img in images:
                result.append({
                    "id": img.short_id,
                    "full_id": img.id,
                    "tags": img.tags,
                    "size": img.attrs.get("Size", 0),
                    "created": img.attrs.get("Created", ""),
                })
            return result
        except DockerException as exc:
            logger.error("Error listing images: %s", exc)
            return []

    # ------------------------------------------------------------------
    # Security-relevant configuration extraction
    # ------------------------------------------------------------------

    def get_container_config(self, container_id: str) -> dict:
        """Extract security-relevant configuration for a container.

        Environment variable values are redacted for names that look like
        secrets (contain PASSWORD, TOKEN, KEY, etc.).
        """
        if not self._connected or self.client is None:
            return {"error": "Docker not connected"}

        try:
            container = self.client.containers.get(container_id)
            attrs = container.attrs
            host_config = attrs.get("HostConfig", {})
            config = attrs.get("Config", {})
            mounts = attrs.get("Mounts", [])
            network_settings = attrs.get("NetworkSettings", {})

            # Redact secret-looking env vars
            safe_env: list[str] = []
            for var in config.get("Env", []):
                name = var.split("=", 1)[0] if "=" in var else var
                if any(s in name.upper() for s in _SECRET_ENV_PREFIXES):
                    safe_env.append(f"{name}=<REDACTED>")
                else:
                    safe_env.append(var)

            return {
                "container_id": container.short_id,
                "container_name": container.name,
                "image": config.get("Image", ""),
                "image_id": attrs.get("Image", ""),
                "privileged": host_config.get("Privileged", False),
                "capabilities": {
                    "add": host_config.get("CapAdd") or [],
                    "drop": host_config.get("CapDrop") or [],
                },
                "network_mode": host_config.get("NetworkMode", ""),
                "pid_mode": host_config.get("PidMode", ""),
                "user": config.get("User", ""),
                "mounts": [
                    {
                        "type": m.get("Type", ""),
                        "source": m.get("Source", ""),
                        "destination": m.get("Destination", ""),
                        "mode": m.get("Mode", ""),
                        "rw": m.get("RW", False),
                    }
                    for m in mounts
                ],
                "ports": network_settings.get("Ports", {}),
                "port_bindings": host_config.get("PortBindings") or {},
                "resource_limits": {
                    "memory": host_config.get("Memory", 0),
                    "memory_swap": host_config.get("MemorySwap", 0),
                    "cpu_shares": host_config.get("CpuShares", 0),
                    "nano_cpus": host_config.get("NanoCpus", 0),
                    "cpu_quota": host_config.get("CpuQuota", 0),
                    "cpu_period": host_config.get("CpuPeriod", 0),
                    "pids_limit": host_config.get("PidsLimit", 0),
                },
                "security_opt": host_config.get("SecurityOpt") or [],
                "read_only_rootfs": host_config.get("ReadonlyRootfs", False),
                "env": safe_env,
                "labels": config.get("Labels", {}),
                "registry_exposure": self._probe_local_registry_if_bound(
                    host_config.get("PortBindings") or {},
                    network_settings.get("Ports") or {},
                ),
            }
        except NotFound:
            return {"error": f"Container {container_id} not found"}
        except DockerException as exc:
            return {"error": str(exc)}

    # ------------------------------------------------------------------
    # Authorized read-only Docker Registry API check (A2)
    # ------------------------------------------------------------------

    @staticmethod
    def check_registry_endpoint(
        host: str = "127.0.0.1",
        port: int = 5000,
        timeout: float = 2.0,
        use_tls: bool = False,
    ) -> dict:
        """Perform a safe, read-only signature check against a Docker Registry API.

        Checks the ``Docker-Distribution-Api-Version`` header on ``/v2/`` and
        optionally counts repositories on ``/v2/_catalog`` when unauthenticated.
        Never issues mutating HTTP requests (no PUT/DELETE).
        """
        import requests

        scheme = "https" if use_tls else "http"
        base = f"{scheme}://{host}:{port}"
        result: dict[str, Any] = {
            "endpoint": f"{base}/v2/",
            "reachable": False,
            "is_registry": False,
            "unauthenticated": False,
            "status_code": None,
            "api_version": None,
            "repository_count": None,
        }
        try:
            resp = requests.get(f"{base}/v2/", timeout=timeout, verify=use_tls)
            result["reachable"] = True
            result["status_code"] = resp.status_code
            api_ver = resp.headers.get("Docker-Distribution-Api-Version")
            if api_ver:
                result["is_registry"] = True
                result["api_version"] = api_ver
            if resp.status_code == 200 and result["is_registry"]:
                result["unauthenticated"] = True
                try:
                    cat = requests.get(f"{base}/v2/_catalog", timeout=timeout, verify=use_tls)
                    if cat.status_code == 200:
                        data = cat.json()
                        repos = data.get("repositories") if isinstance(data, dict) else None
                        if isinstance(repos, list):
                            result["repository_count"] = len(repos)
                except Exception:  # noqa: BLE001
                    pass
        except Exception as exc:  # noqa: BLE001
            result["error"] = str(exc)
        return result

    def _probe_local_registry_if_bound(
        self, port_bindings: dict, ports: dict
    ) -> dict | None:
        """Probe localhost only when a container explicitly publishes port 5000."""
        for mapping in (port_bindings, ports):
            if not isinstance(mapping, dict):
                continue
            for port_proto, bindings in mapping.items():
                if str(port_proto).split("/")[0] == "5000" and bindings:
                    first = bindings[0] if isinstance(bindings, list) else None
                    host_port = (
                        int(first["HostPort"])
                        if isinstance(first, dict) and str(first.get("HostPort", "")).isdigit()
                        else 5000
                    )
                    return self.check_registry_endpoint(host="127.0.0.1", port=host_port)
        return None

    # ------------------------------------------------------------------
    # Full discovery
    # ------------------------------------------------------------------

    def discover_all(self) -> dict:
        """Run a full discovery and return a structured inventory.

        Returns a dict with keys ``connected``, ``timestamp``,
        ``containers``, ``images``, and ``container_configs``.
        """
        timestamp = datetime.utcnow().isoformat()

        if not self._connected:
            return {
                "connected": False,
                "timestamp": timestamp,
                "containers": [],
                "images": [],
                "container_configs": [],
            }

        containers = self.get_containers(all_containers=True)
        images = self.get_images()

        # Extract security config for every discovered container
        container_configs: list[dict] = []
        for c in containers:
            cfg = self.get_container_config(c["full_id"])
            if "error" not in cfg:
                container_configs.append(cfg)

        return {
            "connected": True,
            "timestamp": timestamp,
            "containers": containers,
            "images": images,
            "container_configs": container_configs,
        }
