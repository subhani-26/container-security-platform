"""
Feature extraction and preprocessing for ML-based security analysis.

Converts raw container / Kubernetes configuration dictionaries into
numeric feature vectors suitable for scikit-learn models.
"""

from __future__ import annotations

import json
from typing import Any

import numpy as np


class ConfigPreprocessor:
    """Extract and normalise features from container configurations."""

    # Capabilities considered dangerous
    DANGEROUS_CAPS = {
        "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_RAWIO",
        "DAC_OVERRIDE", "SETUID", "SETGID", "NET_RAW", "ALL",
        "SYS_MODULE", "MKNOD", "AUDIT_WRITE",
    }

    # Sensitive host paths
    SENSITIVE_PATHS = {
        "/", "/etc", "/root", "/var/run/docker.sock",
        "/proc", "/sys", "/dev", "/var/log", "/home",
    }

    # ------------------------------------------------------------------ #
    # Feature extraction
    # ------------------------------------------------------------------ #
    def extract_features(self, config: dict) -> dict:
        """Extract numeric features from a container / K8s config.

        Returns a dict with these keys (all 0 or 1 unless noted):
            is_privileged, is_root, has_docker_socket, num_capabilities,
            num_dangerous_capabilities, has_host_network, num_sensitive_mounts,
            num_exposed_ports, has_resource_limits, has_security_context,
            image_uses_latest_tag, has_read_only_rootfs, has_pid_host,
            has_ipc_host, num_volumes
        """
        features: dict[str, float] = {}

        # Privileged mode
        features["is_privileged"] = 1.0 if config.get("privileged") else 0.0

        # Root user
        user = str(config.get("user", ""))
        features["is_root"] = 1.0 if user in ("", "root", "0") else 0.0

        # Docker socket
        mounts = self._parse_json_field(config.get("mounts") or config.get("mounts_json") or [])
        features["has_docker_socket"] = 1.0 if any(
            "docker.sock" in str(m.get("Source", m.get("source", m))) for m in mounts
        ) else 0.0

        # Capabilities
        caps = self._parse_json_field(config.get("capabilities") or config.get("cap_add") or config.get("capabilities_json") or [])
        features["num_capabilities"] = float(len(caps))
        features["num_dangerous_capabilities"] = float(
            len(set(c.upper() for c in caps) & self.DANGEROUS_CAPS)
        )

        # Host network
        network_mode = str(config.get("network_mode", "")).lower()
        features["has_host_network"] = 1.0 if network_mode == "host" else 0.0

        # Sensitive mounts
        sensitive_count = 0
        for m in mounts:
            source = str(m.get("Source", m.get("source", m)))
            if any(source == sp or source.startswith(sp + "/") for sp in self.SENSITIVE_PATHS):
                sensitive_count += 1
        features["num_sensitive_mounts"] = float(sensitive_count)

        # Exposed ports
        ports = self._parse_json_field(config.get("ports") or config.get("ports_json") or [])
        features["num_exposed_ports"] = float(len(ports))

        # Resource limits
        limits = config.get("resource_limits") or config.get("resources") or {}
        has_limits = bool(limits.get("Memory") or limits.get("NanoCpus")
                         or limits.get("CpuShares") or limits.get("limits"))
        features["has_resource_limits"] = 1.0 if has_limits else 0.0

        # Security context (K8s)
        sec_ctx = config.get("security_context") or config.get("securityContext")
        features["has_security_context"] = 1.0 if sec_ctx else 0.0

        # Image tag
        image = str(config.get("image", ""))
        tag = str(config.get("tag", ""))
        if tag:
            uses_latest = tag == "latest"
        else:
            uses_latest = image.endswith(":latest") or ":" not in image
        features["image_uses_latest_tag"] = 1.0 if uses_latest else 0.0

        # Read-only root filesystem
        ro = config.get("read_only_rootfs") or (sec_ctx or {}).get("readOnlyRootFilesystem")
        features["has_read_only_rootfs"] = 1.0 if ro else 0.0

        # PID / IPC host modes
        features["has_pid_host"] = 1.0 if config.get("pid_mode") == "host" else 0.0
        features["has_ipc_host"] = 1.0 if config.get("ipc_mode") == "host" else 0.0

        # Total volumes
        features["num_volumes"] = float(len(mounts))

        return features

    # ------------------------------------------------------------------ #
    # Dataset preparation
    # ------------------------------------------------------------------ #
    FEATURE_NAMES = [
        "is_privileged", "is_root", "has_docker_socket",
        "num_capabilities", "num_dangerous_capabilities",
        "has_host_network", "num_sensitive_mounts", "num_exposed_ports",
        "has_resource_limits", "has_security_context",
        "image_uses_latest_tag", "has_read_only_rootfs",
        "has_pid_host", "has_ipc_host", "num_volumes",
    ]

    def prepare_dataset(
        self, configs: list[dict], labels: list[int]
    ) -> tuple[np.ndarray, np.ndarray]:
        """Return (feature_matrix, labels_array) for a list of configs.

        Parameters
        ----------
        configs : list[dict]
            Raw container / K8s configurations.
        labels : list[int]
            1 = insecure, 0 = secure.
        """
        rows = []
        for cfg in configs:
            feat = self.extract_features(cfg)
            rows.append([feat.get(fn, 0.0) for fn in self.FEATURE_NAMES])
        X = np.array(rows, dtype=np.float64)
        y = np.array(labels, dtype=np.int32)
        return X, y

    def normalize_features(self, X: np.ndarray) -> np.ndarray:
        """Standard-scale features (zero mean, unit variance)."""
        from sklearn.preprocessing import StandardScaler
        scaler = StandardScaler()
        return scaler.fit_transform(X)

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    @staticmethod
    def _parse_json_field(value: Any) -> list:
        """Parse a value that may be a JSON string or already a list."""
        if isinstance(value, str):
            try:
                parsed = json.loads(value)
                return parsed if isinstance(parsed, list) else []
            except (json.JSONDecodeError, TypeError):
                return []
        if isinstance(value, list):
            return value
        return []
