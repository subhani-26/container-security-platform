"""
Risk scoring algorithm for the Container Security Assessment Platform.

Implements a weighted risk-scoring formula:
    R = 0.35×S + 0.20×E + 0.20×X + 0.15×I + 0.10×K

where S = severity, E = exposure, X = exploitability, I = impact,
K = known-exploit status.  All factors are normalised to 0-100.
"""

from __future__ import annotations

from typing import Any


class RiskScorer:
    """Calculate risk scores for security findings and vulnerabilities."""

    # Weight constants
    S_WEIGHT = 0.35  # Severity
    E_WEIGHT = 0.20  # Exposure
    X_WEIGHT = 0.20  # Exploitability
    I_WEIGHT = 0.15  # Impact
    K_WEIGHT = 0.10  # Known-exploited status

    # Severity mapping
    SEVERITY_MAP: dict[str, float] = {
        "CRITICAL": 100.0,
        "HIGH": 80.0,
        "MEDIUM": 50.0,
        "LOW": 25.0,
        "INFO": 10.0,
    }

    # Dangerous Linux capabilities
    DANGEROUS_CAPS = {
        "SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "SYS_RAWIO",
        "DAC_OVERRIDE", "SETUID", "SETGID", "NET_RAW", "ALL",
    }

    # Sensitive mount paths
    SENSITIVE_PATHS = {
        "/", "/etc", "/root", "/var/run/docker.sock",
        "/proc", "/sys", "/dev", "/var/log",
    }

    # ------------------------------------------------------------------ #
    # Main scoring
    # ------------------------------------------------------------------ #
    def calculate_risk_score(
        self,
        severity: float,
        exposure: float,
        exploitability: float,
        impact: float,
        known_exploited: float,
    ) -> float:
        """Return the weighted risk score (0-100)."""
        score = (
            self.S_WEIGHT * severity
            + self.E_WEIGHT * exposure
            + self.X_WEIGHT * exploitability
            + self.I_WEIGHT * impact
            + self.K_WEIGHT * known_exploited
        )
        return round(min(max(score, 0.0), 100.0), 2)

    # ------------------------------------------------------------------ #
    # Factor helpers
    # ------------------------------------------------------------------ #
    def normalize_severity(self, severity: str) -> float:
        """Map a severity label to a 0-100 score."""
        return self.SEVERITY_MAP.get(severity.upper(), 25.0)

    def calculate_exposure(self, config: dict) -> float:
        """Estimate how exposed a workload is (0-100)."""
        score = 0.0

        # Host-network mode ⇒ highest exposure
        network_mode = str(config.get("network_mode", "")).lower()
        if network_mode == "host":
            score += 40.0

        # Published ports (list of port strings/dicts, or Docker NetworkSettings.Ports dict)
        ports = config.get("ports") or config.get("ports_json") or []
        if isinstance(ports, str):
            import json
            try:
                ports = json.loads(ports)
            except (json.JSONDecodeError, TypeError):
                ports = []
        if isinstance(ports, dict):
            extracted_ports = []
            for container_port, bindings in ports.items():
                if bindings:
                    for b in bindings:
                        if isinstance(b, dict) and b.get("HostPort"):
                            extracted_ports.append(b["HostPort"])
                else:
                    extracted_ports.append(str(container_port).split("/", 1)[0])
            ports = extracted_ports
        if ports:
            score += min(len(ports) * 10, 30)

        # Privileged
        if config.get("privileged"):
            score += 20.0

        # Public-facing hint (port 80/443 exposed)
        for p in ports:
            host_port = str(p) if isinstance(p, (int, str)) else str(p.get("HostPort", ""))
            if host_port in ("80", "443", "8080", "8443"):
                score += 10.0
                break

        return min(score, 100.0)

    def calculate_exploitability(self, vuln_data: dict | None = None) -> float:
        """Estimate exploitability (0-100) from CVSS-style metrics."""
        if not vuln_data:
            return 30.0  # default moderate

        score = 0.0

        # CVSS exploitability sub-score (already 0-10 in NVD)
        cvss_exploit = vuln_data.get("exploitability_score")
        if cvss_exploit is not None:
            return min(float(cvss_exploit) * 10, 100.0)

        # Attack vector
        av = str(vuln_data.get("attack_vector", "")).upper()
        av_scores = {"NETWORK": 40, "ADJACENT": 25, "LOCAL": 15, "PHYSICAL": 5}
        score += av_scores.get(av, 20)

        # Attack complexity
        ac = str(vuln_data.get("attack_complexity", "")).upper()
        score += 30 if ac == "LOW" else 10

        # Privileges required
        pr = str(vuln_data.get("privileges_required", "")).upper()
        pr_scores = {"NONE": 30, "LOW": 15, "HIGH": 5}
        score += pr_scores.get(pr, 10)

        return min(score, 100.0)

    def calculate_impact(self, config: dict) -> float:
        """Estimate potential impact of compromise (0-100)."""
        score = 0.0

        # Privileged mode
        if config.get("privileged"):
            score += 35.0

        # Root user
        user = str(config.get("user", ""))
        if user in ("", "root", "0"):
            score += 20.0

        # Dangerous capabilities (list or Docker {"add": [...], "drop": [...]} dict)
        caps = config.get("capabilities") or config.get("cap_add") or []
        if isinstance(caps, str):
            import json
            try:
                caps = json.loads(caps)
            except (json.JSONDecodeError, TypeError):
                caps = []
        if isinstance(caps, dict):
            caps = caps.get("add") or []
        dangerous = set(str(c).upper() for c in caps) & self.DANGEROUS_CAPS
        if dangerous:
            score += min(len(dangerous) * 10, 25)

        # Sensitive mounts
        mounts = config.get("mounts") or []
        if isinstance(mounts, str):
            import json
            try:
                mounts = json.loads(mounts)
            except (json.JSONDecodeError, TypeError):
                mounts = []
        for m in mounts:
            source = m.get("Source", m.get("source", "")) if isinstance(m, dict) else str(m)
            if any(source.startswith(sp) for sp in self.SENSITIVE_PATHS):
                score += 10.0
                break

        # Host PID / network
        if config.get("pid_mode") == "host":
            score += 10.0

        return min(score, 100.0)

    def calculate_known_exploit(self, cve_data: dict | None = None) -> float:
        """Return 100 if CVE is in CISA KEV or has known exploits, else lower."""
        if not cve_data:
            return 0.0

        if cve_data.get("exploited_in_wild") or cve_data.get("in_cisa_kev"):
            return 100.0

        # Exploit-DB / Metasploit references hint at public exploit
        refs = cve_data.get("references") or []
        exploit_sources = ("exploit-db.com", "metasploit", "packetstorm")
        for ref in refs:
            ref_lower = str(ref).lower()
            if any(src in ref_lower for src in exploit_sources):
                return 75.0

        # Has a CVSS score ≥ 9?  Likely weaponised soon
        cvss = cve_data.get("cvss_score", 0)
        if cvss and float(cvss) >= 9.0:
            return 50.0

        return 10.0

    # ------------------------------------------------------------------ #
    # Convenience
    # ------------------------------------------------------------------ #
    def score_finding(
        self,
        finding: dict,
        config: dict | None = None,
        vuln_data: dict | None = None,
    ) -> dict:
        """Score a single finding and return a risk-assessment dict."""
        config = config or {}
        severity_score = self.normalize_severity(finding.get("severity", "MEDIUM"))
        exposure_score = self.calculate_exposure(config)
        exploitability_score = self.calculate_exploitability(vuln_data)
        impact_score = self.calculate_impact(config)
        known_exploit_score = self.calculate_known_exploit(vuln_data)

        risk_score = self.calculate_risk_score(
            severity_score,
            exposure_score,
            exploitability_score,
            impact_score,
            known_exploit_score,
        )

        return {
            "risk_score": risk_score,
            "severity_score": severity_score,
            "exposure_score": exposure_score,
            "exploitability_score": exploitability_score,
            "impact_score": impact_score,
            "known_exploit_score": known_exploit_score,
            "finding": finding,
        }
