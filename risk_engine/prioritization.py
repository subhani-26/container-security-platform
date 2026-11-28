"""
Risk categorisation and prioritisation module.

Classifies scored findings into Critical / High / Medium / Low buckets
and produces prioritised reports.
"""

from __future__ import annotations

from typing import Any

from .scoring import RiskScorer


class RiskPrioritizer:
    """Classify and prioritise security findings by risk score."""

    RISK_THRESHOLDS = [
        (80, "CRITICAL"),
        (60, "HIGH"),
        (40, "MEDIUM"),
        (0, "LOW"),
    ]

    def __init__(self) -> None:
        self.scorer = RiskScorer()

    # ------------------------------------------------------------------ #
    # Classification
    # ------------------------------------------------------------------ #
    def classify_risk(self, score: float) -> str:
        """Return the risk level string for a numeric score."""
        for threshold, level in self.RISK_THRESHOLDS:
            if score >= threshold:
                return level
        return "LOW"

    # ------------------------------------------------------------------ #
    # Assess a single finding
    # ------------------------------------------------------------------ #
    def assess_finding(
        self,
        finding: dict,
        vuln_data: dict | None = None,
        config: dict | None = None,
    ) -> dict:
        """Produce a full risk-assessment dict for one finding."""
        scored = self.scorer.score_finding(finding, config=config, vuln_data=vuln_data)
        risk_level = self.classify_risk(scored["risk_score"])

        return {
            "resource_name": finding.get("resource_name", finding.get("container_name", "unknown")),
            "rule_id": finding.get("rule_id", finding.get("cve_id", "N/A")),
            "title": finding.get("title", ""),
            "severity": finding.get("severity", "MEDIUM"),
            "risk_score": scored["risk_score"],
            "risk_level": risk_level,
            "severity_score": scored["severity_score"],
            "exposure_score": scored["exposure_score"],
            "exploitability_score": scored["exploitability_score"],
            "impact_score": scored["impact_score"],
            "known_exploit_score": scored["known_exploit_score"],
        }

    # ------------------------------------------------------------------ #
    # Prioritise a list of findings
    # ------------------------------------------------------------------ #
    def prioritize_findings(
        self,
        findings: list[dict],
        vulnerabilities: list[dict] | None = None,
        configs: dict | None = None,
    ) -> list[dict]:
        """Score, classify and sort *all* findings (highest risk first).

        Parameters
        ----------
        findings:
            Misconfiguration findings from the detection engine.
        vulnerabilities:
            Optional CVE / vulnerability records to merge in.
        configs:
            Optional mapping ``{resource_name: config_dict}`` for exposure /
            impact scoring.
        """
        configs = configs or {}
        assessed: list[dict] = []

        # Score misconfiguration findings
        for f in findings:
            res_name = f.get("resource_name", f.get("container_name", "unknown"))
            config = configs.get(res_name, {})
            assessed.append(self.assess_finding(f, config=config))

        # Score vulnerability findings
        for v in (vulnerabilities or []):
            vuln_finding = {
                "rule_id": v.get("cve_id", "CVE-UNKNOWN"),
                "title": v.get("description", "")[:120],
                "severity": v.get("severity", "MEDIUM"),
                "resource_name": v.get("container_name", "unknown"),
                "cve_id": v.get("cve_id"),
            }
            res_name = v.get("container_name", "unknown")
            config = configs.get(res_name, {})
            assessed.append(self.assess_finding(vuln_finding, vuln_data=v, config=config))

        # Sort descending by risk score
        assessed.sort(key=lambda a: a["risk_score"], reverse=True)
        return assessed

    # ------------------------------------------------------------------ #
    # Summary / reporting helpers
    # ------------------------------------------------------------------ #
    def generate_risk_summary(self, prioritized: list[dict]) -> dict:
        """Return an aggregate summary of risk-assessed findings."""
        summary: dict[str, Any] = {
            "total": len(prioritized),
            "by_level": {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0},
            "avg_risk_score": 0.0,
            "max_risk_score": 0.0,
            "top_10": [],
        }

        if not prioritized:
            return summary

        for item in prioritized:
            level = item.get("risk_level", "LOW")
            summary["by_level"][level] = summary["by_level"].get(level, 0) + 1

        scores = [item["risk_score"] for item in prioritized]
        summary["avg_risk_score"] = round(sum(scores) / len(scores), 2)
        summary["max_risk_score"] = max(scores)
        summary["top_10"] = prioritized[:10]

        return summary
