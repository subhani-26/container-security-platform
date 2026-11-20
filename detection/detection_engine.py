"""
Generic detection engine.

Runs a collection of rule functions against container (or resource)
configuration dicts and collects the resulting findings.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from typing import Any, Callable

logger = logging.getLogger(__name__)


class DetectionEngine:
    """Execute security-detection rules against configuration dicts.

    Parameters
    ----------
    rules:
        A list of callable rule functions.  Each rule must accept a single
        ``dict`` argument (the resource config) and return either a finding
        ``dict`` or ``None``.
    """

    def __init__(self, rules: list[Callable[[dict], dict | None]]) -> None:
        self.rules = list(rules)

    # ------------------------------------------------------------------
    # Assessment
    # ------------------------------------------------------------------

    def run_assessment(self, configs: list[dict]) -> list[dict]:
        """Run every rule against every config and return all findings.

        Parameters
        ----------
        configs:
            A list of configuration dicts (e.g. from
            ``DockerDiscovery.get_container_config``).

        Returns
        -------
        list[dict]
            A flat list of finding dicts produced by the rules.
        """
        findings: list[dict] = []
        for config in configs:
            findings.extend(self.run_single(config))
        return findings

    def run_single(self, config: dict) -> list[dict]:
        """Run every rule against a single configuration dict.

        Returns
        -------
        list[dict]
            Findings produced by the rules for this config.
        """
        findings: list[dict] = []
        for rule in self.rules:
            try:
                result = rule(config)
                if result is not None:
                    # Attach the resource name for traceability
                    result.setdefault(
                        "resource_name",
                        config.get("container_name", config.get("name", "unknown")),
                    )
                    findings.append(result)
            except Exception as exc:  # noqa: BLE001
                logger.error(
                    "Rule %s raised an exception on config %s: %s",
                    getattr(rule, "__name__", rule),
                    config.get("container_name", config.get("name", "?")),
                    exc,
                )
        return findings

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    @staticmethod
    def get_summary(findings: list[dict]) -> dict:
        """Produce a summary of findings grouped by severity and rule_id.

        Returns
        -------
        dict
            ``{"total": int, "by_severity": {…}, "by_rule_id": {…}}``
        """
        by_severity: dict[str, int] = defaultdict(int)
        by_rule_id: dict[str, int] = defaultdict(int)

        for f in findings:
            severity = f.get("severity", "UNKNOWN").upper()
            rule_id = f.get("rule_id", "UNKNOWN")
            by_severity[severity] += 1
            by_rule_id[rule_id] += 1

        return {
            "total": len(findings),
            "by_severity": dict(by_severity),
            "by_rule_id": dict(by_rule_id),
        }
