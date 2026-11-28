"""
Pytest tests for the risk scoring and prioritization modules.
"""

from __future__ import annotations

import pytest

from risk_engine.scoring import RiskScorer
from risk_engine.prioritization import RiskPrioritizer


# ---------------------------------------------------------------------------
# RiskScorer — normalize_severity
# ---------------------------------------------------------------------------

def test_normalize_severity_critical():
    scorer = RiskScorer()
    assert scorer.normalize_severity("CRITICAL") == 100.0


def test_normalize_severity_high():
    scorer = RiskScorer()
    assert scorer.normalize_severity("HIGH") == 80.0


def test_normalize_severity_unknown():
    scorer = RiskScorer()
    assert scorer.normalize_severity("UNKNOWN") == 25.0


# ---------------------------------------------------------------------------
# RiskScorer — calculate_risk_score (weighted formula)
# ---------------------------------------------------------------------------

def test_calculate_risk_score_weights():
    scorer = RiskScorer()
    # R = 0.35*S + 0.20*E + 0.20*X + 0.15*I + 0.10*K
    s, e, x, i, k = 100.0, 80.0, 60.0, 40.0, 50.0
    expected = round(
        0.35 * s + 0.20 * e + 0.20 * x + 0.15 * i + 0.10 * k, 2
    )
    result = scorer.calculate_risk_score(s, e, x, i, k)
    assert result == expected


# ---------------------------------------------------------------------------
# RiskScorer — calculate_exposure
# ---------------------------------------------------------------------------

def test_calculate_exposure_host_network():
    scorer = RiskScorer()
    config = {"network_mode": "host"}
    # host network alone gives 40 points
    score = scorer.calculate_exposure(config)
    assert score >= 40.0


def test_calculate_exposure_no_exposure():
    scorer = RiskScorer()
    config = {}
    score = scorer.calculate_exposure(config)
    assert score == 0.0


# ---------------------------------------------------------------------------
# RiskScorer — calculate_impact
# ---------------------------------------------------------------------------

def test_calculate_impact_privileged():
    scorer = RiskScorer()
    config = {"privileged": True}
    score = scorer.calculate_impact(config)
    assert score >= 35.0


# ---------------------------------------------------------------------------
# RiskScorer — calculate_known_exploit
# ---------------------------------------------------------------------------

def test_calculate_known_exploit_kev():
    scorer = RiskScorer()
    cve_data = {"in_cisa_kev": True}
    score = scorer.calculate_known_exploit(cve_data)
    assert score == 100.0


# ---------------------------------------------------------------------------
# RiskScorer — score_finding
# ---------------------------------------------------------------------------

def test_score_finding_complete():
    scorer = RiskScorer()
    finding = {"rule_id": "D001", "severity": "CRITICAL", "title": "Privileged container"}
    config = {"privileged": True, "network_mode": "host"}
    result = scorer.score_finding(finding, config=config)
    expected_keys = {
        "risk_score",
        "severity_score",
        "exposure_score",
        "exploitability_score",
        "impact_score",
        "known_exploit_score",
        "finding",
    }
    assert expected_keys.issubset(result.keys())
    assert 0.0 <= result["risk_score"] <= 100.0


# ---------------------------------------------------------------------------
# RiskPrioritizer — classify_risk
# ---------------------------------------------------------------------------

def test_risk_prioritizer_classify():
    p = RiskPrioritizer()
    assert p.classify_risk(85.0) == "CRITICAL"
    assert p.classify_risk(65.0) == "HIGH"
    assert p.classify_risk(45.0) == "MEDIUM"
    assert p.classify_risk(20.0) == "LOW"


# ---------------------------------------------------------------------------
# RiskPrioritizer — prioritize_findings
# ---------------------------------------------------------------------------

def test_risk_prioritizer_prioritize_findings():
    p = RiskPrioritizer()
    findings = [
        {"rule_id": "D001", "severity": "CRITICAL", "resource_name": "c1"},
        {"rule_id": "D008", "severity": "MEDIUM", "resource_name": "c2"},
        {"rule_id": "D002", "severity": "HIGH", "resource_name": "c3"},
    ]
    result = p.prioritize_findings(findings)
    assert len(result) == 3
    # Must be sorted descending by risk_score
    scores = [r["risk_score"] for r in result]
    assert scores == sorted(scores, reverse=True)


# ---------------------------------------------------------------------------
# RiskPrioritizer — generate_risk_summary
# ---------------------------------------------------------------------------

def test_generate_risk_summary():
    p = RiskPrioritizer()
    findings = [
        {"rule_id": "D001", "severity": "CRITICAL", "resource_name": "c1"},
        {"rule_id": "D002", "severity": "HIGH", "resource_name": "c2"},
    ]
    prioritized = p.prioritize_findings(findings)
    summary = p.generate_risk_summary(prioritized)
    assert "total" in summary
    assert "by_level" in summary
    assert "avg_risk_score" in summary
    assert summary["total"] == 2
    assert isinstance(summary["avg_risk_score"], float)
