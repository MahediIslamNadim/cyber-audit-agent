"""Unit tests for RT-38: Unified Multi-Auditor Red Team Aggregator & SARIF 2.1.0 Correlator."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List

from redteam_unified_aggregator import UnifiedRedTeamAggregator


@dataclass
class _DummyReport:
    findings: List[Dict[str, Any]]

    def to_dict(self) -> Dict[str, Any]:
        return {"findings": self.findings}


def test_deduplication_severity_escalation_and_hotspots(tmp_path: Path) -> None:
    """Overlapping findings should deduplicate, merge sources, escalate severity, and rank hotspots."""
    agg = UnifiedRedTeamAggregator()

    auditor_a_findings = _DummyReport(
        findings=[
            {
                "rule_id": "SSO-004",
                "title": "SAML Signature Disabled",
                "severity": "high",
                "file_path": "./auth/sso.py",
                "line_number": 42,
                "cwe": "CWE-347",
                "mitre_attack": "T1606.002",
                "remediation": "Set wantAssertionsSigned=True.",
                "category": "saml-signature",
            },
            {
                "rule_id": "WS-001",
                "title": "Cleartext ws:// Endpoint",
                "severity": "high",
                "file_path": "auth/sso.py",
                "line_number": 88,
                "cwe": "CWE-319",
                "category": "ws-transport",
            },
        ]
    )
    # Duplicate SSO-004 on same file/line with higher severity ("critical")
    auditor_b_findings = [
        {
            "rule_id": "sso-004",
            "title": "SAML Signature Disabled",
            "severity": "critical",
            "file_path": "auth\\sso.py",
            "line_number": 42,
        }
    ]

    report = agg.aggregate_reports(
        tmp_path,
        {"oauth_auditor": auditor_a_findings, "saml_verifier": auditor_b_findings},
    )

    assert report.raw_finding_count == 3
    assert report.deduplicated_count == 1
    assert len(report.findings) == 2

    top_finding = report.findings[0]
    assert top_finding.rule_id == "SSO-004"
    assert top_finding.severity == "critical"
    assert sorted(top_finding.sources) == ["oauth_auditor", "saml_verifier"]
    assert top_finding.file_path == "auth/sso.py"

    # Hotspot should reflect 2 distinct rules in auth/sso.py with compound bonus
    assert len(report.hotspots) == 1
    hotspot = report.hotspots[0]
    assert hotspot.file_path == "auth/sso.py"
    assert hotspot.distinct_rules == 2
    assert hotspot.hotspot_score == 50  # 25 (crit) + 15 (high) + 10 (compound)
    assert report.risk_score == 45  # 25 + 15 + 5 (1 multi-rule hotspot)
    assert report.grade == "D"


def test_run_all_isolates_failing_auditor_and_evaluates_ci_gate(tmp_path: Path) -> None:
    """Failing plugin auditors must not crash aggregation; CI gate enforces limits."""
    agg = UnifiedRedTeamAggregator()

    def healthy_auditor(_target: Path) -> Dict[str, Any]:
        return {
            "findings": [
                {
                    "rule_id": "MOB-001",
                    "title": "Electron nodeIntegration Enabled",
                    "severity": "critical",
                    "file_path": "desktop/main.js",
                    "line_number": 12,
                    "cwe": "CWE-94",
                }
            ]
        }

    def broken_auditor(_target: Path) -> Dict[str, Any]:
        raise RuntimeError("simulated parser crash")

    agg.register_auditor("mobile_electron", healthy_auditor)
    agg.register_auditor("broken_plugin", broken_auditor)

    report = agg.run_all(tmp_path)
    assert "mobile_electron" in report.auditors_executed
    assert "broken_plugin" in report.auditor_errors
    assert "RuntimeError" in report.auditor_errors["broken_plugin"]
    assert report.severity_counts["critical"] == 1

    gate_fail = report.evaluate_gate(max_critical=0, min_grade="B")
    assert gate_fail.passed is False
    assert len(gate_fail.reasons) == 2

    gate_pass = report.evaluate_gate(max_critical=1, min_grade="C")
    assert gate_pass.passed is True
    assert gate_pass.reasons == []


def test_sarif_json_and_markdown_exports(tmp_path: Path) -> None:
    """SARIF 2.1.0, JSON, and Markdown exports must preserve rule and location metadata."""
    agg = UnifiedRedTeamAggregator()
    report = agg.aggregate_reports(
        tmp_path,
        {
            "ws_auditor": [
                {
                    "rule_id": "WS-006",
                    "title": "Unsafe eval on WebSocket Data",
                    "severity": "critical",
                    "file_path": "server/ws.py",
                    "line_number": 105,
                    "cwe": "CWE-94",
                    "mitre_attack": "T1059",
                    "remediation": "Parse JSON safely instead of eval().",
                    "category": "ws-message-injection",
                }
            ]
        },
    )

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cyber-audit-agent"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert run["tool"]["driver"]["rules"][0]["id"] == "WS-006"
    res = run["results"][0]
    assert res["level"] == "error"
    assert res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "server/ws.py"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 105

    parsed_json = json.loads(report.to_json())
    assert parsed_json["total_findings"] == 1
    assert parsed_json["grade"] == "C"

    md = report.to_markdown()
    assert "# Unified Multi-Auditor Red Team Executive Report" in md
    assert "Top Risk Hotspots" in md
    assert "WS-006" in md


def test_clean_report_scores_grade_a_and_passes_strict_gate(tmp_path: Path) -> None:
    """Zero findings across auditors should yield Grade A and pass strict gate."""
    agg = UnifiedRedTeamAggregator()
    agg.register_auditor("clean_scanner", lambda _p: {"findings": []})

    report = agg.run_all(tmp_path)
    assert report.risk_score == 0
    assert report.grade == "A"
    assert report.hotspots == []
    assert report.evaluate_gate(max_critical=0, max_high=0, min_grade="A").passed is True
    assert "No security findings reported across executed auditors." in report.to_markdown()
