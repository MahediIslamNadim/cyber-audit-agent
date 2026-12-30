"""RT-38: Unified Multi-Auditor Red Team Aggregator & SARIF 2.1.0 Risk Correlator.

Pure-stdlib, offline aggregator that unifies findings from any set of Red Team
auditors (or custom scanner callables), deduplicates overlapping findings,
correlates multi-vulnerability file hotspots, evaluates CI/CD security gates,
and exports unified JSON, Executive Markdown, and SARIF 2.1.0 reports.

Zero hard coupling to individual auditor modules: works standalone on `main`
and automatically ingests any auditor returning report objects with `.to_dict()`
or raw finding dictionaries.
"""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional, Tuple

SEVERITY_ORDER: Dict[str, int] = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1,
    "info": 0,
}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
    "info": 0,
}

SARIF_LEVEL_MAP: Dict[str, str] = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}

GRADE_ORDER: Dict[str, int] = {"A": 5, "B": 4, "C": 3, "D": 2, "F": 1}


def _normalize_severity(raw: Any) -> str:
    sev = str(raw or "medium").strip().lower()
    return sev if sev in SEVERITY_ORDER else "medium"


def _normalize_path(raw_path: Any) -> str:
    text = str(raw_path or "<unknown>").replace("\\", "/").strip()
    if text.startswith("./"):
        text = text[2:]
    return text or "<unknown>"


@dataclass
class UnifiedFinding:
    """Normalized finding aggregated across one or more Red Team auditors."""

    rule_id: str
    title: str
    severity: str
    file_path: str
    line_number: int
    cwe: str = ""
    mitre_attack: str = ""
    snippet: str = ""
    remediation: str = ""
    category: str = ""
    sources: List[str] = field(default_factory=list)

    @property
    def dedup_key(self) -> Tuple[str, str, int]:
        return (self.rule_id.upper(), _normalize_path(self.file_path), int(self.line_number))

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class FileHotspot:
    """Represents a high-risk file where multiple findings or categories cluster."""

    file_path: str
    finding_count: int
    distinct_rules: int
    critical_count: int
    high_count: int
    hotspot_score: int
    rule_ids: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class GateEvaluation:
    """Result of evaluating a CI/CD security policy gate against an aggregated report."""

    passed: bool
    reasons: List[str] = field(default_factory=list)
    grade: str = "A"
    risk_score: int = 0

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class UnifiedAuditReport:
    """Correlated, deduplicated Red Team audit report across multiple auditors."""

    target: str
    auditors_executed: List[str] = field(default_factory=list)
    auditor_errors: Dict[str, str] = field(default_factory=dict)
    raw_finding_count: int = 0
    deduplicated_count: int = 0
    findings: List[UnifiedFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in self.findings:
            sev = _normalize_severity(f.severity)
            counts[sev] += 1
        return counts

    @property
    def hotspots(self) -> List[FileHotspot]:
        """Identify files with clustered vulnerabilities, ranked by hotspot score."""
        grouped: Dict[str, List[UnifiedFinding]] = defaultdict(list)
        for f in self.findings:
            grouped[_normalize_path(f.file_path)].append(f)

        results: List[FileHotspot] = []
        for fpath, items in grouped.items():
            distinct_rules = sorted({i.rule_id for i in items})
            crit = sum(1 for i in items if i.severity == "critical")
            high = sum(1 for i in items if i.severity == "high")
            base = sum(SEVERITY_WEIGHTS.get(i.severity, 0) for i in items)
            # Compound bonus when multiple distinct rules hit the same file
            compound_bonus = 10 * max(0, len(distinct_rules) - 1)
            score = min(100, base + compound_bonus)
            results.append(
                FileHotspot(
                    file_path=fpath,
                    finding_count=len(items),
                    distinct_rules=len(distinct_rules),
                    critical_count=crit,
                    high_count=high,
                    hotspot_score=score,
                    rule_ids=distinct_rules,
                )
            )
        results.sort(key=lambda h: (-h.hotspot_score, -h.finding_count, h.file_path))
        return results

    @property
    def risk_score(self) -> int:
        base = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
        # Add compound risk penalty for multi-rule hotspots (2+ distinct rules in one file)
        multi_hotspots = sum(1 for h in self.hotspots if h.distinct_rules >= 2)
        return min(100, base + multi_hotspots * 5)

    @property
    def grade(self) -> str:
        score = self.risk_score
        if score == 0:
            return "A"
        if score <= 15:
            return "B"
        if score <= 35:
            return "C"
        if score <= 60:
            return "D"
        return "F"

    def evaluate_gate(
        self,
        max_critical: Optional[int] = 0,
        max_high: Optional[int] = None,
        min_grade: Optional[str] = None,
    ) -> GateEvaluation:
        """Evaluate CI/CD release gate thresholds."""
        counts = self.severity_counts
        reasons: List[str] = []

        if max_critical is not None and counts["critical"] > max_critical:
            reasons.append(
                f"Critical findings ({counts['critical']}) exceed limit ({max_critical})"
            )
        if max_high is not None and counts["high"] > max_high:
            reasons.append(f"High findings ({counts['high']}) exceed limit ({max_high})")
        if min_grade is not None:
            req = min_grade.strip().upper()
            if req in GRADE_ORDER and GRADE_ORDER[self.grade] < GRADE_ORDER[req]:
                reasons.append(f"Grade {self.grade} is below required minimum grade {req}")

        return GateEvaluation(
            passed=len(reasons) == 0,
            reasons=reasons,
            grade=self.grade,
            risk_score=self.risk_score,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "auditors_executed": list(self.auditors_executed),
            "auditor_errors": dict(self.auditor_errors),
            "raw_finding_count": self.raw_finding_count,
            "deduplicated_count": self.deduplicated_count,
            "total_findings": len(self.findings),
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "hotspots": [h.to_dict() for h in self.hotspots[:10]],
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_sarif(self, tool_name: str = "cyber-audit-agent", tool_version: str = "1.0.0") -> Dict[str, Any]:
        """Export findings in SARIF 2.1.0 format for GitHub Code Scanning."""
        rules_by_id: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for f in self.findings:
            if f.rule_id not in rules_by_id:
                tags = [t for t in (f.cwe, f.mitre_attack, f.category) if t]
                rules_by_id[f.rule_id] = {
                    "id": f.rule_id,
                    "shortDescription": {"text": f.title},
                    "help": {"text": f.remediation or f.title},
                    "properties": {"tags": tags, "security-severity": _sarif_numeric_severity(f.severity)},
                }

            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVEL_MAP.get(f.severity, "warning"),
                    "message": {
                        "text": f"{f.title}" + (f" — {f.remediation}" if f.remediation else "")
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": _normalize_path(f.file_path)},
                                "region": {"startLine": max(1, int(f.line_number))},
                            }
                        }
                    ],
                    "properties": {
                        "severity": f.severity,
                        "cwe": f.cwe,
                        "mitre_attack": f.mitre_attack,
                        "sources": list(f.sources),
                    },
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": tool_name,
                            "version": tool_version,
                            "rules": list(rules_by_id.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# Unified Multi-Auditor Red Team Executive Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Auditors Executed:** {len(self.auditors_executed)} ({', '.join(self.auditors_executed) or 'none'})",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Findings:** {len(self.findings)} unique "
                f"(deduplicated {self.deduplicated_count} of {self.raw_finding_count} raw)"
            ),
            (
                f"- **Severity Breakdown:** Critical: {counts['critical']}, "
                f"High: {counts['high']}, Medium: {counts['medium']}, Low: {counts['low']}"
            ),
            "",
        ]
        if self.auditor_errors:
            lines.append("## Auditor Warnings")
            for name, err in sorted(self.auditor_errors.items()):
                lines.append(f"- `{name}`: {err}")
            lines.append("")

        if not self.findings:
            lines.append("No security findings reported across executed auditors.")
            return "\n".join(lines)

        hotspots = [h for h in self.hotspots[:5] if h.finding_count >= 1]
        if hotspots:
            lines.extend(
                [
                    "## Top Risk Hotspots",
                    "",
                    "| File | Findings | Distinct Rules | Critical/High | Hotspot Score |",
                    "|------|----------|----------------|---------------|---------------|",
                ]
            )
            for h in hotspots:
                lines.append(
                    f"| `{h.file_path}` | {h.finding_count} | {h.distinct_rules} "
                    f"| {h.critical_count}/{h.high_count} | {h.hotspot_score}/100 |"
                )
            lines.append("")

        lines.extend(
            [
                "## Deduplicated Findings",
                "",
                "| Rule | Severity | CWE | Location | Sources | Title |",
                "|------|----------|-----|----------|---------|-------|",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            srcs = ", ".join(f.sources)
            lines.append(
                f"| `{f.rule_id}` | {f.severity.upper()} | {f.cwe or '-'} | {loc} | {srcs} | {f.title} |"
            )
        return "\n".join(lines)


def _sarif_numeric_severity(severity: str) -> str:
    mapping = {
        "critical": "9.5",
        "high": "7.5",
        "medium": "5.0",
        "low": "2.5",
        "info": "1.0",
    }
    return mapping.get(severity.lower(), "5.0")


def _extract_findings_from_result(result: Any) -> List[Dict[str, Any]]:
    """Extract raw finding dicts from an auditor report object or iterable."""
    if result is None:
        return []
    if hasattr(result, "to_dict") and callable(result.to_dict):
        data = result.to_dict()
        if isinstance(data, dict) and isinstance(data.get("findings"), list):
            return [item for item in data["findings"] if isinstance(item, dict)]
    if isinstance(result, dict):
        if isinstance(result.get("findings"), list):
            return [item for item in result["findings"] if isinstance(item, dict)]
        if "rule_id" in result:
            return [result]
    if isinstance(result, Iterable) and not isinstance(result, (str, bytes)):
        extracted: List[Dict[str, Any]] = []
        for item in result:
            if hasattr(item, "to_dict") and callable(item.to_dict):
                d = item.to_dict()
                if isinstance(d, dict):
                    extracted.append(d)
            elif isinstance(item, dict):
                extracted.append(item)
        return extracted
    return []


class UnifiedRedTeamAggregator:
    """Orchestrates and correlates findings across multiple registered auditors."""

    def __init__(self) -> None:
        self._auditors: Dict[str, Callable[[Path], Any]] = {}

    def register_auditor(self, name: str, runner: Callable[[Path], Any]) -> None:
        """Register a named auditor callable that accepts a target Path."""
        if not name or not name.strip():
            raise ValueError("Auditor name must be non-empty")
        self._auditors[name.strip()] = runner

    @property
    def registered_auditors(self) -> List[str]:
        return sorted(self._auditors.keys())

    def aggregate_reports(
        self,
        target: str | Path,
        named_results: Dict[str, Any],
        auditor_errors: Optional[Dict[str, str]] = None,
    ) -> UnifiedAuditReport:
        """Merge, deduplicate, and rank findings from pre-computed auditor results."""
        report = UnifiedAuditReport(
            target=str(target),
            auditors_executed=sorted(named_results.keys()),
            auditor_errors=dict(auditor_errors or {}),
        )
        dedup_map: Dict[Tuple[str, str, int], UnifiedFinding] = {}

        for source_name, raw_result in sorted(named_results.items()):
            raw_items = _extract_findings_from_result(raw_result)
            report.raw_finding_count += len(raw_items)

            for item in raw_items:
                finding = UnifiedFinding(
                    rule_id=str(item.get("rule_id") or "GEN-000").upper(),
                    title=str(item.get("title") or "Untitled Finding"),
                    severity=_normalize_severity(item.get("severity")),
                    file_path=_normalize_path(item.get("file_path") or item.get("file")),
                    line_number=int(item.get("line_number") or item.get("line") or 1),
                    cwe=str(item.get("cwe") or ""),
                    mitre_attack=str(item.get("mitre_attack") or ""),
                    snippet=str(item.get("snippet") or ""),
                    remediation=str(item.get("remediation") or ""),
                    category=str(item.get("category") or ""),
                    sources=[source_name],
                )
                key = finding.dedup_key
                if key in dedup_map:
                    existing = dedup_map[key]
                    report.deduplicated_count += 1
                    if source_name not in existing.sources:
                        existing.sources.append(source_name)
                    # Escalate to highest reported severity across overlapping rules
                    if SEVERITY_ORDER[finding.severity] > SEVERITY_ORDER[existing.severity]:
                        existing.severity = finding.severity
                    if not existing.cwe and finding.cwe:
                        existing.cwe = finding.cwe
                    if not existing.remediation and finding.remediation:
                        existing.remediation = finding.remediation
                else:
                    dedup_map[key] = finding

        sorted_findings = sorted(
            dedup_map.values(),
            key=lambda f: (
                -SEVERITY_ORDER.get(f.severity, 0),
                f.file_path,
                f.line_number,
                f.rule_id,
            ),
        )
        report.findings = sorted_findings
        return report

    def run_all(self, target: str | Path) -> UnifiedAuditReport:
        """Run all registered auditors against target with graceful error isolation."""
        target_path = Path(target)
        results: Dict[str, Any] = {}
        errors: Dict[str, str] = {}

        for name in self.registered_auditors:
            runner = self._auditors[name]
            try:
                results[name] = runner(target_path)
            except Exception as exc:  # noqa: BLE001 - isolate failing plugin auditor
                errors[name] = f"{type(exc).__name__}: {exc}"

        return self.aggregate_reports(target_path, results, auditor_errors=errors)
