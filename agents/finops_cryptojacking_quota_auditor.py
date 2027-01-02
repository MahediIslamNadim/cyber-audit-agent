"""RT-98: Cloud FinOps, Compute Quota, Cryptojacking & API Cost-Abuse Guardrail Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for Denial-of-Wallet (DoW),
cryptojacking indicators (stratum/xmrig), unbounded LLM token & agent step
loops, autoscaling/GPU quota bypasses, and cloud billing guardrail configs.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".go",
        ".rs",
        ".sh",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".tf",
        ".hcl",
        ".env",
    }
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
        "target",
    }
)

_CRED_REDACT_RE = re.compile(
    r"(?i)(\b(?:openai_?api_?key|gemini_?api_?key|anthropic_?api_?key|"
    r"cloud_?billing_?api_?key|finops_?webhook_?secret)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class FinOpsSecurityRule:
    """Declarative rule definition for FinOps, quota & cryptojacking auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    description: str
    remediation: str
    patterns: tuple[re.Pattern[str], ...]
    safe_patterns: tuple[re.Pattern[str], ...] = ()


@dataclass
class FinOpsSecurityFinding:
    """Single deduplicated security finding emitted by FinOpsCryptojackingQuotaAuditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    file_path: str
    line_number: int
    evidence: str
    description: str
    remediation: str
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file_path}|{self.line_number}|{self.evidence}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class FinOpsAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[FinOpsSecurityFinding] = field(default_factory=list)
    risk_score: int = 0
    risk_grade: str = "A"
    summary_by_severity: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "risk_score": self.risk_score,
            "risk_grade": self.risk_grade,
            "summary_by_severity": dict(self.summary_by_severity),
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_markdown(self) -> str:
        lines: list[str] = [
            "# Cloud FinOps, Compute Quota, Cryptojacking & Cost-Abuse Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No FinOps, compute quota, or cryptojacking security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Title |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | {f.mitre} | {loc} | {f.title} |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> dict[str, Any]:
        """Export findings in SARIF 2.1.0 format for CI/CD code scanning."""
        severity_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        rules_meta: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for f in self.findings:
            if f.rule_id not in rules_meta:
                rules_meta[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "cwe": f.cwe,
                        "mitre": f.mitre,
                        "severity": f.severity,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": severity_map.get(f.severity, "warning"),
                    "message": {
                        "text": f"{f.title} ({f.cwe}, {f.mitre}): {f.evidence}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "fingerprints": {"primaryLocationLineHash": f.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/FinOpsCryptojackingQuotaAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


DEFAULT_RULES: tuple[FinOpsSecurityRule, ...] = (
    FinOpsSecurityRule(
        rule_id="FIN-001",
        title="Cryptojacking Miner Binary or Stratum Mining Pool Indicator",
        severity="CRITICAL",
        cwe="CWE-400",
        mitre="T1496",
        description=(
            "File references a cryptocurrency miner binary or Stratum mining pool "
            "URI (xmrig, ethminer, stratum+tcp://), indicating resource hijacking."
        ),
        remediation=(
            "Isolate affected hosts/containers immediately, rotate compromised cloud "
            "credentials, and block outbound Stratum/mining pool domains via egress firewall."
        ),
        patterns=(
            _compile(r"\bstratum\+(?:tcp|ssl)://"),
            _compile(r"\b(?:xmrig|ethminer|cpuminer|kdevtmpfsi|minerd)\b"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-002",
        title="Unbounded LLM / AI Token Budget or Missing Spend Cap",
        severity="HIGH",
        cwe="CWE-770",
        mitre="T1499",
        description=(
            "AI/LLM gateway disables token budgets or sets max_tokens / spend limits "
            "to unlimited, exposing paid model APIs to Denial-of-Wallet attacks."
        ),
        remediation=(
            "Enforce per-request max_tokens, per-user daily token quotas, and hard "
            "monthly LLM spend caps."
        ),
        patterns=(
            _compile(r"\b(?:max_tokens|llm_spend_limit)\s*[:=]\s*(?:0|none|null|unlimited|false)\b"),
            _compile(r"\btoken_budget_enforced\s*[:=]\s*false\b"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-003",
        title="Unbounded Serverless Concurrency or Autoscaling Ceiling (Denial-of-Wallet)",
        severity="HIGH",
        cwe="CWE-770",
        mitre="T1499",
        description=(
            "Serverless function or cluster autoscaler removes max concurrency or "
            "sets an extreme maxReplicas ceiling, enabling runaway cloud bills."
        ),
        remediation=(
            "Set conservative reserved_concurrent_executions, max_instances, and "
            "HPA maxReplicas caps aligned with expected peak load."
        ),
        patterns=(
            _compile(r"\b(?:reserved_concurrent_executions|max_instances|autoscale_max_nodes)\s*[:=]\s*(?:-1|0|unlimited|none)\b"),
            _compile(r"\bmaxReplicas\s*[:=]\s*(?:[5-9]\d{2}|\d{4,})\b"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-004",
        title="Unrestricted GPU / High-Cost Compute Provisioning Without Quota",
        severity="HIGH",
        cwe="CWE-770",
        mitre="T1496",
        description=(
            "Infrastructure policy disables GPU quota enforcement or allows unlimited "
            "GPU allocation, making compromised workloads prime cryptojacking targets."
        ),
        remediation=(
            "Enforce strict per-project GPU quotas, IAM approval gates for GPU instance "
            "families, and idle GPU auto-termination."
        ),
        patterns=(
            _compile(r"\bgpu_quota_enforced\s*[:=]\s*false\b"),
            _compile(r"\ballow_unrestricted_gpu\s*[:=]\s*true\b"),
            _compile(r"\bmax_gpu_count\s*[:=]\s*(?:0|unlimited|none)\b"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-005",
        title="Disabled API Gateway Usage Plans, Throttling, or Per-Tenant Cost Quotas",
        severity="HIGH",
        cwe="CWE-400",
        mitre="T1499",
        description=(
            "API gateway disables usage plans, throttling, or per-tenant quotas, "
            "allowing a single abusive client to exhaust backend compute and budgets."
        ),
        remediation=(
            "Enable API Gateway usage plans, burst/steady-state throttling, and "
            "per-tenant daily quota enforcement."
        ),
        patterns=(
            _compile(r"\b(?:api_usage_plan_enabled|per_tenant_quota)\s*[:=]\s*false\b"),
            _compile(r"\bthrottle_rate_limit\s*[:=]\s*(?:0|false|unlimited|none)\b"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-006",
        title="Unbounded Data Warehouse Scan Bytes, Egress Cap, or Query Timeout",
        severity="HIGH",
        cwe="CWE-770",
        mitre="T1499",
        description=(
            "BigQuery/Snowflake/SQL or cloud storage configuration removes maximum "
            "bytes billed, egress caps, or statement timeouts, risking massive scan charges."
        ),
        remediation=(
            "Set strict maximum_bytes_billed, query statement_timeout, and monthly "
            "egress bandwidth guardrails."
        ),
        patterns=(
            _compile(r"\b(?:maximum_bytes_billed|statement_timeout|egress_cap_gb)\s*[:=]\s*(?:0|none|null|unlimited)\b"),
            _compile(r"\bquery_cost_guard\s*[:=]\s*false\b"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-007",
        title="Unauthenticated Public AI / Inference / Expensive Compute Endpoint",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "Publicly reachable AI inference or compute endpoint disables API key "
            "or user authentication, allowing anonymous attackers to burn compute credits."
        ),
        remediation=(
            "Require authenticated API keys/JWTs with per-caller rate and spend limits "
            "on every inference and compute endpoint."
        ),
        patterns=(
            _compile(r"\b(?:public_inference_auth|require_api_key_for_inference)\s*[:=]\s*false\b"),
            _compile(r"\ballow_anonymous_llm_calls\s*[:=]\s*true\b"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-008",
        title="Hardcoded Paid LLM, Cloud Billing API Key, or FinOps Webhook Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "A paid AI provider API key, cloud billing key, or FinOps webhook secret "
            "is hardcoded in source or config, enabling immediate financial abuse."
        ),
        remediation=(
            "Store API and billing keys in environment variables or a managed vault "
            "with strict spend caps and rotate any committed keys."
        ),
        patterns=(
            _compile(
                r"\b(?:openai_?api_?key|gemini_?api_?key|anthropic_?api_?key|"
                r"cloud_?billing_?api_?key|finops_?webhook_?secret)\s*[:=]\s*"
                r"['\"]?[A-Za-z0-9_\-./+=]{12,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-009",
        title="Missing Cloud Budget Alerts, Spend Anomaly Detection, or Billing Kill-Switch",
        severity="HIGH",
        cwe="CWE-400",
        mitre="T1499",
        description=(
            "Cloud FinOps configuration disables budget threshold alerts, cost anomaly "
            "detection, or automated billing circuit-breakers."
        ),
        remediation=(
            "Enable real-time budget alerts (50%/80%/100%), cloud cost anomaly "
            "detection, and automated non-prod spend circuit-breakers."
        ),
        patterns=(
            _compile(r"\b(?:budget_alerts_enabled|cost_anomaly_detection|billing_kill_switch)\s*[:=]\s*false\b"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-010",
        title="Disabled Container / Pod CPU & Memory Resource Quotas",
        severity="HIGH",
        cwe="CWE-770",
        mitre="T1499",
        description=(
            "Cluster or runtime disables ResourceQuota/LimitRange enforcement or sets "
            "CPU/memory limits to unlimited, allowing noisy-neighbor or DoW exhaustion."
        ),
        remediation=(
            "Enforce Kubernetes ResourceQuota and LimitRange policies with bounded "
            "CPU and memory limits on every namespace."
        ),
        patterns=(
            _compile(r"\b(?:enforce_resource_quotas|limit_range_enabled)\s*[:=]\s*false\b"),
            _compile(r"\b(?:cpu_limit|memory_limit)\s*[:=]\s*(?:0|unlimited|none)\b"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-011",
        title="Infinite Retry Loop or Unbounded Autonomous Agent Step Count",
        severity="HIGH",
        cwe="CWE-400",
        mitre="T1499",
        description=(
            "Paid API client or AI agent disables retry backoff or allows infinite "
            "retries/agent steps, risking runaway loop billing spikes."
        ),
        remediation=(
            "Cap max_retries (e.g. <= 5) with exponential backoff and enforce strict "
            "agent_max_steps and per-run cost budgets."
        ),
        patterns=(
            _compile(r"\b(?:max_retries|agent_max_steps)\s*[:=]\s*(?:-1|0|unlimited|none)\b"),
            _compile(r"\bretry_backoff_enabled\s*[:=]\s*false\b"),
        ),
    ),
    FinOpsSecurityRule(
        rule_id="FIN-012",
        title="Disabled FinOps Cost-Attribution or Token Usage Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Cost-attribution tagging, LLM token usage metering, or billing audit "
            "logging is disabled, preventing detection of internal or external abuse."
        ),
        remediation=(
            "Enable per-tenant cost attribution tags and immutable token/compute "
            "usage audit logging."
        ),
        patterns=(
            _compile(r"\b(?:cost_attribution_logging|token_usage_audit_log|billing_audit_trail)\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive LLM or cloud billing keys in evidence snippets."""
    redacted = _CRED_REDACT_RE.sub(r"\1[REDACTED]", line.strip())
    if len(redacted) > 220:
        return redacted[:217] + "..."
    return redacted


def _score_to_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 20:
        return "B"
    if score <= 45:
        return "C"
    if score <= 75:
        return "D"
    return "F"


class FinOpsCryptojackingQuotaAuditor:
    """Static Red Team auditor for FinOps, compute quotas & cryptojacking risks."""

    def __init__(
        self,
        rules: Iterable[FinOpsSecurityRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[FinOpsSecurityRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        return path.suffix.lower() in SUPPORTED_EXTENSIONS

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[FinOpsSecurityFinding]:
        """Audit a single source or configuration file and return deduplicated findings."""
        path = Path(file_path)
        if not path.is_file():
            return []
        try:
            if path.stat().st_size > self.max_file_bytes:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        display_path = str(path.relative_to(base_dir)) if base_dir else str(path)
        findings: list[FinOpsSecurityFinding] = []
        seen: set[str] = set()

        for line_number, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            for rule in self.rules:
                if rule.safe_patterns and any(sp.search(line) for sp in rule.safe_patterns):
                    continue
                if any(pat.search(line) for pat in rule.patterns):
                    evidence = _redact_evidence(line)
                    finding = FinOpsSecurityFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre=rule.mitre,
                        file_path=display_path,
                        line_number=line_number,
                        evidence=evidence,
                        description=rule.description,
                        remediation=rule.remediation,
                    )
                    if finding.fingerprint not in seen:
                        seen.add(finding.fingerprint)
                        findings.append(finding)

        return findings

    def audit_directory(self, target_dir: str | Path) -> FinOpsAuditReport:
        """Recursively audit a directory and produce a scored FinOpsAuditReport."""
        root = Path(target_dir)
        all_findings: list[FinOpsSecurityFinding] = []
        seen_fingerprints: set[str] = set()
        files_scanned = 0

        if root.is_file():
            files_scanned = 1
            for f in self.audit_file(root):
                if f.fingerprint not in seen_fingerprints:
                    seen_fingerprints.add(f.fingerprint)
                    all_findings.append(f)
        elif root.is_dir():
            for current_root, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
                for filename in sorted(filenames):
                    candidate = Path(current_root) / filename
                    if not self._is_supported_file(candidate):
                        continue
                    files_scanned += 1
                    for f in self.audit_file(candidate, base_dir=root):
                        if f.fingerprint not in seen_fingerprints:
                            seen_fingerprints.add(f.fingerprint)
                            all_findings.append(f)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        all_findings.sort(
            key=lambda f: (
                severity_order.get(f.severity, 99),
                f.file_path,
                f.line_number,
                f.rule_id,
            )
        )

        summary: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        raw_score = 0
        for f in all_findings:
            summary[f.severity] = summary.get(f.severity, 0) + 1
            raw_score += SEVERITY_WEIGHTS.get(f.severity, 5)

        risk_score = min(100, raw_score)
        return FinOpsAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
