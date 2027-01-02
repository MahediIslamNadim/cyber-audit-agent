"""RT-101: AI Agent MCP (Model Context Protocol), Tool-Use Sandbox, Function-Calling & Agentic Memory Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for MCP servers, AI agent tool
manifests, function-calling guardrails, human-in-the-loop (HITL) approvals,
tool-schema rug-pull protections, SSRF/filesystem sandboxing, cross-tenant
agentic memory isolation, and tool-invocation audit logging.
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
        ".tsx",
        ".go",
        ".rs",
        ".java",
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

SUPPORTED_FILENAMES: frozenset[str] = frozenset(
    {
        "mcp.json",
        "mcp_config.json",
        "claude_desktop_config.json",
        "agent_manifest.yaml",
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
    r"(?i)(\b(?:mcp_?bearer_?token|mcp_?api_?key|agent_?tool_?secret|"
    r"tool_?oauth_?secret|mcp_?auth_?token)['\"]?\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class McpAgenticRule:
    """Declarative rule definition for MCP & agentic tool-use security auditing."""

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
class McpAgenticFinding:
    """Single deduplicated security finding emitted by McpAgenticToolSandboxAuditor."""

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
class McpAgenticAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[McpAgenticFinding] = field(default_factory=list)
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
            "# AI Agent MCP, Tool-Use Sandbox & Agentic Memory Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No MCP, tool-sandbox, or agentic memory security issues detected.")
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
                            "name": "cyber-audit-agent/McpAgenticToolSandboxAuditor",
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


DEFAULT_RULES: tuple[McpAgenticRule, ...] = (
    McpAgenticRule(
        rule_id="MCP-001",
        title="Unrestricted Shell or Arbitrary Command Execution Tool Exposed to AI Agent",
        severity="CRITICAL",
        cwe="CWE-78",
        mitre="T1059",
        description=(
            "Agent or MCP server exposes unsandboxed shell/CLI execution or "
            "auto-approves arbitrary shell commands without an explicit allowlist."
        ),
        remediation=(
            "Disable raw shell tools or run commands inside an isolated sandbox "
            "with a strict binary/argument allowlist and explicit confirmation."
        ),
        patterns=(
            _compile(r"\b(?:allow_shell_tool|auto_approve_shell|unrestricted_exec_tool)['\"]?\s*[:=]\s*true\b"),
            _compile(r"\bshell_execution_sandbox['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-002",
        title="Unauthenticated MCP Server or Public 0.0.0.0 Binding Without Auth",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre="T1190",
        description=(
            "MCP server disables authentication/token verification or binds to "
            "0.0.0.0 without access control, letting remote attackers invoke tools."
        ),
        remediation=(
            "Bind local MCP servers to 127.0.0.1 and enforce OAuth 2.1 / short-lived "
            "scoped bearer tokens with strict audience validation for remote MCP."
        ),
        patterns=(
            _compile(r"\b(?:mcp_auth_enabled|require_bearer_token|mcp_require_auth)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bmcp_bind_host['\"]?\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-003",
        title="Human-in-the-Loop (HITL) Confirmation Disabled for High-Risk Agent Actions",
        severity="CRITICAL",
        cwe="CWE-862",
        mitre="T1098",
        description=(
            "Agent configuration auto-approves all tool calls or disables HITL "
            "confirmation gates for destructive, financial, or external actions."
        ),
        remediation=(
            "Require explicit human-in-the-loop confirmation for mutating, "
            "external-sending, privilege-changing, or irreversible tool calls."
        ),
        patterns=(
            _compile(r"\b(?:require_human_approval|hitl_confirmation|confirm_destructive_tools)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bauto_approve_all_tools['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-004",
        title="Unpinned MCP Server Version or Tool-Schema Rug-Pull Verification Disabled",
        severity="HIGH",
        cwe="CWE-494",
        mitre="T1195.002",
        description=(
            "Client skips cryptographic hash pinning of remote MCP tool schemas "
            "or allows dynamic runtime tool redefinition (rug-pull attack vector)."
        ),
        remediation=(
            "Pin MCP server package digests and verify SHA-256 hashes of tool "
            "descriptions and parameter schemas before invoking tools."
        ),
        patterns=(
            _compile(r"\b(?:verify_tool_schema_hash|mcp_server_pin_version|pin_mcp_tool_digest)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_dynamic_tool_redefinition['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-005",
        title="Hardcoded MCP Bearer Token, Agent API Key, or Tool OAuth Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext MCP bearer token, API key, or tool OAuth client secret is "
            "hardcoded in agent configuration or source code."
        ),
        remediation=(
            "Inject MCP and tool credentials at runtime via environment variables "
            "or a secrets manager and rotate any exposed tokens."
        ),
        patterns=(
            _compile(
                r"\b(?:mcp_?bearer_?token|mcp_?api_?key|agent_?tool_?secret|"
                r"tool_?oauth_?secret|mcp_?auth_?token)['\"]?\s*[:=]\s*"
                r"['\"]?[^\s'\",;}{]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-006",
        title="Indirect Prompt Injection Guardrails or Tool Output Sanitization Disabled",
        severity="HIGH",
        cwe="CWE-74",
        mitre="T1059",
        description=(
            "Agent disables indirect prompt injection filtering, tool-output "
            "sanitization, or untrusted data isolation, enabling tool-poisoning attacks."
        ),
        remediation=(
            "Isolate untrusted tool outputs from system instructions, sanitize "
            "external payloads, and enforce strict schema validation on tool arguments."
        ),
        patterns=(
            _compile(r"\b(?:prompt_injection_filter|sanitize_tool_outputs|untrusted_data_isolation)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-007",
        title="Unrestricted Filesystem Root Access or Symlink Escape in MCP File Server",
        severity="HIGH",
        cwe="CWE-22",
        mitre="T1083",
        description=(
            "MCP filesystem server grants access to root '/' or permits symlink "
            "escapes outside the designated workspace directory."
        ),
        remediation=(
            "Scope allowed_roots strictly to the project workspace, canonicalize "
            "paths via realpath, and block symlink traversal outside the root."
        ),
        patterns=(
            _compile(r"\ballowed_roots['\"]?\s*[:=]\s*\[\s*['\"]/(?:['\"]\s*\])"),
            _compile(r"\ballow_symlink_escape['\"]?\s*[:=]\s*true\b"),
            _compile(r"\brestrict_workspace_paths['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-008",
        title="Unfiltered SSRF or Cloud Metadata Network Access in Agent Fetch Tools",
        severity="HIGH",
        cwe="CWE-918",
        mitre="T1090",
        description=(
            "Agent HTTP/browser fetch tool permits private RFC1918/metadata IP "
            "access or uses a wildcard egress domain allowlist."
        ),
        remediation=(
            "Block loopback, RFC1918, and 169.254.169.254 metadata endpoints after "
            "DNS resolution and enforce an explicit egress domain allowlist."
        ),
        patterns=(
            _compile(r"\ballow_private_ip_fetch['\"]?\s*[:=]\s*true\b"),
            _compile(r"\bblock_cloud_metadata_ssrf['\"]?\s*[:=]\s*false\b"),
            _compile(r"\begress_domain_allowlist['\"]?\s*[:=]\s*['\"]?\*['\"]?"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-009",
        title="Cross-Tenant or Unscoped Agentic Memory / RAG Store Without Isolation",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1552",
        description=(
            "Persistent agent memory disables per-tenant isolation, exposes public "
            "memory ACLs, or skips provenance verification against memory poisoning."
        ),
        remediation=(
            "Enforce strict per-user/tenant namespace isolation, signed provenance "
            "tags, and least-privilege ACLs on all agentic memory stores."
        ),
        patterns=(
            _compile(r"\b(?:memory_tenant_isolation|verify_memory_provenance)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bshared_agent_memory_acl['\"]?\s*[:=]\s*['\"]?public['\"]?"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-010",
        title="Cleartext HTTP / Unencrypted SSE Transport for Remote MCP Server",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Remote MCP client connects over cleartext HTTP or disables TLS "
            "certificate verification, exposing tool payloads and tokens to MITM."
        ),
        remediation=(
            "Require HTTPS/WSS with strict TLS certificate validation for all "
            "non-loopback MCP server endpoints."
        ),
        patterns=(
            _compile(r"\bmcp_tls_verify['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bmcp_server_url['\"]?\s*[:=]\s*['\"]http://(?!localhost|127\.0\.0\.1)"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-011",
        title="Unbounded Agent Loop Iterations, Tool Calls, or Missing Execution Timeout",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre="T1499",
        description=(
            "Agent orchestration disables step limits, per-turn tool-call caps, or "
            "tool execution timeouts, risking infinite loops and resource exhaustion."
        ),
        remediation=(
            "Set explicit positive bounds for max_agent_steps, max_tool_calls_per_turn, "
            "and per-tool wall-clock timeouts."
        ),
        patterns=(
            _compile(r"\b(?:max_agent_steps|max_tool_calls_per_turn|tool_timeout_seconds)['\"]?\s*[:=]\s*(?:0|-1|null|none)\b"),
        ),
    ),
    McpAgenticRule(
        rule_id="MCP-012",
        title="Disabled MCP Tool-Call Audit Trail or Tamper-Evident Action Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "MCP tool-invocation logging, agent trace auditing, or tamper-evident "
            "execution trails are explicitly disabled."
        ),
        remediation=(
            "Enable structured, tamper-evident logging of all MCP tool calls, "
            "arguments (redacted), approvals, and outcomes."
        ),
        patterns=(
            _compile(r"\b(?:mcp_audit_log_enabled|log_tool_invocations|agent_trace_logging)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive MCP tokens or tool OAuth secrets in evidence snippets."""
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


class McpAgenticToolSandboxAuditor:
    """Static Red Team auditor for AI Agent MCP, tool sandboxes & agentic memory."""

    def __init__(
        self,
        rules: Iterable[McpAgenticRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[McpAgenticRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        return path.name.lower() in SUPPORTED_FILENAMES

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[McpAgenticFinding]:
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
        findings: list[McpAgenticFinding] = []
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
                    finding = McpAgenticFinding(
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

    def audit_directory(self, target_dir: str | Path) -> McpAgenticAuditReport:
        """Recursively audit a directory and produce a scored McpAgenticAuditReport."""
        root = Path(target_dir)
        all_findings: list[McpAgenticFinding] = []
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
        return McpAgenticAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
