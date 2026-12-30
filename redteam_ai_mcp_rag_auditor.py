"""RT-39: AI Agent, MCP Tool-Use & RAG Pipeline Security Auditor.

Offline, pure-stdlib static security auditor for AI agent frameworks, Model
Context Protocol (MCP) servers/clients, and Retrieval-Augmented Generation (RAG)
pipelines, mapped to OWASP LLM Top 10 and MITRE ATLAS.

Rules:
    AGT-001 (Critical): Unsandboxed execution of LLM/agent output via eval/exec/shell (CWE-94 / LLM05)
    AGT-002 (High):     Excessive Agency — autonomous dangerous tool execution without HITL (CWE-284 / LLM06)
    AGT-003 (High):     Unauthenticated or wildcard-origin MCP server configuration (CWE-306 / LLM06)
    AGT-004 (High):     Untrusted user/RAG/web data interpolated directly into system prompt (CWE-20 / LLM01)
    AGT-005 (High):     Unsafe ML model / vector-store deserialization or trust_remote_code (CWE-502 / LLM03)
    AGT-006 (Medium):   Unbounded agent loop iterations, tool calls, or token limits (CWE-770 / LLM10)
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_FILE_BYTES = 1_000_000  # 1 MB bounded read

SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".mjs",
    ".cjs",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".env",
    ".ini",
    ".cfg",
}

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".mypy_cache",
    ".ruff_cache",
}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

# Redact API keys or bearer tokens before storing snippets
_SECRET_REDACT_RE = re.compile(
    r"""(?i)((?:api_key|openai_api_key|gemini_api_key|anthropic_api_key|mcp_token|bearer)\s*[:=]\s*["']?)([A-Za-z0-9._\-/+]{8,})(["']?)"""
)


def _redact_snippet(line: str, max_len: int = 180) -> str:
    """Trim and redact literal API keys/tokens in code snippets."""
    cleaned = _SECRET_REDACT_RE.sub(r"\1[REDACTED]\3", line.strip())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


@dataclass
class AgentSecurityFinding:
    """Represents a single AI Agent, MCP, or RAG security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    owasp_llm: str
    mitre_atlas: str
    file_path: str
    line_number: int
    snippet: str
    remediation: str
    category: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class AgentAuditReport:
    """Aggregated AI Agent, MCP & RAG security audit report."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: List[AgentSecurityFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            sev = finding.severity.lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHTS.get(f.severity.lower(), 0) for f in self.findings)
        return min(100, total)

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

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# AI Agent, MCP Tool-Use & RAG Pipeline Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned} (Skipped: {self.files_skipped})",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(Critical: {counts['critical']}, High: {counts['high']}, "
                f"Medium: {counts['medium']}, Low: {counts['low']})"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No AI Agent, MCP, or RAG security misconfigurations detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | OWASP LLM | CWE | Location | Title |",
                "|------|----------|-----------|-----|----------|-------|",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | {f.severity.upper()} | {f.owasp_llm} | {f.cwe} | {loc} | {f.title} |"
            )
        return "\n".join(lines)


# Compiled rule definitions:
# (rule_id, title, severity, cwe, owasp_llm, mitre_atlas, category, remediation, patterns)
_RULE_DEFINITIONS: List[Tuple[str, str, str, str, str, str, str, str, List[re.Pattern[str]]]] = [
    (
        "AGT-001",
        "Unsandboxed Execution of LLM or Agent Output",
        "critical",
        "CWE-94",
        "LLM05",
        "AML.T0051",
        "llm-improper-output",
        (
            "Never pass raw LLM completions or agent outputs to eval(), exec(), "
            "os.system(), or shell=True subprocesses; validate structured tool "
            "arguments against strict allowlists and isolate execution in a sandbox."
        ),
        [
            re.compile(
                r"""(?i)\b(?:eval|exec|os\.system)\s*\(\s*[^)]*\b(?:llm_output|llm_response|model_output|ai_response|completion|agent_output|generated_code|assistant_msg)\b"""
            ),
            re.compile(
                r"""(?i)\bsubprocess\.(?:run|Popen|call|check_output)\s*\([^)]*\b(?:llm_output|llm_response|model_output|ai_response|agent_cmd|generated_cmd)\b[^)]*shell\s*=\s*True"""
            ),
        ],
    ),
    (
        "AGT-002",
        "Excessive Agency — Autonomous Dangerous Tool Execution Without HITL",
        "high",
        "CWE-284",
        "LLM06",
        "AML.T0054",
        "agent-excessive-agency",
        (
            "Enforce human-in-the-loop (HITL) approval for high-impact tool calls "
            "(writes, shell, payments, deletes) and disable allow_dangerous_code_execution."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:auto_approve|auto_approve_all|allow_dangerous_tools|allow_dangerous_code_execution|dangerouslySkipPermissions|skip_tool_approval)["']?\s*[:=]\s*(?:true|1|"true"|'true')\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:human_in_the_loop|require_confirmation|require_tool_approval)["']?\s*[:=]\s*(?:false|0|"false"|'false')\b"""
            ),
        ],
    ),
    (
        "AGT-003",
        "Unauthenticated or Wildcard-Origin MCP Server Configuration",
        "high",
        "CWE-306",
        "LLM06",
        "AML.T0040",
        "mcp-auth-exposure",
        (
            "Require Bearer/OAuth2 authentication on all Remote MCP Server endpoints "
            "and restrict Origin/CORS headers to explicit trusted clients."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:mcp_auth|mcp_require_auth|require_mcp_auth|mcp_verify_token)["']?\s*[:=]\s*(?:false|0|no|off|"false"|'false')\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:skip_mcp_auth|allow_unauthenticated_mcp|disable_mcp_auth)["']?\s*[:=]\s*(?:true|1|yes|on|"true"|'true')\b"""
            ),
            re.compile(
                r"""(?i)["']?mcp_allowed_origins["']?\s*[:=]\s*[\[\s]*["']\*["']"""
            ),
        ],
    ),
    (
        "AGT-004",
        "Untrusted External or RAG Content Interpolated Into System Prompt",
        "high",
        "CWE-20",
        "LLM01",
        "AML.T0051.001",
        "rag-prompt-injection",
        (
            "Keep system prompts static and immutable; pass untrusted user inputs, "
            "retrieved RAG chunks, and external web/tool outputs strictly in delimited "
            "user/tool message roles."
        ),
        [
            re.compile(
                r"""(?i)\b(?:system_prompt|system_instruction|sys_prompt)\s*=\s*f["'][^"']*\{[^}]*\b(?:user_input|user_query|rag_context|retrieved_docs|web_content|tool_output|external_data|email_body)\b[^}]*\}"""
            ),
            re.compile(
                r"""(?i)\b(?:system_prompt|system_instruction)\s*=\s*`[^`]*\$\{[^}]*\b(?:userInput|userQuery|ragContext|retrievedDocs|webContent|toolOutput)\b[^}]*\}"""
            ),
        ],
    ),
    (
        "AGT-005",
        "Unsafe ML Model or RAG Vector-Store Deserialization",
        "high",
        "CWE-502",
        "LLM03",
        "AML.T0010",
        "ml-supply-chain-deserialization",
        (
            "Use safetensors or torch.load(..., weights_only=True), set "
            "trust_remote_code=False, and avoid allow_dangerous_deserialization=True "
            "when loading FAISS/LangChain vector stores."
        ),
        [
            re.compile(
                r"""(?i)\ballow_dangerous_deserialization\s*=\s*True\b"""
            ),
            re.compile(
                r"""(?i)\btrust_remote_code\s*=\s*True\b"""
            ),
            re.compile(
                r"""(?i)\btorch\.load\s*\([^)]*\bweights_only\s*=\s*False\b"""
            ),
        ],
    ),
    (
        "AGT-006",
        "Unbounded AI Agent Loop Iterations or Token Consumption Limit",
        "medium",
        "CWE-770",
        "LLM10",
        "AML.T0029",
        "agent-unbounded-consumption",
        (
            "Configure explicit finite caps for max_iterations, max_steps, "
            "recursion_limit, max_tool_calls, and max_tokens to prevent runaway "
            "agent loops and billing DoS."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:max_iterations|max_steps|max_tool_calls|agent_max_loops|recursion_limit|max_tokens)["']?\s*[:=]\s*(?:None|null|0|Infinity|float\(\s*["']inf["']\s*\))"""
            ),
        ],
    ),
]


class AIAgentMCPRAGAuditor:
    """Static security auditor for AI Agents, MCP Servers, and RAG Pipelines."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def scan_text(self, content: str, source_name: str = "<memory>") -> List[AgentSecurityFinding]:
        """Scan raw text content for AI Agent, MCP, and RAG misconfigurations."""
        findings: List[AgentSecurityFinding] = []
        lines = content.splitlines()

        for line_no, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", "<!--")):
                continue

            for (
                rule_id,
                title,
                severity,
                cwe,
                owasp_llm,
                mitre_atlas,
                category,
                remediation,
                patterns,
            ) in _RULE_DEFINITIONS:
                for pat in patterns:
                    if pat.search(raw_line):
                        findings.append(
                            AgentSecurityFinding(
                                rule_id=rule_id,
                                title=title,
                                severity=severity,
                                cwe=cwe,
                                owasp_llm=owasp_llm,
                                mitre_atlas=mitre_atlas,
                                file_path=source_name,
                                line_number=line_no,
                                snippet=_redact_snippet(raw_line),
                                remediation=remediation,
                                category=category,
                            )
                        )
                        break
        return findings

    def scan_file(self, file_path: str | Path) -> AgentAuditReport:
        """Scan a single file and return an AgentAuditReport."""
        path = Path(file_path)
        report = AgentAuditReport(target=str(path))
        if not path.is_file():
            report.files_skipped += 1
            return report

        try:
            if path.stat().st_size > self.max_file_bytes:
                report.files_skipped += 1
                return report
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            report.files_skipped += 1
            return report

        report.files_scanned += 1
        report.findings.extend(self.scan_text(content, source_name=str(path)))
        return report

    def scan_directory(
        self,
        root_dir: str | Path,
        extensions: Optional[Sequence[str]] = None,
    ) -> AgentAuditReport:
        """Recursively scan a directory for AI Agent, MCP, and RAG vulnerabilities."""
        root = Path(root_dir)
        report = AgentAuditReport(target=str(root))
        allowed_exts = (
            {e.lower() for e in extensions} if extensions is not None else SUPPORTED_EXTENSIONS
        )

        if not root.is_dir():
            return report

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                ext = fpath.suffix.lower()
                if ext not in allowed_exts and fname.lower() not in {".env", ".env.example"}:
                    continue
                try:
                    if fpath.stat().st_size > self.max_file_bytes:
                        report.files_skipped += 1
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    report.files_skipped += 1
                    continue

                report.files_scanned += 1
                rel = str(fpath.relative_to(root))
                report.findings.extend(self.scan_text(content, source_name=rel))

        return report


def run_ai_mcp_rag_audit(target: str | Path) -> AgentAuditReport:
    """Convenience entrypoint to audit a file or directory."""
    path = Path(target)
    auditor = AIAgentMCPRAGAuditor()
    if path.is_file():
        return auditor.scan_file(path)
    return auditor.scan_directory(path)
