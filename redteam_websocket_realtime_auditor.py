"""RT-36: WebSocket, SSE & Real-Time Channel Security Auditor.

Offline, pure-stdlib static security auditor for WebSocket, Socket.IO, and
Server-Sent Events (SSE) server/client implementations and configurations.

Rules:
    WS-001 (High):     Cleartext ws:// WebSocket endpoint on non-localhost host (CWE-319)
    WS-002 (High):     Cross-Site WebSocket Hijacking (CSWSH) — wildcard/bypassed Origin check (CWE-346)
    WS-003 (High):     Auth token or API key passed in WebSocket/SSE URL query string (CWE-598)
    WS-004 (Critical): WebSocket / SSE authentication explicitly disabled or bypassed (CWE-306)
    WS-005 (Medium):   Unbounded WebSocket payload size or disabled heartbeat timeout (CWE-770)
    WS-006 (Critical): Unsafe eval/exec or DOM innerHTML sink on WebSocket/SSE message data (CWE-94)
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
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".go",
    ".java",
    ".rb",
    ".php",
    ".cs",
    ".html",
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

# Redact literal tokens/keys in snippets before storing
_SECRET_REDACT_RE = re.compile(
    r"""(?i)((?:access_token|token|jwt|api_key|apikey|secret|auth)\s*=\s*)([A-Za-z0-9._\-/+]{6,})"""
)


def _redact_snippet(line: str, max_len: int = 180) -> str:
    """Trim and redact literal tokens/keys in code snippets."""
    cleaned = _SECRET_REDACT_RE.sub(r"\1[REDACTED]", line.strip())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


@dataclass
class WebSocketFinding:
    """Represents a single WebSocket/SSE security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    snippet: str
    remediation: str
    category: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WebSocketAuditReport:
    """Aggregated WebSocket, Socket.IO, and SSE security audit report."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: List[WebSocketFinding] = field(default_factory=list)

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
            "# WebSocket, SSE & Real-Time Channel Security Audit Report",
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
            lines.append("No WebSocket or SSE security misconfigurations detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | Location | Title |",
                "|------|----------|-----|----------|-------|",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | {f.severity.upper()} | {f.cwe} | {loc} | {f.title} |"
            )
        return "\n".join(lines)


# Compiled rule definitions:
# (rule_id, title, severity, cwe, mitre_attack, category, remediation, patterns)
_RULE_DEFINITIONS: List[Tuple[str, str, str, str, str, str, str, List[re.Pattern[str]]]] = [
    (
        "WS-001",
        "Cleartext ws:// WebSocket Connection on Non-Localhost Host",
        "high",
        "CWE-319",
        "T1040",
        "ws-transport",
        (
            "Use TLS-encrypted wss:// endpoints for all non-localhost WebSocket "
            "connections to prevent eavesdropping and frame tampering."
        ),
        [
            re.compile(
                r"""(?i)["'`]ws://(?!(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|["'`]))[^"'`\s]+["'`]"""
            ),
        ],
    ),
    (
        "WS-002",
        "Cross-Site WebSocket Hijacking (CSWSH) — Permissive or Bypassed Origin Check",
        "high",
        "CWE-346",
        "T1185",
        "ws-origin-cswsh",
        (
            "Validate the HTTP 'Origin' header against an explicit allowlist of trusted "
            "origins during the WebSocket handshake; never use wildcard '*' or unconditional true."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:cors_allowed_origins|ws_allowed_origins|websocket_allowed_origins)["']?\s*[:=]\s*[\[\s]*["']\*["']"""
            ),
            re.compile(
                r"""(?i)\b(?:check_origin|CheckOrigin)\b\s*[:=]\s*(?:lambda[^:\n]*:\s*True|func\([^)]*\)\s*bool\s*\{\s*return\s+true\s*\})"""
            ),
            re.compile(
                r"""(?i)\bverifyClient\b\s*:\s*(?:\([^)]*\)|[a-zA-Z_]\w*)\s*=>\s*true\b"""
            ),
            re.compile(
                r"""(?i)SocketIO\([^)]*cors_allowed_origins\s*=\s*["']\*["']"""
            ),
        ],
    ),
    (
        "WS-003",
        "Auth Token or API Key Passed in WebSocket or SSE URL Query String",
        "high",
        "CWE-598",
        "T1528",
        "ws-token-in-url",
        (
            "Pass authentication credentials via HttpOnly cookies, first-message "
            "auth frames, or Authorization headers instead of URL query strings."
        ),
        [
            re.compile(
                r"""(?i)(?:wss?://[^"'`\s]+|EventSource\s*\(\s*["'`][^"'`\s]+)[?&](?:token|access_token|jwt|api_key|apikey|secret)\s*="""
            ),
        ],
    ),
    (
        "WS-004",
        "WebSocket or SSE Authentication Explicitly Disabled",
        "critical",
        "CWE-306",
        "T1190",
        "ws-auth-bypass",
        (
            "Require strong per-connection authentication before upgrading or streaming "
            "events on WebSocket and SSE endpoints."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:ws_auth|websocket_auth|ws_require_auth|require_ws_auth|sse_auth|authenticate_ws|ws_require_token)["']?\s*[:=]\s*(?:false|0|no|off|"false"|'false')\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:skip_ws_auth|disable_ws_auth|allow_anonymous_ws|bypass_ws_auth|skip_sse_auth)["']?\s*[:=]\s*(?:true|1|yes|on|"true"|'true')\b"""
            ),
        ],
    ),
    (
        "WS-005",
        "Unbounded WebSocket Payload Size or Disabled Heartbeat Timeout",
        "medium",
        "CWE-770",
        "T1499",
        "ws-dos-limits",
        (
            "Enforce explicit max_size / maxPayload limits (e.g., 64 KB–1 MB) and "
            "configure ping_interval and ping_timeout to reap stale connections."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:max_size|max_msg_size|ws_max_size|max_message_size)["']?\s*[:=]\s*(?:None|null|0)\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:maxPayload|maxHttpBufferSize)["']?\s*[:=]\s*(?:0|Infinity|null)\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:ping_interval|ping_timeout|ws_ping_timeout)["']?\s*[:=]\s*(?:None|null|0|false)\b"""
            ),
        ],
    ),
    (
        "WS-006",
        "Unsafe Code Execution or DOM Injection on WebSocket/SSE Message Data",
        "critical",
        "CWE-94",
        "T1059",
        "ws-message-injection",
        (
            "Validate and parse incoming WebSocket/SSE payloads with JSON schema "
            "validation; never pass message data to eval(), exec(), Function(), or innerHTML."
        ),
        [
            re.compile(
                r"""(?i)\b(?:eval|exec|Function)\s*\(\s*(?:(?:await\s+)?(?:ws|websocket|socket)\.(?:recv|receive_text|receive_bytes)\s*\(\s*\)|(?:event|ev|msg|message|e)\.data\b)"""
            ),
            re.compile(
                r"""(?i)\.(?:innerHTML|outerHTML)\s*\+?=\s*(?:event|ev|msg|message|e)\.data\b"""
            ),
        ],
    ),
]


class WebSocketRealtimeAuditor:
    """Static auditor for WebSocket, Socket.IO, and SSE security posture."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def scan_text(self, content: str, source_name: str = "<memory>") -> List[WebSocketFinding]:
        """Scan raw text content for WebSocket/SSE security misconfigurations."""
        findings: List[WebSocketFinding] = []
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
                mitre,
                category,
                remediation,
                patterns,
            ) in _RULE_DEFINITIONS:
                for pat in patterns:
                    if pat.search(raw_line):
                        findings.append(
                            WebSocketFinding(
                                rule_id=rule_id,
                                title=title,
                                severity=severity,
                                cwe=cwe,
                                mitre_attack=mitre,
                                file_path=source_name,
                                line_number=line_no,
                                snippet=_redact_snippet(raw_line),
                                remediation=remediation,
                                category=category,
                            )
                        )
                        break
        return findings

    def scan_file(self, file_path: str | Path) -> WebSocketAuditReport:
        """Scan a single file and return a WebSocketAuditReport."""
        path = Path(file_path)
        report = WebSocketAuditReport(target=str(path))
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
    ) -> WebSocketAuditReport:
        """Recursively scan a directory for WebSocket and SSE vulnerabilities."""
        root = Path(root_dir)
        report = WebSocketAuditReport(target=str(root))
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


def run_websocket_realtime_audit(target: str | Path) -> WebSocketAuditReport:
    """Convenience entrypoint to audit a file or directory."""
    path = Path(target)
    auditor = WebSocketRealtimeAuditor()
    if path.is_file():
        return auditor.scan_file(path)
    return auditor.scan_directory(path)
