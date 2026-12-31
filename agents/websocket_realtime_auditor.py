"""RT-59: WebSocket, SSE & Real-Time Streaming Security Auditor.

Deterministic static Red Team auditor for Python (FastAPI/Starlette/websockets/
Tornado/Socket.IO), Node.js (ws/socket.io), Go (gorilla/websocket), and Nginx
reverse-proxy WebSocket/SSE configs. Detects CSWSH (missing/wildcard Origin),
unauthenticated real-time handlers, unsafe eval/exec on WS payloads, plaintext
external ws:// links, disabled TLS verification, tokens in query strings,
unbounded frame sizes, DOM XSS sinks, and missing heartbeats.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Sequence, Tuple


SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 1,
}

SARIF_LEVELS: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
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
    ".tox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'([?&](?:token|access_token|jwt|auth|api_key)=)([A-Za-z0-9._\-]{8,})',
    re.IGNORECASE,
)


@dataclass
class WSRule:
    """Metadata for a single WebSocket/SSE security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class WSFinding:
    """A single deduplicated WebSocket/SSE security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    file_path: str
    line_number: int
    evidence: str
    description: str
    remediation: str
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file_path}|{self.line_number}|{self.evidence[:120]}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class WSAuditReport:
    """Aggregated report for an RT-59 WebSocket & Real-Time Streaming Audit."""

    target_dir: str
    scanned_files: int
    findings: List[WSFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: Dict[str, int] = field(default_factory=dict)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "auditor": "RT-59 WebSocketRealtimeAuditor",
            "target_dir": self.target_dir,
            "scanned_files": self.scanned_files,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "generated_at": self.generated_at,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# RT-59 WebSocket, SSE & Real-Time Streaming Security Audit",
            "",
            f"- **Target:** `{self.target_dir}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Findings:** {len(self.findings)} "
            f"(CRITICAL: {self.severity_counts.get('CRITICAL', 0)}, "
            f"HIGH: {self.severity_counts.get('HIGH', 0)}, "
            f"MEDIUM: {self.severity_counts.get('MEDIUM', 0)}, "
            f"LOW: {self.severity_counts.get('LOW', 0)})",
            "",
        ]
        if not self.findings:
            lines.append("No WebSocket or real-time streaming security issues detected.")
            return "\n".join(lines)

        lines.append("## Findings")
        for f in self.findings:
            lines.extend(
                [
                    f"### [{f.severity}] {f.rule_id}: {f.title}",
                    f"- **Location:** `{f.file_path}:{f.line_number}`",
                    f"- **Taxonomy:** {f.cwe} | MITRE ATT&CK {f.mitre_attack} | {f.category}",
                    f"- **Evidence:** `{f.evidence}`",
                    f"- **Remediation:** {f.remediation}",
                    "",
                ]
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rules_map: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []
        for f in self.findings:
            if f.rule_id not in rules_map:
                rules_map[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "cwe": f.cwe,
                        "mitre_attack": f.mitre_attack,
                        "category": f.category,
                        "severity": f.severity,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVELS.get(f.severity, "warning"),
                    "message": {"text": f"{f.title}: {f.evidence}"},
                    "fingerprints": {"primaryLocationLineHash": f.fingerprint},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": max(1, f.line_number)},
                            }
                        }
                    ],
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/websocket-realtime-auditor",
                            "version": "1.0.0",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, WSRule] = {
    "WS-001": WSRule(
        rule_id="WS-001",
        title="Cross-Site WebSocket Hijacking (CSWSH) — Missing or Wildcard Origin Check",
        severity="CRITICAL",
        cwe="CWE-346",
        mitre_attack="T1189",
        category="Origin Validation",
        description="WebSocket server disables Origin checking or allows wildcard '*' origins, letting malicious sites open authenticated cross-origin sockets.",
        remediation="Explicitly allowlist trusted HTTPS origins in CheckOrigin / cors_allowed_origins / verifyClient.",
    ),
    "WS-002": WSRule(
        rule_id="WS-002",
        title="Unauthenticated WebSocket or Socket.IO Auth Bypass",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1190",
        category="Authentication",
        description="Real-time connection explicitly skips authentication or sets anonymous/allow-all connection acceptance.",
        remediation="Authenticate every WebSocket handshake via signed HttpOnly session cookie or short-lived ticket before calling accept().",
    ),
    "WS-003": WSRule(
        rule_id="WS-003",
        title="Unsafe Code or Command Execution on WebSocket Message Payload",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_attack="T1059",
        category="Injection & RCE",
        description="Incoming WebSocket message payloads are passed directly to eval(), exec(), or shell execution sinks.",
        remediation="Parse incoming frames with strict JSON schema validation (Pydantic/Zod) and never execute dynamic code from socket payloads.",
    ),
    "WS-004": WSRule(
        rule_id="WS-004",
        title="Plaintext External WebSocket Connection (ws://)",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description="Non-localhost WebSocket URL uses cleartext ws:// instead of TLS-encrypted wss://, exposing frames to interception or tampering.",
        remediation="Use wss:// (TLS 1.2+) for all external WebSocket endpoints.",
    ),
    "WS-005": WSRule(
        rule_id="WS-005",
        title="TLS Certificate Verification Disabled on WebSocket Client",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="TLS Verification",
        description="WebSocket client disables certificate verification (CERT_NONE / rejectUnauthorized: false), enabling man-in-the-middle attacks.",
        remediation="Enable strict TLS verification using system CA bundles or pinned certificates.",
    ),
    "WS-006": WSRule(
        rule_id="WS-006",
        title="Bearer/Session Token Passed in WebSocket URL Query String",
        severity="HIGH",
        cwe="CWE-598",
        mitre_attack="T1552.001",
        category="Credential Leakage",
        description="Passing JWT or session tokens via WebSocket query parameters leaks credentials into reverse-proxy access logs and telemetry.",
        remediation="Authenticate via Secure HttpOnly cookies, Sec-WebSocket-Protocol subprotocol, or single-use ephemeral handshake tickets.",
    ),
    "WS-007": WSRule(
        rule_id="WS-007",
        title="Unbounded WebSocket Message / Frame Size Limit",
        severity="HIGH",
        cwe="CWE-400",
        mitre_attack="T1499",
        category="Availability & DoS",
        description="Message/frame size limit is disabled (max_size=None or maxPayload: 0), allowing memory-exhaustion DoS via oversized frames.",
        remediation="Configure a strict upper bound (e.g., max_size=65536 or maxPayload: 64 * 1024).",
    ),
    "WS-008": WSRule(
        rule_id="WS-008",
        title="WebSocket Rate Limiting or Flood Protection Disabled",
        severity="HIGH",
        cwe="CWE-770",
        mitre_attack="T1498",
        category="Abuse Prevention",
        description="Rate limiting on incoming WebSocket messages or connections is explicitly disabled.",
        remediation="Enforce per-connection and per-IP message/frame rate limits with disconnect backoff.",
    ),
    "WS-009": WSRule(
        rule_id="WS-009",
        title="Unrestricted Room/Channel Join Without Authorization Check",
        severity="HIGH",
        cwe="CWE-862",
        mitre_attack="T1530",
        category="Tenant Isolation",
        description="Socket handler joins arbitrary client-supplied rooms/channels without verifying tenant or ACL ownership.",
        remediation="Validate user membership/authorization server-side before subscribing a socket to any room or channel.",
    ),
    "WS-010": WSRule(
        rule_id="WS-010",
        title="Unsanitized DOM XSS Sink for Incoming WebSocket/SSE Message",
        severity="MEDIUM",
        cwe="CWE-79",
        mitre_attack="T1059.007",
        category="Client-Side Security",
        description="Incoming real-time message data is written directly to innerHTML or outerHTML without escaping.",
        remediation="Use textContent or a strict HTML sanitizer (e.g., DOMPurify) before rendering streamed messages.",
    ),
    "WS-011": WSRule(
        rule_id="WS-011",
        title="Permissive Wildcard CORS Header on SSE / WebSocket Proxy",
        severity="MEDIUM",
        cwe="CWE-942",
        mitre_attack="T1189",
        category="CORS Hardening",
        description="Server-Sent Events or WebSocket endpoint returns Access-Control-Allow-Origin: *, widening cross-origin exposure.",
        remediation="Restrict Access-Control-Allow-Origin to explicit trusted origins and validate Referer/Origin headers.",
    ),
    "WS-012": WSRule(
        rule_id="WS-012",
        title="WebSocket Ping/Pong Heartbeat or Idle Timeout Disabled",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T1499",
        category="Resource Exhaustion",
        description="Disabling ping_interval/heartbeat or setting unlimited proxy_read_timeout leaves zombie sockets open indefinitely.",
        remediation="Enable periodic ping/pong heartbeats (e.g., ping_interval=25, ping_timeout=10) and bounded read timeouts.",
    ),
}

PATTERN_SPECS: Sequence[Tuple[str, re.Pattern[str]]] = (
    (
        "WS-001",
        re.compile(
            r"(?:cors_allowed_origins\s*=\s*[\"']\*[\"']"
            r"|origin\s*:\s*[\"']\*[\"']"
            r"|CheckOrigin\s*:\s*func\s*\([^)]*\)\s*bool\s*\{\s*return\s+true"
            r"|check_origin\s*[:=]\s*False\b"
            r"|verifyClient\s*:\s*\(\s*\)\s*=>\s*true\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-002",
        re.compile(
            r"(?:skip_ws_auth\s*[:=]\s*(?:True|true)\b"
            r"|allow_anonymous_ws\s*[:=]\s*(?:True|true)\b"
            r"|disable_ws_auth\s*[:=]\s*(?:True|true)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-003",
        re.compile(
            r"(?:\beval\s*\([^)]*(?:message|payload|ws_data|msg|event\.data)"
            r"|\bexec\s*\([^)]*(?:message|payload|ws_data|msg|event\.data)"
            r"|subprocess\.(?:run|Popen|call)\s*\([^)]*shell\s*=\s*True)",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-004",
        re.compile(
            r"ws://(?!localhost\b|127\.0\.0\.1\b|\[::1\]|0\.0\.0\.0\b)[A-Za-z0-9._-]+",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-005",
        re.compile(
            r"(?:rejectUnauthorized\s*:\s*false\b"
            r"|sslopt\s*=\s*\{[^}]*CERT_NONE"
            r"|cert_reqs\s*=\s*(?:ssl\.)?CERT_NONE\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-006",
        re.compile(
            r"wss?://[^\s\"']+[?&](?:token|access_token|jwt|auth|api_key)=",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-007",
        re.compile(
            r"(?:max_size\s*=\s*None\b"
            r"|maxPayload\s*:\s*0\b"
            r"|max_http_buffer_size\s*=\s*(?:None|0)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-008",
        re.compile(
            r"(?:ws_rate_limit\s*[:=]\s*(?:False|false|0|None)\b"
            r"|rate_limit_enabled\s*[:=]\s*(?:False|false)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-009",
        re.compile(
            r"(?:socket\.join\s*\(\s*(?:room|channel|data\.room|msg\.channel)\s*\)"
            r"|skip_room_auth\s*[:=]\s*(?:True|true)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-010",
        re.compile(
            r"\.(?:innerHTML|outerHTML)\s*\+?=\s*[^;\n]*(?:event\.data|ev\.data|msg\.data|message|ws_msg)",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-011",
        re.compile(
            r"Access-Control-Allow-Origin[\"']?(?:\s*[:=,]\s*|\s+)[\"']?\*",
            re.IGNORECASE,
        ),
    ),
    (
        "WS-012",
        re.compile(
            r"(?:ping_interval\s*=\s*None\b"
            r"|heartbeat\s*[:=]\s*(?:False|false|0)\b"
            r"|proxy_read_timeout\s+0\b)",
            re.IGNORECASE,
        ),
    ),
)

WS_FILENAME_MARKERS = (
    "ws",
    "websocket",
    "socket",
    "sse",
    "stream",
    "realtime",
    "live",
    "nginx",
    "events",
)

WS_EXTENSIONS = {".py", ".js", ".ts", ".jsx", ".tsx", ".go", ".conf", ".yml", ".yaml", ".json"}


def _is_ws_candidate_file(path: Path) -> bool:
    if path.suffix.lower() not in WS_EXTENSIONS:
        return False
    name_low = path.name.lower()
    return any(marker in name_low for marker in WS_FILENAME_MARKERS)


def _sanitize_evidence(line: str) -> str:
    masked = SECRET_REDACT_REGEX.sub(r"\1***REDACTED***", line.strip())
    return masked[:220]


def _compute_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 15:
        return "B"
    if score <= 35:
        return "C"
    if score <= 65:
        return "D"
    return "F"


class WebSocketRealtimeAuditor:
    """Offline static Red Team auditor for WebSocket, Socket.IO, and SSE endpoints."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def discover_files(self, target_dir: str | Path) -> List[Path]:
        root = Path(target_dir)
        if not root.exists():
            return []
        if root.is_file():
            return [root]

        found: List[Path] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if not _is_ws_candidate_file(fpath):
                    continue
                try:
                    if fpath.stat().st_size <= self.max_file_bytes:
                        found.append(fpath)
                except OSError:
                    continue
        return found

    def audit_content(self, file_label: str, content: str) -> List[WSFinding]:
        findings: List[WSFinding] = []
        seen_fps: set[str] = set()
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue

            for rule_id, pattern in PATTERN_SPECS:
                if pattern.search(line):
                    rule = RULES[rule_id]
                    finding = WSFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre_attack=rule.mitre_attack,
                        category=rule.category,
                        file_path=file_label,
                        line_number=idx,
                        evidence=_sanitize_evidence(line),
                        description=rule.description,
                        remediation=rule.remediation,
                    )
                    if finding.fingerprint not in seen_fps:
                        seen_fps.add(finding.fingerprint)
                        findings.append(finding)

        return findings

    def audit_directory(self, target_dir: str | Path) -> WSAuditReport:
        root = Path(target_dir)
        files = self.discover_files(root)
        all_findings: List[WSFinding] = []
        seen_global: set[str] = set()

        for fpath in files:
            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(fpath.relative_to(root)) if root.is_dir() else fpath.name
            for finding in self.audit_content(rel, text):
                if finding.fingerprint not in seen_global:
                    seen_global.add(finding.fingerprint)
                    all_findings.append(finding)

        all_findings.sort(
            key=lambda f: (
                -SEVERITY_WEIGHTS.get(f.severity, 0),
                f.file_path,
                f.line_number,
            )
        )

        counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        raw_score = 0
        for f in all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            raw_score += SEVERITY_WEIGHTS.get(f.severity, 0)

        risk_score = min(100, raw_score)
        return WSAuditReport(
            target_dir=str(target_dir),
            scanned_files=len(files),
            findings=all_findings,
            risk_score=risk_score,
            grade=_compute_grade(risk_score),
            severity_counts=counts,
        )


def run_websocket_realtime_audit(target_dir: str | Path) -> Dict[str, Any]:
    """Convenience entry point returning a JSON-serializable RT-59 audit dictionary."""
    return WebSocketRealtimeAuditor().audit_directory(target_dir).to_dict()
