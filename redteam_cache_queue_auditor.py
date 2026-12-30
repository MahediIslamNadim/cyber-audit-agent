"""RT-34: Cache, Broker & Background Queue Security Auditor (Redis/Celery/RabbitMQ/Kafka).

Offline, Docker-free static security auditor for Python, JS/TS, YAML, and
redis.conf / broker configuration files. Detects Celery pickle deserialization
RCE, unauthenticated/publicly bound Redis, plaintext non-local broker URIs,
default RabbitMQ credentials, unbounded Redis/Celery configs, and dynamic Redis Lua eval.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Dict, Iterable, List, Optional, Sequence

MAX_FILE_BYTES = 512 * 1024

SUPPORTED_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".yaml",
        ".yml",
        ".conf",
        ".ini",
        ".env",
    }
)

IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "dist",
        "build",
        "venv",
        ".venv",
        "__pycache__",
        ".pytest_cache",
    }
)

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 14,
    "MEDIUM": 7,
    "LOW": 2,
}

# QUE-001: Celery pickle serializer (arbitrary code execution via broker)
_CELERY_PICKLE_RE = re.compile(
    r"(?:(?:CELERY_)?(?:TASK_SERIALIZER|RESULT_SERIALIZER|ACCEPT_CONTENT)\s*[:=]\s*[^\n]*['\"]pickle['\"]|"
    r"\b(?:task_serializer|result_serializer|accept_content)\s*=\s*[^\n]*['\"]pickle['\"])",
    re.IGNORECASE,
)

# QUE-002: Publicly bound Redis or disabled protected-mode
_REDIS_PUBLIC_BIND_RE = re.compile(
    r"(?:^\s*bind\s+0\.0\.0\.0\b|^\s*protected-mode\s+no\b)",
    re.IGNORECASE,
)

# QUE-003: Plaintext broker/cache URI to a non-localhost host
_PLAINTEXT_BROKER_URI_RE = re.compile(
    r"\b(?:redis|amqp|mqtt)://(?!(?:[^/\s]*@)?(?:localhost|127\.0\.0\.1|\[::1\])(?::|/|$))[^\s'\"`]+",
    re.IGNORECASE,
)

# QUE-004: Default RabbitMQ guest:guest credentials or hardcoded Redis password literal
_DEFAULT_BROKER_CREDS_RE = re.compile(
    r"(?:\bamqps?://guest:guest@|"
    r"\bredis\.Redis\s*\([^)]*password\s*=\s*['\"][^'\"]{3,}['\"]|"
    r"^\s*requirepass\s+(?:password|admin|redis|123456|changeme)\b)",
    re.IGNORECASE,
)

# QUE-005: Redis TLS certificate verification disabled (ssl_cert_reqs=None / "none")
_REDIS_NO_TLS_VERIFY_RE = re.compile(
    r"\bssl_cert_reqs\s*=\s*(?:None|['\"]none['\"]|ssl\.CERT_NONE)\b",
    re.IGNORECASE,
)

# QUE-006: Dynamic Redis Lua eval() execution
_REDIS_DYNAMIC_EVAL_RE = re.compile(
    r"\b(?:redis_client|r|redis|cache)\.eval\s*\(\s*(?:f['\"]|\w+\s*\+|[^,)]*\.format\s*\()"
)


@dataclass(frozen=True)
class CacheQueueFinding:
    """Single security finding produced by the cache & queue auditor."""

    rule_id: str
    severity: str
    cwe: str
    mitre_technique: str
    file_path: str
    line_number: int
    title: str
    description: str
    snippet: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class CacheQueueAuditReport:
    """Aggregated security report for cache, broker, and background queue posture."""

    target: str
    scanned_files: int = 0
    findings: List[CacheQueueFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def posture_score(self) -> int:
        penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def risk_grade(self) -> str:
        score = self.posture_score
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {
            "target": self.target,
            "scanned_files": self.scanned_files,
            "posture_score": self.posture_score,
            "risk_grade": self.risk_grade,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
        }

    def to_markdown(self) -> str:
        counts = self.severity_counts()
        lines = [
            f"# Cache, Broker & Queue Security Audit Report ({self.target})",
            f"- **Posture Score:** {self.posture_score}/100 (Grade **{self.risk_grade}**)",
            f"- **Scanned Files:** {self.scanned_files}",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, "
                f"MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
            ),
        ]
        if self.findings:
            lines.append("")
            lines.append("## Findings")
            for f in self.findings:
                lines.append(
                    f"- **[{f.severity}] {f.rule_id}** `{f.file_path}:{f.line_number}` "
                    f"({f.cwe} / {f.mitre_technique}) — {f.title}: {f.remediation}"
                )
        return "\n".join(lines)


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped
        or stripped.startswith("#")
        or stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
    )


def scan_cache_queue_source(
    source: str,
    file_path: str = "<memory>",
) -> List[CacheQueueFinding]:
    """Scan source or config text for Redis, Celery, RabbitMQ, and queue flaws."""
    findings: List[CacheQueueFinding] = []
    lines = source.splitlines()

    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line):
            continue
        snippet = line.strip()[:180]

        # QUE-001: Celery pickle serializer enabled
        if _CELERY_PICKLE_RE.search(line):
            findings.append(
                CacheQueueFinding(
                    rule_id="QUE-001",
                    severity="CRITICAL",
                    cwe="CWE-502",
                    mitre_technique="T1059",
                    file_path=file_path,
                    line_number=idx,
                    title="Celery configured with unsafe 'pickle' serializer",
                    description="Accepting pickle messages in Celery allows arbitrary remote code execution if the broker is accessed.",
                    snippet=snippet,
                    remediation="Set task_serializer='json', result_serializer='json', and accept_content=['json'].",
                )
            )

        # QUE-002: Publicly bound Redis or protected-mode disabled
        if _REDIS_PUBLIC_BIND_RE.search(line):
            findings.append(
                CacheQueueFinding(
                    rule_id="QUE-002",
                    severity="CRITICAL",
                    cwe="CWE-306",
                    mitre_technique="T1190",
                    file_path=file_path,
                    line_number=idx,
                    title="Redis bound to 0.0.0.0 or protected-mode disabled",
                    description="Exposing Redis on all interfaces or disabling protected-mode risks unauthenticated takeover and RCE.",
                    snippet=snippet,
                    remediation="Bind Redis to 127.0.0.1, enable protected-mode yes, and require ACL/requirepass authentication.",
                )
            )

        # QUE-003: Plaintext non-local broker/cache URI
        if _PLAINTEXT_BROKER_URI_RE.search(line):
            findings.append(
                CacheQueueFinding(
                    rule_id="QUE-003",
                    severity="HIGH",
                    cwe="CWE-319",
                    mitre_technique="T1040",
                    file_path=file_path,
                    line_number=idx,
                    title="Plaintext non-localhost broker/cache connection URI",
                    description="Connecting to remote Redis/RabbitMQ/MQTT brokers without TLS exposes credentials and task payloads.",
                    snippet=snippet,
                    remediation="Use TLS-encrypted schemes (rediss://, amqps://, mqtts://) with certificate verification.",
                )
            )

        # QUE-004: Default guest:guest or hardcoded broker/Redis credentials
        if _DEFAULT_BROKER_CREDS_RE.search(line):
            findings.append(
                CacheQueueFinding(
                    rule_id="QUE-004",
                    severity="HIGH",
                    cwe="CWE-798",
                    mitre_technique="T1552.001",
                    file_path=file_path,
                    line_number=idx,
                    title="Default or hardcoded cache/broker credentials detected",
                    description="Using default RabbitMQ guest:guest or hardcoded Redis passwords simplifies lateral movement.",
                    snippet=snippet,
                    remediation="Remove default accounts and load strong unique broker credentials from environment variables.",
                )
            )

        # QUE-005: Redis TLS certificate verification disabled
        if _REDIS_NO_TLS_VERIFY_RE.search(line):
            findings.append(
                CacheQueueFinding(
                    rule_id="QUE-005",
                    severity="HIGH",
                    cwe="CWE-295",
                    mitre_technique="T1557",
                    file_path=file_path,
                    line_number=idx,
                    title="Redis TLS certificate verification disabled (ssl_cert_reqs=none)",
                    description="Disabling TLS certificate validation allows MITM interception of Redis traffic.",
                    snippet=snippet,
                    remediation="Set ssl_cert_reqs='required' (ssl.CERT_REQUIRED) with trusted CA certificates.",
                )
            )

        # QUE-006: Dynamic Lua script injection in Redis eval()
        if _REDIS_DYNAMIC_EVAL_RE.search(line):
            findings.append(
                CacheQueueFinding(
                    rule_id="QUE-006",
                    severity="HIGH",
                    cwe="CWE-94",
                    mitre_technique="T1059",
                    file_path=file_path,
                    line_number=idx,
                    title="Dynamic Lua script interpolation in Redis eval()",
                    description="Interpolating untrusted input into Redis Lua scripts enables server-side script injection.",
                    snippet=snippet,
                    remediation="Use static pre-registered Lua scripts via register_script() and pass user values via KEYS/ARGV.",
                )
            )

    return findings


def _iter_target_files(
    root: Path,
    extensions: Iterable[str] = SUPPORTED_EXTENSIONS,
) -> Sequence[Path]:
    ext_set = {e.lower() for e in extensions}
    if root.is_file():
        return [root] if root.suffix.lower() in ext_set else []

    matched: List[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in ext_set:
            matched.append(path)
    return matched


def audit_cache_queue_directory(
    target_path: str | Path,
    max_file_bytes: int = MAX_FILE_BYTES,
    extensions: Optional[Iterable[str]] = None,
) -> CacheQueueAuditReport:
    """Recursively audit a file or directory for cache & broker security flaws."""
    root = Path(target_path)
    report = CacheQueueAuditReport(target=str(root))

    if not root.exists():
        report.errors.append(f"Target path does not exist: {root}")
        return report

    for file_path in _iter_target_files(root, extensions or SUPPORTED_EXTENSIONS):
        try:
            size = file_path.stat().st_size
        except OSError as exc:
            report.errors.append(f"Failed to stat {file_path}: {exc}")
            continue

        if size > max_file_bytes:
            report.errors.append(
                f"Skipped oversized file ({size} bytes > {max_file_bytes}): {file_path}"
            )
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            report.errors.append(f"Failed to read {file_path}: {exc}")
            continue

        rel = str(file_path.relative_to(root)) if root.is_dir() else file_path.name
        report.scanned_files += 1
        report.findings.extend(scan_cache_queue_source(content, file_path=rel))

    return report
