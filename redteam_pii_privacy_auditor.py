"""RT-30: PII, Privacy & Sensitive Data Logging / Telemetry Leak Auditor.

Offline, Docker-free static security & privacy auditor for Python, JS/TS,
and config/log files. Detects credential/PII logging, full header/env dumps,
raw traceback exposure in HTTP responses, Luhn-verified payment card / SSN
exposure, unredacted telemetry SDKs (send_default_pii=True), and SQL/wire echo.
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
        ".jsx",
        ".tsx",
        ".yaml",
        ".yml",
        ".json",
        ".env",
        ".log",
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

# PII-001: Logging sensitive credentials, tokens, or PII fields
_LOG_CALL_RE = re.compile(
    r"\b(?:logger\.\w+|logging\.\w+|print|console\.(?:log|info|warn|error|debug))\s*\("
)
_SENSITIVE_LOG_VAR_RE = re.compile(
    r"\b(?:password|passwd|secret_?key|api_?key|access_?token|refresh_?token|"
    r"private_?key|credit_?card|card_?number|cvv|ssn|authorization_?header)\b",
    re.IGNORECASE,
)
_REDACTION_HINT_RE = re.compile(
    r"\b(?:redact|mask|sanitize|hashed|hash_|_len|length|bool\()", re.IGNORECASE
)

# PII-002: Dumping full request headers/cookies or os.environ into logs
_FULL_DUMP_LOG_RE = re.compile(
    r"\b(?:logger\.\w+|logging\.\w+|print|console\.(?:log|info|warn|error|debug))\s*\("
    r"[^)]*(?:request\.headers|req\.headers|request\.cookies|req\.cookies|os\.environ\b|process\.env\b)"
)

# PII-003: Raw stack trace in HTTP response or debug=True in production
_TRACEBACK_RESPONSE_RE = re.compile(
    r"(?:return\s+[^\n]*traceback\.format_exc\s*\(|"
    r"JSONResponse\s*\([^)]*traceback\.format_exc\s*\(|"
    r"\bapp\.run\s*\([^)]*debug\s*=\s*True|"
    r"^\s*DEBUG\s*=\s*True\b)"
)

# PII-004: Unmasked payment card (Luhn-checked) or SSN pattern
_CARD_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_SSN_RE = re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b")

# PII-005: Telemetry / error-tracking SDK capturing raw PII
_TELEMETRY_PII_RE = re.compile(
    r"(?:\bsend_default_pii\s*=\s*True\b|\bsendDefaultPii\s*:\s*true\b|"
    r"\bsentry_sdk\.set_user\s*\([^)]*(?:password|ssn|credit_card|token)|"
    r"\b(?:posthog\.capture|analytics\.track)\s*\([^)]*(?:password|ssn|credit_card|secret))",
    re.IGNORECASE,
)

# PII-006: Verbose SQL / HTTP wire debug echo
_VERBOSE_ECHO_RE = re.compile(
    r"(?:\bcreate_engine\s*\([^)]*\becho\s*=\s*True\b|"
    r"\bSQLALCHEMY_ECHO\s*=\s*True\b|"
    r"\bHTTPConnection\.debuglevel\s*=\s*[1-9])"
)


@dataclass(frozen=True)
class PiiPrivacyFinding:
    """Single privacy or sensitive-logging finding."""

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
class PiiPrivacyAuditReport:
    """Aggregated report for PII, privacy, and sensitive logging posture."""

    target: str
    scanned_files: int = 0
    findings: List[PiiPrivacyFinding] = field(default_factory=list)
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
            f"# PII, Privacy & Sensitive Logging Audit Report ({self.target})",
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


def _passes_luhn(digits: str) -> bool:
    """Validate a payment card number string using the Luhn checksum algorithm."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    # Reject trivial repeated digits like 0000000000000000
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for i, ch in enumerate(reverse_digits):
        n = int(ch)
        if i % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def _mask_snippet(line: str) -> str:
    """Redact potential digit sequences in emitted snippets so reports never echo raw PII."""
    redacted = _SSN_RE.sub("***-**-****", line.strip())
    redacted = _CARD_CANDIDATE_RE.sub(
        lambda m: "[REDACTED-CARD]"
        if _passes_luhn(re.sub(r"\D", "", m.group(0)))
        else m.group(0),
        redacted,
    )
    return redacted[:180]


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped
        or stripped.startswith("#")
        or stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
    )


def scan_pii_privacy_source(
    source: str,
    file_path: str = "<memory>",
) -> List[PiiPrivacyFinding]:
    """Scan source/config/log text for PII exposure and sensitive logging flaws."""
    findings: List[PiiPrivacyFinding] = []
    lines = source.splitlines()

    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line):
            continue
        snippet = _mask_snippet(line)

        # PII-001: Logging sensitive credential/PII variables
        if (
            _LOG_CALL_RE.search(line)
            and _SENSITIVE_LOG_VAR_RE.search(line)
            and not _REDACTION_HINT_RE.search(line)
        ):
            findings.append(
                PiiPrivacyFinding(
                    rule_id="PII-001",
                    severity="CRITICAL",
                    cwe="CWE-532",
                    mitre_technique="T1552.001",
                    file_path=file_path,
                    line_number=idx,
                    title="Sensitive credential, token, or PII written to logs",
                    description="Logging passwords, tokens, API keys, or payment/identity fields leaks secrets to log storage.",
                    snippet=snippet,
                    remediation="Remove sensitive variables from log calls or pass them through a structured redaction filter.",
                )
            )

        # PII-002: Full request headers/cookies or environment dump in logs
        if _FULL_DUMP_LOG_RE.search(line):
            findings.append(
                PiiPrivacyFinding(
                    rule_id="PII-002",
                    severity="HIGH",
                    cwe="CWE-532",
                    mitre_technique="T1552.001",
                    file_path=file_path,
                    line_number=idx,
                    title="Full HTTP headers, cookies, or process environment logged",
                    description="Dumping entire headers/cookies/environ exposes Authorization tokens, session cookies, and API keys.",
                    snippet=snippet,
                    remediation="Log only an explicit allowlist of non-sensitive header or config keys.",
                )
            )

        # PII-003: Raw traceback in HTTP response or DEBUG=True
        if _TRACEBACK_RESPONSE_RE.search(line):
            findings.append(
                PiiPrivacyFinding(
                    rule_id="PII-003",
                    severity="HIGH",
                    cwe="CWE-209",
                    mitre_technique="T1592",
                    file_path=file_path,
                    line_number=idx,
                    title="Raw stack trace returned to client or production debug mode enabled",
                    description="Exposing tracebacks or debug mode leaks internal paths, local variables, and user data.",
                    snippet=snippet,
                    remediation="Return generic error messages with correlation IDs and keep debug mode disabled in production.",
                )
            )

        # PII-004: Unmasked Luhn-valid payment card or US SSN
        has_valid_card = any(
            _passes_luhn(re.sub(r"\D", "", m.group(0)))
            for m in _CARD_CANDIDATE_RE.finditer(line)
        )
        if has_valid_card or _SSN_RE.search(line):
            findings.append(
                PiiPrivacyFinding(
                    rule_id="PII-004",
                    severity="CRITICAL",
                    cwe="CWE-359",
                    mitre_technique="T1005",
                    file_path=file_path,
                    line_number=idx,
                    title="Unmasked payment card number or SSN detected",
                    description="Raw regulated PII (PCI/SSN) found in plaintext file or log output.",
                    snippet=snippet,
                    remediation="Purge raw PII immediately, rotate affected data, and enforce tokenization/masking before storage.",
                )
            )

        # PII-005: Telemetry / error-tracking SDK capturing raw PII
        if _TELEMETRY_PII_RE.search(line):
            findings.append(
                PiiPrivacyFinding(
                    rule_id="PII-005",
                    severity="HIGH",
                    cwe="CWE-359",
                    mitre_technique="T1005",
                    file_path=file_path,
                    line_number=idx,
                    title="Telemetry or error-tracking SDK configured to capture raw PII",
                    description="Enabling send_default_pii or sending sensitive attributes to third-party analytics violates privacy minimization.",
                    snippet=snippet,
                    remediation="Set send_default_pii=False and scrub PII in before_send hooks.",
                )
            )

        # PII-006: Verbose SQL / HTTP wire debug echo
        if _VERBOSE_ECHO_RE.search(line):
            findings.append(
                PiiPrivacyFinding(
                    rule_id="PII-006",
                    severity="MEDIUM",
                    cwe="CWE-215",
                    mitre_technique="T1592",
                    file_path=file_path,
                    line_number=idx,
                    title="Verbose SQL query echo or HTTP wire debugging enabled",
                    description="SQL echo and HTTP wire debug logs emit bound query parameters and headers containing PII.",
                    snippet=snippet,
                    remediation="Disable SQL echo (echo=False) and HTTP debuglevel outside isolated local debugging.",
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


def audit_pii_privacy_directory(
    target_path: str | Path,
    max_file_bytes: int = MAX_FILE_BYTES,
    extensions: Optional[Iterable[str]] = None,
) -> PiiPrivacyAuditReport:
    """Recursively audit a file or directory for PII & sensitive logging leaks."""
    root = Path(target_path)
    report = PiiPrivacyAuditReport(target=str(root))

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
        report.findings.extend(scan_pii_privacy_source(content, file_path=rel))

    return report
