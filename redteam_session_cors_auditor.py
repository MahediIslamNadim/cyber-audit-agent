"""RT-29: CORS, CSRF, Cookie & Session Security Auditor.

Offline, Docker-free static security auditor for FastAPI, Flask, Django,
Express/Node.js, and Nginx/config files. Detects dangerous CORS wildcard +
credentials combinations, disabled CSRF protection, insecure cookie flags
(HttpOnly/Secure/SameSite), excessive session lifetimes, and URL session tokens.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Dict, Iterable, List, Optional, Sequence

MAX_FILE_BYTES = 512 * 1024
MAX_SAFE_COOKIE_AGE_SECONDS = 30 * 24 * 60 * 60  # 30 days (2,592,000s)

SUPPORTED_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
        ".conf",
        ".yaml",
        ".yml",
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

# SES-001: Wildcard CORS with credentials enabled
_CORS_WILDCARD_RE = re.compile(
    r"(?:allow_origins\s*=\s*\[\s*['\"]\*['\"]\s*\]|"
    r"origin\s*:\s*(?:['\"]\*['\"]|true)|"
    r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True|"
    r"Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]?\*)",
    re.IGNORECASE,
)
_CORS_CREDS_RE = re.compile(
    r"(?:allow_credentials\s*=\s*True|credentials\s*:\s*true|"
    r"CORS_ALLOW_CREDENTIALS\s*=\s*True|"
    r"Access-Control-Allow-Credentials['\"]?\s*[:=]\s*['\"]?true)",
    re.IGNORECASE,
)

# SES-002: Explicitly disabled CSRF protection
_CSRF_DISABLED_RE = re.compile(
    r"(?:WTF_CSRF_ENABLED\s*=\s*False|@csrf_exempt\b|"
    r"csrf_protect\s*=\s*False|\bcsrf\s*:\s*false\b|"
    r"CSRF_COOKIE_SECURE\s*=\s*False)",
    re.IGNORECASE,
)

# SES-003: Insecure cookie flags (HttpOnly=False / Secure=False)
_INSECURE_COOKIE_FLAG_RE = re.compile(
    r"(?:httponly\s*(?:=|:)\s*(?:False|false)|"
    r"\bsecure\s*(?:=|:)\s*(?:False|false)|"
    r"SESSION_COOKIE_HTTPONLY\s*=\s*False|"
    r"SESSION_COOKIE_SECURE\s*=\s*False)",
    re.IGNORECASE,
)

# SES-004: SameSite=None without Secure=True on the same cookie call/line
_SAMESITE_NONE_RE = re.compile(
    r"""samesite\s*(?:=|:)\s*['"]?none['"]?""",
    re.IGNORECASE,
)
_SECURE_TRUE_RE = re.compile(r"\bsecure\s*(?:=|:)\s*(?:True|true)\b", re.IGNORECASE)

# SES-005: Excessive cookie / session max_age (> 30 days)
_MAX_AGE_RE = re.compile(r"\b(?:max_age|maxAge)\s*(?:=|:)\s*(\d+)\b")

# SES-006: Session token passed in URL query string
_URL_SESSION_ID_RE = re.compile(
    r"(?:[?&](?:session_?id|jsessionid|phpsessid|sid)=|"
    r"(?:request\.args|request\.query_params|req\.query)\.(?:get\s*\(\s*)?['\"](?:session_?id|sid|token)['\"])",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class SessionCorsFinding:
    """Single security finding emitted by the CORS, CSRF & Session auditor."""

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
class SessionCorsAuditReport:
    """Aggregated security report for CORS, CSRF, Cookie & Session posture."""

    target: str
    scanned_files: int = 0
    findings: List[SessionCorsFinding] = field(default_factory=list)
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
            f"# CORS, CSRF & Session Security Audit Report ({self.target})",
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


def scan_session_cors_source(
    source: str,
    file_path: str = "<memory>",
) -> List[SessionCorsFinding]:
    """Scan a source or config string for CORS, CSRF, cookie, and session flaws."""
    findings: List[SessionCorsFinding] = []
    lines = source.splitlines()

    has_cors_creds = bool(_CORS_CREDS_RE.search(source))
    cors_flagged = False

    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line):
            continue
        snippet = line.strip()[:180]

        # SES-001: Wildcard CORS combined with credentials
        if not cors_flagged and has_cors_creds and _CORS_WILDCARD_RE.search(line):
            cors_flagged = True
            findings.append(
                SessionCorsFinding(
                    rule_id="SES-001",
                    severity="CRITICAL",
                    cwe="CWE-942",
                    mitre_technique="T1189",
                    file_path=file_path,
                    line_number=idx,
                    title="Wildcard CORS origin combined with credentials enabled",
                    description="Allowing '*' or reflected origins with credentials exposes authenticated API responses cross-origin.",
                    snippet=snippet,
                    remediation="Replace '*' with an explicit allowlist of trusted origins when allow_credentials is enabled.",
                )
            )

        # SES-002: Disabled CSRF protection
        if _CSRF_DISABLED_RE.search(line):
            findings.append(
                SessionCorsFinding(
                    rule_id="SES-002",
                    severity="HIGH",
                    cwe="CWE-352",
                    mitre_technique="T1189",
                    file_path=file_path,
                    line_number=idx,
                    title="CSRF protection explicitly disabled",
                    description="Disabling CSRF checks allows malicious third-party sites to forge state-changing requests.",
                    snippet=snippet,
                    remediation="Keep CSRF middleware enabled for all cookie-authenticated state-changing routes.",
                )
            )

        # SES-003: Insecure cookie flags (HttpOnly=False or Secure=False)
        if _INSECURE_COOKIE_FLAG_RE.search(line):
            findings.append(
                SessionCorsFinding(
                    rule_id="SES-003",
                    severity="HIGH",
                    cwe="CWE-614",
                    mitre_technique="T1539",
                    file_path=file_path,
                    line_number=idx,
                    title="Insecure cookie flag (HttpOnly=False or Secure=False)",
                    description="Cookies missing HttpOnly or Secure can be stolen via XSS or cleartext HTTP interception.",
                    snippet=snippet,
                    remediation="Set httponly=True, secure=True, and samesite='lax' (or 'strict') on all session cookies.",
                )
            )

        # SES-004: SameSite=None without Secure=True
        if _SAMESITE_NONE_RE.search(line) and not _SECURE_TRUE_RE.search(line):
            findings.append(
                SessionCorsFinding(
                    rule_id="SES-004",
                    severity="MEDIUM",
                    cwe="CWE-1275",
                    mitre_technique="T1539",
                    file_path=file_path,
                    line_number=idx,
                    title="Cookie uses SameSite=None without explicit Secure=True",
                    description="SameSite=None cookies are sent cross-site and must require Secure=True over HTTPS.",
                    snippet=snippet,
                    remediation="Prefer SameSite='lax'/'strict', or pair SameSite='none' with secure=True.",
                )
            )

        # SES-005: Excessive cookie/session max_age (> 30 days)
        age_match = _MAX_AGE_RE.search(line)
        if age_match:
            age_val = int(age_match.group(1))
            if age_val > MAX_SAFE_COOKIE_AGE_SECONDS:
                findings.append(
                    SessionCorsFinding(
                        rule_id="SES-005",
                        severity="HIGH",
                        cwe="CWE-613",
                        mitre_technique="T1550",
                        file_path=file_path,
                        line_number=idx,
                        title=f"Excessive session/cookie lifetime ({age_val}s > 30 days)",
                        description="Very long-lived sessions widen the window for token theft and replay attacks.",
                        snippet=snippet,
                        remediation="Reduce session/cookie max_age to <= 30 days and rotate refresh tokens.",
                    )
                )

        # SES-006: Session token in URL query parameters
        if _URL_SESSION_ID_RE.search(line):
            findings.append(
                SessionCorsFinding(
                    rule_id="SES-006",
                    severity="HIGH",
                    cwe="CWE-384",
                    mitre_technique="T1550",
                    file_path=file_path,
                    line_number=idx,
                    title="Session identifier exposed in URL query string",
                    description="Passing session IDs in URLs leaks tokens to browser history, proxy logs, and Referer headers.",
                    snippet=snippet,
                    remediation="Transmit session tokens exclusively via HttpOnly cookies or Authorization headers.",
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


def audit_session_cors_directory(
    target_path: str | Path,
    max_file_bytes: int = MAX_FILE_BYTES,
    extensions: Optional[Iterable[str]] = None,
) -> SessionCorsAuditReport:
    """Recursively audit a file or directory for CORS, CSRF & session issues."""
    root = Path(target_path)
    report = SessionCorsAuditReport(target=str(root))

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
        report.findings.extend(scan_session_cors_source(content, file_path=rel))

    return report
