"""Red Team Email Server, SMTP Relay & Transactional Mailer Security Auditor (RT-48).

Pure-stdlib static security auditor for Postfix/Exim mail servers and
application-level transactional mailers (Python smtplib/Django/FastAPI,
Nodemailer, PHP mail, Go net/smtp).

Rules:
- EM-001 (CRITICAL, CWE-284): Open SMTP relay or unrestricted mynetworks configuration
- EM-002 (HIGH,     CWE-319): Unencrypted SMTP/IMAP transport or disabled TLS verification
- EM-003 (HIGH,     CWE-93):  SMTP / email header CRLF injection from untrusted input
- EM-004 (MEDIUM,   CWE-79):  Unescaped user input interpolated into HTML email bodies
- EM-005 (CRITICAL, CWE-798): Hardcoded SMTP credentials or embedded relay URL password
- EM-006 (MEDIUM,   CWE-770): Disabled SMTP rate limits, VRFY enumeration, or spoofing allowed

100% offline, Docker-free Ubuntu VPS compatible, with automatic credential
redaction in evidence snippets and 1 MB bounded file reads.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_FILE_BYTES: int = 1_048_576  # 1 MB per-file safety limit

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "coverage",
        ".tox",
        "vendor",
    }
)

SCANNABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".cf",
        ".conf",
        ".cfg",
        ".ini",
        ".env",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".properties",
        ".php",
        ".rb",
        ".go",
        ".java",
        ".sh",
    }
)

SCANNABLE_FILENAMES: frozenset[str] = frozenset(
    {
        "main.cf",
        "master.cf",
        "exim.conf",
        "exim4.conf",
        ".env",
        ".env.example",
        "docker-compose.yml",
        "docker-compose.yaml",
    }
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?i)((?:smtps?|imaps?|https?)://)([^:@/\s]+):([^@/\s]+)@"),
        r"\1[REDACTED]:[REDACTED]@",
    ),
    (
        re.compile(
            r"(?i)\b(mail_password|email_host_password|smtp_password|smtp_pass|api[_-]?key|secret|token|password|passwd)"
            r'(\s*[:=]\s*["\']?)([A-Za-z0-9_\-./+=!@#$%^&*]{6,})(["\']?)'
        ),
        r"\1\2[REDACTED]\4",
    ),
    (
        re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{8,}|SG\.[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9]{12,})\b"),
        "[REDACTED]",
    ),
)

# --- Rule Regexes ---

# EM-001: Open SMTP relay or unrestricted mynetworks
_EM001_OPEN_RELAY_RE = re.compile(
    r"(?:"
    r"\bmynetworks\s*=\s*[^\n]*(?:0\.0\.0\.0/0|::/0)"
    r"|\bsmtpd_(?:relay|recipient)_restrictions\s*=\s*permit\s*$"
    r"|\brelay_from_hosts\s*=\s*\*"
    r"|[\"']?open_relay[\"']?\s*[:=]\s*[\"']?(?:true|yes|1)[\"']?"
    r")",
    re.IGNORECASE,
)

# EM-002: Unencrypted SMTP/IMAP transport or disabled TLS verification
_EM002_WEAK_TLS_RE = re.compile(
    r"(?:"
    r"\bsmtpd?_tls_security_level\s*=\s*none\b"
    r"|\bEMAIL_USE_TLS\s*[:=]\s*[\"']?False[\"']?"
    r"|\bMAIL_ENCRYPTION\s*[:=]\s*[\"']?(?:null|none|false)[\"']?"
    r"|[\"']?ignoreTLS[\"']?\s*[:=]\s*true\b"
    r"|[\"']?rejectUnauthorized[\"']?\s*[:=]\s*false\b"
    r")",
    re.IGNORECASE,
)

# EM-003: SMTP / email header CRLF injection
_EM003_HEADER_INJECTION_RE = re.compile(
    r"(?:"
    r"\[\s*[\"'](?:Subject|To|From|Reply-To|Cc|Bcc)[\"']\s*\]\s*=\s*(?:f[\"'][^\"']*\{[^}]+\}|request\.|req\.)"
    r"|[\"'](?:Reply-To|Subject|From|Cc|Bcc)[\"']\s*:\s*(?:f[\"'][^\"']*\{[^}]+\}|request\.|req\.)"
    r"|\bmail\s*\([^\n]*\$_(?:POST|GET|REQUEST)\b"
    r")",
    re.IGNORECASE,
)

# EM-004: Unescaped user input in HTML email body
_EM004_HTML_INJECTION_RE = re.compile(
    r"(?:"
    r"\bMIMEText\s*\(\s*f[\"'][^\"']*\{[^}]+\}[^\"']*[\"']\s*,\s*[\"']html[\"']"
    r"|\bhtml_message\s*=\s*f[\"'][^\"']*\{[^}]+\}"
    r"|\badd_alternative\s*\(\s*f[\"'][^\"']*\{[^}]+\}[^\n]*subtype\s*=\s*[\"']html[\"']"
    r")",
    re.IGNORECASE,
)
_EM004_ESCAPE_GUARD_RE = re.compile(r"\b(?:html\.escape|markupsafe\.escape|bleach\.clean|DOMPurify)\b")

# EM-005: Hardcoded SMTP credentials or embedded relay URL password
_EM005_SMTP_URL_CRED_RE = re.compile(
    r"(?:smtps?|imaps?)://[^:@/\s]+:[^@/\s${}]{4,}@[^\s\"']+",
    re.IGNORECASE,
)
_EM005_HARDCODED_PASS_RE = re.compile(
    r"\b(?:EMAIL_HOST_PASSWORD|MAIL_PASSWORD|SMTP_PASSWORD|SMTP_PASS)\b"
    r"\s*[:=]\s*[\"'](?!\$\{|\s*$|changeme|replace_me|your_|example)([A-Za-z0-9_\-./+=!@#$%^&*]{8,})[\"']",
    re.IGNORECASE,
)

# EM-006: Disabled SMTP rate limits, VRFY enumeration, or spoofing allowed
_EM006_ABUSE_VRFY_RE = re.compile(
    r"(?:"
    r"\bsmtpd_client_(?:message|recipient)_rate_limit\s*=\s*0\b"
    r"|\bdisable_vrfy_command\s*=\s*no\b"
    r"|\bsmtpd_helo_required\s*=\s*no\b"
    r"|\bsmtpd_sender_restrictions\s*=\s*permit\s*$"
    r")",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    """Mask embedded SMTP credentials, passwords, and API keys in evidence snippets."""
    masked = text
    for pattern, replacement in _SECRET_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def _truncate_snippet(line: str, max_len: int = 180) -> str:
    cleaned = redact_secrets(line.strip())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


@dataclass(frozen=True)
class SmtpMailerFinding:
    """Single security finding from the SMTP & transactional mailer auditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "mitre_attack": self.mitre_attack,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class SmtpMailerAuditReport:
    """Aggregated report for RT-48 email server & transactional mailer audit."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list[SmtpMailerFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "RT-48 Email Server, SMTP Relay & Transactional Mailer Security Auditor",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines: list[str] = [
            "# RT-48 Email Server, SMTP Relay & Transactional Mailer Security Audit",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned} (Skipped: {self.files_skipped})",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, "
                f"MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No SMTP relay or transactional mailer security vulnerabilities detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Finding |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| {f.rule_id} | {f.severity} | {f.cwe} | {f.mitre_attack} | {loc} | {f.title} |"
            )

        lines.append("")
        lines.append("## Remediation Details")
        lines.append("")
        for f in self.findings:
            lines.append(f"### {f.rule_id}: {f.title} ({f.severity})")
            lines.append(f"- **Location:** `{f.file_path}:{f.line_number}`")
            lines.append(f"- **Evidence:** `{f.evidence}`")
            lines.append(f"- **Remediation:** {f.remediation}")
            lines.append("")
        return "\n".join(lines)


class SmtpMailerSecurityAuditor:
    """Static security auditor for email servers, SMTP relays, and transactional mailers."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        if path.name in SCANNABLE_FILENAMES:
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def _has_nearby_escape(self, lines: list[str], idx: int) -> bool:
        start = max(0, idx - 3)
        end = min(len(lines), idx + 2)
        return bool(_EM004_ESCAPE_GUARD_RE.search("\n".join(lines[start:end])))

    def scan_text(self, content: str, source_name: str = "<inline>") -> list[SmtpMailerFinding]:
        """Scan text content and return all matched SMTP/mailer findings."""
        findings: list[SmtpMailerFinding] = []
        lines = content.splitlines()
        seen: set[tuple[str, int]] = set()

        def add_finding(
            rule_id: str,
            title: str,
            severity: str,
            cwe: str,
            mitre_attack: str,
            line_idx: int,
            remediation: str,
        ) -> None:
            key = (rule_id, line_idx + 1)
            if key in seen:
                return
            seen.add(key)
            findings.append(
                SmtpMailerFinding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    cwe=cwe,
                    mitre_attack=mitre_attack,
                    file_path=source_name,
                    line_number=line_idx + 1,
                    evidence=_truncate_snippet(lines[line_idx]),
                    remediation=remediation,
                )
            )

        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", ";")):
                continue

            # EM-001: Open SMTP relay or unrestricted mynetworks
            if _EM001_OPEN_RELAY_RE.search(line):
                add_finding(
                    rule_id="EM-001",
                    title="Open SMTP Relay or Unrestricted Trusted Networks",
                    severity="CRITICAL",
                    cwe="CWE-284",
                    mitre_attack="T1566",
                    line_idx=idx,
                    remediation=(
                        "Restrict mynetworks to 127.0.0.0/8 [::1]/128 and enforce "
                        "smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, "
                        "reject_unauth_destination."
                    ),
                )

            # EM-002: Unencrypted SMTP/IMAP transport or disabled TLS verification
            if _EM002_WEAK_TLS_RE.search(line):
                add_finding(
                    rule_id="EM-002",
                    title="Unencrypted SMTP Transport or Disabled TLS Certificate Verification",
                    severity="HIGH",
                    cwe="CWE-319",
                    mitre_attack="T1040",
                    line_idx=idx,
                    remediation=(
                        "Enforce STARTTLS or implicit TLS (smtpd_tls_security_level = may/encrypt, "
                        "EMAIL_USE_TLS = True, rejectUnauthorized: true) and verify server certificates."
                    ),
                )

            # EM-003: SMTP / email header CRLF injection
            if _EM003_HEADER_INJECTION_RE.search(line):
                add_finding(
                    rule_id="EM-003",
                    title="Potential Email Header CRLF Injection",
                    severity="HIGH",
                    cwe="CWE-93",
                    mitre_attack="T1566.002",
                    line_idx=idx,
                    remediation=(
                        "Reject or strip CR/LF characters (\\r, \\n) from all user-supplied header "
                        "values (Subject, Reply-To, From, To, Cc, Bcc) and use modern EmailMessage APIs."
                    ),
                )

            # EM-004: Unescaped user input in HTML email body
            if _EM004_HTML_INJECTION_RE.search(line) and not self._has_nearby_escape(lines, idx):
                add_finding(
                    rule_id="EM-004",
                    title="Unescaped User Input Interpolated into HTML Email Body",
                    severity="MEDIUM",
                    cwe="CWE-79",
                    mitre_attack="T1566",
                    line_idx=idx,
                    remediation=(
                        "Escape all user-controlled values with html.escape() or render HTML emails "
                        "through an auto-escaping template engine (e.g., Jinja2 with autoescape=True)."
                    ),
                )

            # EM-005: Hardcoded SMTP credentials or embedded relay URL password
            if _EM005_SMTP_URL_CRED_RE.search(line) or _EM005_HARDCODED_PASS_RE.search(line):
                add_finding(
                    rule_id="EM-005",
                    title="Hardcoded SMTP / Mailer Credentials in Source or Config",
                    severity="CRITICAL",
                    cwe="CWE-798",
                    mitre_attack="T1552.001",
                    line_idx=idx,
                    remediation=(
                        "Load SMTP credentials exclusively from environment variables or a secrets "
                        "manager and rotate any exposed relay passwords or API keys immediately."
                    ),
                )

            # EM-006: Disabled SMTP rate limits, VRFY enumeration, or spoofing allowed
            if _EM006_ABUSE_VRFY_RE.search(line):
                add_finding(
                    rule_id="EM-006",
                    title="Disabled SMTP Rate Limiting, VRFY Enumeration, or Unchecked Sender",
                    severity="MEDIUM",
                    cwe="CWE-770",
                    mitre_attack="T1499",
                    line_idx=idx,
                    remediation=(
                        "Set disable_vrfy_command = yes, smtpd_helo_required = yes, enforce positive "
                        "smtpd_client_message_rate_limit caps, and validate sender/SASL login mappings."
                    ),
                )

        return findings

    def scan_file(self, file_path: str | Path) -> SmtpMailerAuditReport:
        """Scan a single file and return an SmtpMailerAuditReport."""
        path = Path(file_path)
        report = SmtpMailerAuditReport(target=str(path))
        if not path.is_file():
            report.files_skipped += 1
            return report

        try:
            size = path.stat().st_size
        except OSError:
            report.files_skipped += 1
            return report

        if size > self.max_file_bytes:
            report.files_skipped += 1
            return report

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            report.files_skipped += 1
            return report

        report.files_scanned = 1
        report.findings.extend(self.scan_text(content, source_name=str(path)))
        return report

    def scan_directory(self, directory: str | Path) -> SmtpMailerAuditReport:
        """Recursively scan a directory for SMTP relay & transactional mailer risks."""
        root = Path(directory)
        report = SmtpMailerAuditReport(target=str(root))
        if not root.exists():
            return report

        if root.is_file():
            return self.scan_file(root)

        for path in sorted(root.rglob("*")):
            if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
                continue
            if not path.is_file():
                continue
            if not self._is_scannable(path):
                continue

            try:
                size = path.stat().st_size
            except OSError:
                report.files_skipped += 1
                continue

            if size > self.max_file_bytes:
                report.files_skipped += 1
                continue

            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                report.files_skipped += 1
                continue

            report.files_scanned += 1
            rel_path = str(path.relative_to(root))
            report.findings.extend(self.scan_text(content, source_name=rel_path))

        return report


def run_smtp_mailer_audit(target: str | Path) -> SmtpMailerAuditReport:
    """Convenience entrypoint to audit a file or directory for RT-48 issues."""
    auditor = SmtpMailerSecurityAuditor()
    return auditor.scan_directory(target)
