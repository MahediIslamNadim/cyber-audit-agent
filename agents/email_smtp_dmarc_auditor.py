"""RT-86: Email Infrastructure, SMTP, SPF/DKIM/DMARC & Transactional Mail Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for Postfix/Exim/SMTP servers,
DNS mail-authentication records (SPF/DKIM/DMARC/MTA-STS), and transactional
email integrations (SendGrid, Mailgun, AWS SES, Postmark, Nodemailer, smtplib).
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
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".java",
        ".kt",
        ".rs",
        ".rb",
        ".php",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".cf",
        ".env",
        ".tf",
        ".hcl",
        ".zone",
        ".txt",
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
    r"(?i)(\b(?:smtp_?password|sendgrid_?api_?key|mailgun_?api_?key|"
    r"postmark_?server_?token|ses_?smtp_?password|mail_?password)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class EmailSecurityRule:
    """Declarative rule definition for SMTP, SPF/DKIM/DMARC & transactional mail auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class EmailSecurityFinding:
    """Single deduplicated email infrastructure security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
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


@dataclass
class EmailAuditReport:
    """Aggregated report returned by EmailSMTPDMARCAuditor."""

    target: str
    files_scanned: int
    findings: list[EmailSecurityFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "EmailSMTPDMARCAuditor",
            "rule_pack": "RT-86",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": dict(self.severity_counts),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Email Infrastructure, SMTP & SPF/DKIM/DMARC Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Findings:** {len(self.findings)} "
            f"(CRITICAL: {self.severity_counts['CRITICAL']}, "
            f"HIGH: {self.severity_counts['HIGH']}, "
            f"MEDIUM: {self.severity_counts['MEDIUM']}, "
            f"LOW: {self.severity_counts['LOW']})",
            "",
        ]
        if not self.findings:
            lines.append("No SMTP, SPF/DKIM/DMARC, or transactional email security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Summary |",
                "|---|---|---|---|---|---|",
            ]
        )
        for finding in self.findings:
            loc = f"`{finding.file_path}:{finding.line_number}`"
            lines.append(
                f"| `{finding.rule_id}` | **{finding.severity}** | {finding.cwe} | "
                f"{finding.mitre_attack} | {loc} | {finding.title} |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> dict[str, Any]:
        severity_to_level = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        rules_meta: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for finding in self.findings:
            if finding.rule_id not in rules_meta:
                rules_meta[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.title,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "help": {"text": finding.remediation},
                    "properties": {
                        "cwe": finding.cwe,
                        "mitre_attack": finding.mitre_attack,
                        "security-severity": str(SEVERITY_WEIGHTS.get(finding.severity, 5)),
                    },
                }
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": severity_to_level.get(finding.severity, "warning"),
                    "message": {"text": f"{finding.title}: {finding.evidence}"},
                    "fingerprints": {"primaryLocationLineHash": finding.fingerprint},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.file_path},
                                "region": {"startLine": finding.line_number},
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
                            "name": "cyber-audit-agent/EmailSMTPDMARCAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


DEFAULT_RULES: tuple[EmailSecurityRule, ...] = (
    EmailSecurityRule(
        rule_id="MAIL-001",
        title="Open SMTP Relay or Wildcard Trusted Network Configuration",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre_attack="T1566",
        description=(
            "Configuring `mynetworks = 0.0.0.0/0` or unrestricted relay rules turns the "
            "mail server into an open relay abused for phishing, spam, and IP blocklisting."
        ),
        remediation="Restrict `mynetworks` to `127.0.0.0/8 [::1]/128` and enforce `reject_unauth_destination`.",
        pattern=re.compile(
            r"(?i)(?:\bmynetworks\s*[:=]\s*[^\n]*0\.0\.0\.0/0\b|"
            r"\bsmtpd_relay_restrictions\s*=\s*permit\s*$|"
            r"\bopen_?relay\s*[:=]\s*true\b)"
        ),
    ),
    EmailSecurityRule(
        rule_id="MAIL-002",
        title="Cleartext SMTP Transport Without TLS Encryption",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "Disabling SMTP TLS (`smtpd_tls_security_level = none`, `MAIL_ENCRYPTION=none`, "
            "`ignoreTLS: true`) transmits SMTP credentials and email bodies in cleartext."
        ),
        remediation="Enforce TLS 1.3 (`smtpd_tls_security_level = encrypt`, `requireTLS: true`, port 465/587).",
        pattern=re.compile(
            r"(?i)(?:\bsmtpd?_tls_security_level\s*=\s*none\b|"
            r"\bMAIL_ENCRYPTION\s*[:=]\s*['\"]?(?:none|null|false)['\"]?\b|"
            r"\bignoreTLS\s*:\s*true\b|"
            r"\brequireTLS\s*:\s*false\b)"
        ),
    ),
    EmailSecurityRule(
        rule_id="MAIL-003",
        title="Disabled SMTP TLS Certificate Verification",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        description=(
            "Disabling TLS certificate validation on outbound SMTP connections enables "
            "active MITM interception of transactional emails and password reset links."
        ),
        remediation="Verify SMTP server certificates against trusted CAs (`smtp_tls_security_level = verify`).",
        pattern=re.compile(
            r"(?i)(?:\bsmtp_?verify_?tls\s*[:=]\s*false\b|"
            r"\bsmtp_?tls_?verify\s*[:=]\s*false\b|"
            r"\bmail_?verify_?ssl\s*[:=]\s*false\b)"
        ),
    ),
    EmailSecurityRule(
        rule_id="MAIL-004",
        title="Hardcoded SMTP or Transactional Email Provider Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "Hardcoded SMTP passwords or SendGrid/Mailgun/Postmark/SES API keys in source "
            "allow attackers to send domain-authenticated phishing emails on your behalf."
        ),
        remediation="Load mail provider credentials from a secret manager or environment variables and rotate leaked keys.",
        pattern=re.compile(
            r"(?i)\b(?:SMTP_PASSWORD|SENDGRID_API_KEY|MAILGUN_API_KEY|"
            r"POSTMARK_SERVER_TOKEN|SES_SMTP_PASSWORD|MAIL_PASSWORD)\s*[:=]\s*['\"]?[A-Za-z0-9_.:/-]{10,}['\"]?"
        ),
    ),
    EmailSecurityRule(
        rule_id="MAIL-005",
        title="Permissive SPF Record (+all or ?all) Allowing Unrestricted Spoofing",
        severity="CRITICAL",
        cwe="CWE-290",
        mitre_attack="T1566.001",
        description=(
            "An SPF TXT record ending in `+all` authorizes every IP on the internet to "
            "send mail for your domain; `?all` provides neutral pass-through with no spoofing defense."
        ),
        remediation="End SPF records with `-all` (hardfail) or `~all` paired with enforcing DMARC (`p=reject`).",
        pattern=re.compile(r"(?i)\bv=spf1\b[^\n]*[+?]\s*all\b"),
    ),
    EmailSecurityRule(
        rule_id="MAIL-006",
        title="Non-Enforcing DMARC Policy (p=none)",
        severity="HIGH",
        cwe="CWE-290",
        mitre_attack="T1566.001",
        description=(
            "A DMARC policy set to `p=none` only monitors spoofing attempts without "
            "quarantining or rejecting forged emails targeting customers or employees."
        ),
        remediation="Transition DMARC to `p=quarantine` and then `p=reject` with `sp=reject` and aggregate reporting (`rua=`).",
        pattern=re.compile(r"(?i)\bv=DMARC1\s*;[^\n]*\bp\s*=\s*none\b"),
    ),
    EmailSecurityRule(
        rule_id="MAIL-007",
        title="Weak DKIM Key Size (< 2048-bit) or Disabled DKIM Signing",
        severity="HIGH",
        cwe="CWE-326",
        mitre_attack="T1566",
        description=(
            "DKIM RSA keys smaller than 2048 bits (512/1024-bit) or disabled DKIM signing "
            "undermine cryptographic message authenticity and DMARC alignment."
        ),
        remediation="Enable DKIM signing with >= 2048-bit RSA or Ed25519 keys and rotate selectors periodically.",
        pattern=re.compile(
            r"(?i)(?:\bdkim_?key_?bits\s*[:=]\s*(?:512|1024)\b|"
            r"\bdkim_?enabled\s*[:=]\s*false\b|"
            r"\bsign_?dkim\s*[:=]\s*false\b)"
        ),
    ),
    EmailSecurityRule(
        rule_id="MAIL-008",
        title="SMTP Header Injection (CRLF) Risk from Unsanitized User Input",
        severity="HIGH",
        cwe="CWE-93",
        mitre_attack="T1566",
        description=(
            "Assigning untrusted request parameters directly to SMTP headers (`Subject`, "
            "`From`, `Reply-To`, `Cc`) without stripping CR/LF allows arbitrary header/BCC injection."
        ),
        remediation="Strip `\\r` and `\\n` from all email header values and use structured MIME builder APIs.",
        pattern=re.compile(
            r"(?i)(?:\bmsg\s*\[\s*['\"](?:Subject|From|To|Cc|Bcc|Reply-To)['\"]\s*\]\s*=\s*request\.|"
            r"\ballow_?crlf_?headers\s*[:=]\s*true\b)"
        ),
    ),
    EmailSecurityRule(
        rule_id="MAIL-009",
        title="SMTP VRFY / EXPN Account Enumeration Enabled",
        severity="MEDIUM",
        cwe="CWE-203",
        mitre_attack="T1589.002",
        description=(
            "Leaving SMTP `VRFY` or `EXPN` commands enabled allows unauthenticated remote "
            "attackers to enumerate valid internal email accounts and mailing lists."
        ),
        remediation="Set `disable_vrfy_command = yes` in Postfix and disable `EXPN`.",
        pattern=re.compile(
            r"(?i)(?:\bdisable_vrfy_command\s*=\s*no\b|"
            r"\ballow_?smtp_?vrfy\s*[:=]\s*true\b|"
            r"\ballow_?expn\s*[:=]\s*true\b)"
        ),
    ),
    EmailSecurityRule(
        rule_id="MAIL-010",
        title="Plaintext Password or Secret Transmitted via Email",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1552",
        description=(
            "Emailing plaintext user passwords or long-lived API secrets exposes credentials "
            "in mail queues, inbox history, and third-party mail provider logs."
        ),
        remediation="Send short-lived, single-use signed password-setup links instead of plaintext passwords.",
        pattern=re.compile(
            r"(?i)(?:\bemail_?plaintext_?password\s*[:=]\s*true\b|"
            r"\bsend_?password_?via_?email\s*[:=]\s*true\b|"
            r"\bsend_?mail\s*\([^)\n]*(?:password\s*=|raw_?password|plaintext_?password))"
        ),
    ),
    EmailSecurityRule(
        rule_id="MAIL-011",
        title="Unverified Inbound Email / Bounce Webhook Signatures",
        severity="HIGH",
        cwe="CWE-345",
        mitre_attack="T1565",
        description=(
            "Disabling cryptographic signature verification on Mailgun, SendGrid, or AWS SES "
            "SNS webhooks allows attackers to spoof inbound messages or suppress bounce alerts."
        ),
        remediation="Verify HMAC/ECDSA webhook signatures using provider signing keys before processing events.",
        pattern=re.compile(
            r"(?i)(?:\bverify_?mailgun_?signature\s*[:=]\s*false\b|"
            r"\bsendgrid_?verify_?webhook\s*[:=]\s*false\b|"
            r"\bses_?verify_?sns_?signature\s*[:=]\s*false\b)"
        ),
    ),
    EmailSecurityRule(
        rule_id="MAIL-012",
        title="Disabled or Non-Enforcing MTA-STS Transport Policy",
        severity="MEDIUM",
        cwe="CWE-757",
        mitre_attack="T1557",
        description=(
            "Disabling MTA-STS or leaving `mta_sts_mode: none` allows active STARTTLS "
            "stripping downgrade attacks against inbound domain mail."
        ),
        remediation="Publish a valid MTA-STS policy with `mode: enforce` and enable TLS-RPT (`_smtp._tls`).",
        pattern=re.compile(
            r"(?i)(?:\bmta_?sts_?enabled\s*[:=]\s*false\b|"
            r"\bmta_?sts_?mode\s*[:=]\s*['\"]?none['\"]?\b|"
            r"^\s*mode\s*:\s*none\s*$)"
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    redacted = line.strip()
    redacted = _CRED_REDACT_RE.sub(r"\1'[REDACTED]'", redacted)
    if len(redacted) > 160:
        return redacted[:157] + "..."
    return redacted


def _is_comment_line(line: str, ext: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".rs", ".php"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    if ext in {".py", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".cf", ".rb", ".tf", ".hcl", ".env", ".zone"}:
        return stripped.startswith("#") or stripped.startswith(";") or stripped.startswith("//")
    return False


def _score_and_grade(findings: Iterable[EmailSecurityFinding]) -> tuple[int, str, dict[str, int]]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    raw_score = 0
    for f in findings:
        sev = f.severity.upper()
        if sev in counts:
            counts[sev] += 1
        raw_score += SEVERITY_WEIGHTS.get(sev, 5)
    score = min(100, raw_score)
    if score == 0:
        grade = "A"
    elif score <= 20:
        grade = "B"
    elif score <= 45:
        grade = "C"
    elif score <= 70:
        grade = "D"
    else:
        grade = "F"
    return score, grade, counts


class EmailSMTPDMARCAuditor:
    """Static Red Team auditor for SMTP servers, SPF/DKIM/DMARC, and transactional email."""

    def __init__(self, rules: Iterable[EmailSecurityRule] = DEFAULT_RULES) -> None:
        self.rules: tuple[EmailSecurityRule, ...] = tuple(rules)

    def audit_file(self, file_path: str | Path, root: Path | None = None) -> list[EmailSecurityFinding]:
        path = Path(file_path)
        if not path.is_file():
            return []
        ext = path.suffix.lower()
        rel_path = str(path.relative_to(root)) if root else path.name
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        findings: list[EmailSecurityFinding] = []
        seen_fingerprints: set[str] = set()
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            if _is_comment_line(raw_line, ext):
                continue
            for rule in self.rules:
                if rule.pattern.search(raw_line):
                    finding = EmailSecurityFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre_attack=rule.mitre_attack,
                        file_path=rel_path,
                        line_number=line_no,
                        evidence=_redact_evidence(raw_line),
                        description=rule.description,
                        remediation=rule.remediation,
                    )
                    if finding.fingerprint not in seen_fingerprints:
                        seen_fingerprints.add(finding.fingerprint)
                        findings.append(finding)
        return findings

    def audit_path(self, target: str | Path) -> EmailAuditReport:
        target_path = Path(target)
        findings: list[EmailSecurityFinding] = []
        files_scanned = 0

        if target_path.is_file():
            files_scanned = 1
            findings.extend(self.audit_file(target_path))
        elif target_path.is_dir():
            for dirpath, dirnames, filenames in os.walk(target_path):
                dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
                for filename in sorted(filenames):
                    file_path = Path(dirpath) / filename
                    if file_path.suffix.lower() in SUPPORTED_EXTENSIONS:
                        files_scanned += 1
                        findings.extend(self.audit_file(file_path, root=target_path))

        score, grade, counts = _score_and_grade(findings)
        return EmailAuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=findings,
            risk_score=score,
            grade=grade,
            severity_counts=counts,
        )
