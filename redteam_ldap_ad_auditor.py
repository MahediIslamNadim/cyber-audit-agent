"""RT-54: LDAP, Active Directory, Kerberos & SMB Directory Security Auditor.

Pure-stdlib static security auditor for LDAP/LDAPS, SSSD, OpenLDAP, Kerberos
(krb5.conf), Samba/SMB (smb.conf), and application LDAP filter queries.
Designed for Docker-free Ubuntu VPS deployment.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 1_048_576  # 1 MB bounded read

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "venv",
        ".venv",
        "env",
        "dist",
        "build",
        "coverage",
    }
)

SCANNABLE_EXTENSIONS = frozenset(
    {
        ".conf",
        ".cfg",
        ".ini",
        ".ldif",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".env",
        ".py",
        ".js",
        ".mjs",
        ".ts",
        ".php",
        ".java",
        ".cs",
        ".sh",
    }
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

_REDACT_PATTERNS = (
    re.compile(
        r"""(["']?(?:bindpw|ldap_?bind_?password|ad_?password|ldap_?default_?authtok|rootpw)["']?\s*[:=\s]\s*["']?)([^"'\s,;}\n\r]{4,})(["']?)""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""(simple_bind_s\s*\((?:["'][^"']+["']|[^,]+),\s*["'])([^"']{3,})(["'])""",
        re.IGNORECASE,
    ),
)


def _redact_snippet(line: str) -> str:
    """Mask LDAP bind passwords and AD service secrets in evidence snippets."""
    redacted = _REDACT_PATTERNS[0].sub(r"\1[REDACTED]\3", line)
    redacted = _REDACT_PATTERNS[1].sub(r"\1[REDACTED]\3", redacted)
    return redacted.strip()[:240]


@dataclass(frozen=True)
class AuditRule:
    """Definition of an LDAP / AD / Kerberos / SMB static audit rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class LdapAdFinding:
    """Single finding produced by the LDAP/AD/Kerberos auditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    snippet: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class LdapAdAuditReport:
    """Aggregated report for an LDAP, Active Directory, Kerberos & SMB audit."""

    target: str
    files_scanned: int
    findings: list[LdapAdFinding] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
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
            "auditor": "RT-54 LDAP, Active Directory, Kerberos & SMB Security Auditor",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "skipped_files": self.skipped_files,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# RT-54 LDAP, Active Directory, Kerberos & SMB Security Audit",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Breakdown:** Critical: {counts['critical']} | "
                f"High: {counts['high']} | Medium: {counts['medium']} | Low: {counts['low']}"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No LDAP, Active Directory, Kerberos, or SMB security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "## Findings",
                "",
                "| Rule | Severity | CWE | File:Line | Issue |",
                "|------|----------|-----|-----------|-------|",
            ]
        )
        for f in self.findings:
            lines.append(
                f"| `{f.rule_id}` | **{f.severity.upper()}** | {f.cwe} | "
                f"`{f.file_path}:{f.line_number}` | {f.title} |"
            )
        lines.append("")
        lines.append("## Remediation Summary")
        lines.append("")
        seen_rules: set[str] = set()
        for f in self.findings:
            if f.rule_id not in seen_rules:
                seen_rules.add(f.rule_id)
                lines.append(f"- **{f.rule_id} ({f.title}):** {f.remediation}")
        return "\n".join(lines)


RULES: tuple[AuditRule, ...] = (
    AuditRule(
        rule_id="LDAP-001",
        title="Hardcoded LDAP Bind Password or AD Service Account Secret",
        severity="critical",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "An LDAP bind password (bindpw / LDAP_BIND_PASSWORD / ldap_default_authtok) or "
            "Active Directory service password is hardcoded in source or configuration files."
        ),
        remediation=(
            "Load LDAP bind credentials from a secret manager or keytab with GSSAPI/Kerberos "
            "and rotate any committed directory passwords."
        ),
        pattern=re.compile(
            r"""(?:^\s*(?:bindpw|rootpw|ldap_default_authtok)\s*[:=\s]\s*(?!\$\{)(?!\{SSHA\})[^\s#]{5,}"""
            r"""|["']?(?:ldap_?bind_?password|ad_?password|ldap_?password)["']?\s*[:=]\s*["'](?!\$\{)[^"']{5,}["']"""
            r"""|\bsimple_bind_s\s*\((?:["'][^"']+["']|[^,\n]+),\s*["'][^"']{4,}["']\s*\))""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="LDAP-002",
        title="Potential LDAP Filter Injection via Unescaped String Formatting",
        severity="critical",
        cwe="CWE-90",
        mitre_attack="T1190",
        description=(
            "An LDAP search filter dynamically interpolates variables (f-string, format, %, or "
            "string concatenation) without escaping RFC 4515 filter metacharacters."
        ),
        remediation=(
            "Escape all user-supplied values using ldap.filter.escape_filter_chars() or "
            "ldap3.utils.conv.escape_filter_chars() before building LDAP filters."
        ),
        pattern=re.compile(
            r"""(?:f["'][^"']*\((?:uid|cn|sAMAccountName|mail|memberOf)=\s*\{[^}]+\}"""
            r"""|["']\((?:uid|cn|sAMAccountName|mail)=\s*(?:%s|\{\})\)?["']\s*(?:%|\.format\s*\()"""
            r"""|["']\((?:uid|cn|sAMAccountName|mail)=["']\s*\+)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="LDAP-003",
        title="Cleartext LDAP, Disabled SMB Signing, or Anonymous Bind",
        severity="critical",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "Directory connection uses cleartext ldap:// (non-localhost), disables StartTLS or "
            "SMB packet signing (enabling NTLM relay), or permits anonymous LDAP binds."
        ),
        remediation=(
            "Enforce ldaps:// (port 636) or StartTLS, require SMB signing (server signing = mandatory), "
            "and disable anonymous LDAP binds."
        ),
        pattern=re.compile(
            r"""(?:\bldap://(?!127\.0\.0\.1|localhost)[^\s"']+"""
            r"""|^\s*ldap_id_use_start_tls\s*=\s*false\b"""
            r"""|^\s*(?:server|client)\s+signing\s*=\s*(?:disabled|no|off)\b"""
            r"""|^\s*allow\s+bind_anon_dn\b"""
            r"""|["']?anonymous_?bind["']?\s*[:=]\s*true\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="LDAP-004",
        title="Disabled LDAP TLS Certificate Verification",
        severity="high",
        cwe="CWE-295",
        mitre_attack="T1557",
        description=(
            "LDAP/SSSD client disables TLS server certificate validation (TLS_REQCERT never/allow "
            "or OPT_X_TLS_NEVER), exposing directory credentials to MITM interception."
        ),
        remediation=(
            "Set TLS_REQCERT demand / ldap_tls_reqcert = demand (or hard) and configure a "
            "trusted internal CA bundle."
        ),
        pattern=re.compile(
            r"""(?:^\s*(?:TLS_REQCERT|ldap_tls_reqcert)\s*[:=\s]\s*(?:never|allow)\b"""
            r"""|\bOPT_X_TLS_NEVER\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="LDAP-005",
        title="Weak Kerberos Encryption (RC4/DES) or Legacy SMBv1 Protocol",
        severity="high",
        cwe="CWE-327",
        mitre_attack="T1558.003",
        description=(
            "Kerberos enables weak/legacy ciphers (RC4-HMAC/DES/allow_weak_crypto=true) increasing "
            "Kerberoasting risk, or Samba enables legacy SMBv1/LANMAN protocols."
        ),
        remediation=(
            "Restrict Kerberos enctypes to aes256-cts-hmac-sha1-96 / aes128-cts-hmac-sha1-96, "
            "set allow_weak_crypto = false, and enforce server min protocol = SMB3."
        ),
        pattern=re.compile(
            r"""(?:^\s*allow_weak_crypto\s*=\s*true\b"""
            r"""|\b(?:arcfour-hmac|rc4-hmac|des-cbc-crc|des-cbc-md5)\b"""
            r"""|^\s*(?:server\s+|client\s+)?min\s+protocol\s*=\s*(?:NT1|LANMAN1|LANMAN2|CORE|SMB1)\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="LDAP-006",
        title="Unauthenticated SMB Guest Access Enabled",
        severity="medium",
        cwe="CWE-284",
        mitre_attack="T1087.002",
        description=(
            "Samba/SMB share allows unauthenticated guest access (guest ok = yes, public = yes, "
            "or map to guest = Bad User), exposing internal shares to anonymous enumeration."
        ),
        remediation=(
            "Set guest ok = no, public = no, map to guest = Never, and restrict share access "
            "to authenticated AD/LDAP groups."
        ),
        pattern=re.compile(
            r"""(?:^\s*(?:guest\s+ok|public|usershare\s+allow\s+guests)\s*=\s*yes\b"""
            r"""|^\s*map\s+to\s+guest\s*=\s*Bad\s+(?:User|Password)\b)""",
            re.IGNORECASE,
        ),
    ),
)


class LdapAdAuditor:
    """Static security auditor for LDAP, Active Directory, Kerberos & SMB."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        name = path.name.lower()
        if name in {"ldap.conf", "slapd.conf", "sssd.conf", "krb5.conf", "smb.conf", ".env"}:
            return True
        if name.startswith(".env."):
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def scan_text(self, text: str, file_path: str = "<memory>") -> list[LdapAdFinding]:
        """Scan in-memory configuration or source text against all LDAP/AD rules."""
        findings: list[LdapAdFinding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";", "//", "/*", "*")):
                continue
            for rule in RULES:
                if rule.pattern.search(line):
                    if rule.rule_id == "LDAP-002" and "escape_filter_chars" in line:
                        continue
                    findings.append(
                        LdapAdFinding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            cwe=rule.cwe,
                            mitre_attack=rule.mitre_attack,
                            file_path=file_path,
                            line_number=line_number,
                            snippet=_redact_snippet(line),
                            description=rule.description,
                            remediation=rule.remediation,
                        )
                    )
        return findings

    def scan_file(self, file_path: str | Path) -> tuple[list[LdapAdFinding], bool]:
        """Scan a single file safely within the byte limit. Returns (findings, skipped)."""
        path = Path(file_path)
        try:
            if path.stat().st_size > self.max_file_bytes:
                return [], True
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return [], True
        return self.scan_text(content, str(path)), False

    def scan_directory(self, directory: str | Path) -> LdapAdAuditReport:
        """Recursively scan a project or directory service configuration tree."""
        root = Path(directory)
        report = LdapAdAuditReport(target=str(root), files_scanned=0)

        if root.is_file():
            findings, skipped = self.scan_file(root)
            if skipped:
                report.skipped_files.append(str(root))
            else:
                report.files_scanned = 1
                report.findings.extend(findings)
            return report

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if not self._is_scannable(fpath):
                    continue
                findings, skipped = self.scan_file(fpath)
                if skipped:
                    report.skipped_files.append(str(fpath))
                else:
                    report.files_scanned += 1
                    report.findings.extend(findings)
        return report


def run_ldap_ad_audit(target: str | Path) -> LdapAdAuditReport:
    """Convenience entrypoint to run the RT-54 LDAP, AD, Kerberos & SMB audit."""
    auditor = LdapAdAuditor()
    return auditor.scan_directory(target)
