"""RT-70: LDAP, Active Directory, Kerberos & Enterprise Directory Services Security Auditor.

Deterministic static Red Team auditor for OpenLDAP (slapd.conf, ldap.conf, LDIF),
Kerberos (krb5.conf), SSSD (sssd.conf), Samba AD (smb.conf), Active Directory
policy/GPO exports, and application LDAP client code. Detects LDAP filter
injection, anonymous bind / SMB null sessions, unconstrained Kerberos delegation,
hardcoded bind DN passwords, weak RC4/DES Kerberos enctypes (Kerberoasting),
disabled pre-authentication (AS-REP Roasting), cleartext LDAP / SMBv1 / disabled
SMB signing, disabled LDAPS certificate verification, overly permissive directory
ACLs, weak domain password/lockout policies, excessive Kerberos ticket lifetimes,
and disabled directory audit logging.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Tuple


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
    "target",
    ".tox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:rootpw|ldap_default_authtok|bind_pw|LDAP_BIND_PASSWORD|bind_password)\s*(?:[:=]\s*|\s+)["\']?)([^\s"\';,#]{4,})(["\']?)',
    re.IGNORECASE,
)


@dataclass
class DirectoryRule:
    """Metadata for a single LDAP / AD / Kerberos security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class DirectoryFinding:
    """A single deduplicated directory / Kerberos security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    file_path: str
    line_number: int
    evidence: str
    remediation: str
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file_path}|{self.line_number}|{self.evidence}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class DirectoryAuditReport:
    """Aggregated LDAP, Active Directory & Kerberos security audit report."""

    target: str
    scanned_files: int
    findings: List[DirectoryFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    summary_by_severity: Dict[str, int] = field(default_factory=dict)
    summary_by_category: Dict[str, int] = field(default_factory=dict)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "scanned_files": self.scanned_files,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "summary_by_severity": dict(self.summary_by_severity),
            "summary_by_category": dict(self.summary_by_category),
            "generated_at": self.generated_at,
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# LDAP, Active Directory & Kerberos Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No directory services or Kerberos security issues detected.")
            return "\n".join(lines)

        lines.append("## Findings by Severity")
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            count = self.summary_by_severity.get(sev, 0)
            if count:
                lines.append(f"- **{sev}:** {count}")
        lines.append("")
        lines.append("## Detailed Findings")
        for finding in self.findings:
            lines.extend(
                [
                    f"### [{finding.severity}] {finding.rule_id}: {finding.title}",
                    f"- **Location:** `{finding.file_path}:{finding.line_number}`",
                    f"- **CWE / MITRE ATT&CK:** {finding.cwe} / {finding.mitre_attack}",
                    f"- **Category:** {finding.category}",
                    f"- **Evidence:** `{finding.evidence}`",
                    f"- **Remediation:** {finding.remediation}",
                    "",
                ]
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rules_meta: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for finding in self.findings:
            if finding.rule_id not in rules_meta:
                rule_obj = RULES.get(finding.rule_id)
                rules_meta[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.title,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {
                        "text": rule_obj.description if rule_obj else finding.title
                    },
                    "help": {"text": finding.remediation},
                    "properties": {
                        "cwe": finding.cwe,
                        "mitre_attack": finding.mitre_attack,
                        "category": finding.category,
                        "severity": finding.severity,
                    },
                }

            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": SARIF_LEVELS.get(finding.severity, "warning"),
                    "message": {
                        "text": f"{finding.title}: {finding.evidence} — {finding.remediation}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.file_path},
                                "region": {"startLine": max(1, finding.line_number)},
                            }
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/directory-kerberos-auditor",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/MahediIslamNadim/cyber-audit-agent",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, DirectoryRule] = {
    "AD-001": DirectoryRule(
        rule_id="AD-001",
        title="Unsanitized LDAP Filter Injection",
        severity="CRITICAL",
        cwe="CWE-90",
        mitre_attack="T1190",
        category="Injection & Input Validation",
        description=(
            "Interpolating or concatenating untrusted user input directly into LDAP "
            "search filters (`(uid=...)`, `(sAMAccountName=...)`, `(cn=...)`) allows "
            "attackers to bypass authentication or dump directory attributes."
        ),
        remediation=(
            "Escape all filter inputs with `ldap3.utils.conv.escape_filter_chars` or "
            "`ldap.filter.escape_filter_chars` (RFC 4515) before constructing filters."
        ),
    ),
    "AD-002": DirectoryRule(
        rule_id="AD-002",
        title="Anonymous LDAP Bind or SMB Null Session Enabled",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1087.002",
        category="Authentication & Enumeration",
        description=(
            "Allowing anonymous LDAP binds (`bind_anon_dn`, `anonymous_bind=True`) or "
            "SMB null sessions (`restrict anonymous = 0`, `map to guest = Bad User`) "
            "lets unauthenticated attackers enumerate domain users, groups, and shares."
        ),
        remediation=(
            "Require authenticated binds (`disallow bind_anon`), set `restrict anonymous = 2`, "
            "and disable guest mapping (`map to guest = Never`)."
        ),
    ),
    "AD-003": DirectoryRule(
        rule_id="AD-003",
        title="Unconstrained Kerberos Delegation Enabled",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre_attack="T1558",
        category="Kerberos Delegation",
        description=(
            "Enabling unconstrained Kerberos delegation (`TRUSTED_FOR_DELEGATION`, "
            "`TrustedForDelegation: true`, or `allow_unconstrained_delegation: true`) "
            "caches inbound TGTs in memory and enables full domain compromise via coercion."
        ),
        remediation=(
            "Disable unconstrained delegation on all non-DC hosts and migrate to "
            "Resource-Based Constrained Delegation (RBCD) or strict Constrained Delegation."
        ),
    ),
    "AD-004": DirectoryRule(
        rule_id="AD-004",
        title="Hardcoded Plaintext LDAP Bind Password or Directory Root Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Storing plaintext `rootpw`, `ldap_default_authtok`, or `LDAP_BIND_PASSWORD` "
            "credentials in configuration files or code grants attackers privileged "
            "directory read/write access."
        ),
        remediation=(
            "Hash `rootpw` with `{ARGON2}` or `{SSHA}`, use Kerberos keytabs for SSSD "
            "machine auth, and load bind passwords from environment variables or a vault."
        ),
    ),
    "AD-005": DirectoryRule(
        rule_id="AD-005",
        title="Weak Kerberos Encryption Types (RC4/DES) Permitted",
        severity="CRITICAL",
        cwe="CWE-327",
        mitre_attack="T1558.003",
        category="Kerberos Cryptography",
        description=(
            "Permitting `rc4-hmac`, `arcfour-hmac`, or `des-cbc-*` in `krb5.conf` "
            "exposes service tickets to fast offline Kerberoasting and legacy cipher attacks."
        ),
        remediation=(
            "Restrict `default_tgs_enctypes`, `default_tkt_enctypes`, and "
            "`permitted_enctypes` strictly to `aes256-cts-hmac-sha1-96` and "
            "`aes256-cts-hmac-sha384-192`."
        ),
    ),
    "AD-006": DirectoryRule(
        rule_id="AD-006",
        title="Kerberos Pre-Authentication Disabled (AS-REP Roasting)",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre_attack="T1558.004",
        category="Kerberos Authentication",
        description=(
            "Disabling Kerberos pre-authentication (`DONT_REQ_PREAUTH`, "
            "`does_not_require_preauth: true`, `require_preauth = false`) allows "
            "unauthenticated attackers to request encrypted AS-REP blobs and crack "
            "account passwords offline."
        ),
        remediation=(
            "Require Kerberos pre-authentication on all user and service principals."
        ),
    ),
    "AD-007": DirectoryRule(
        rule_id="AD-007",
        title="Cleartext LDAP, SMBv1, or Disabled SMB Signing",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description=(
            "Using plaintext `ldap://` (without StartTLS), enabling SMBv1 (`NT1`/`CORE`), "
            "or disabling SMB signing (`server signing = disabled`) enables credential "
            "sniffing and NTLM/SMB relay attacks."
        ),
        remediation=(
            "Enforce LDAPS (`ldaps://`) or mandatory StartTLS, set `server min protocol = SMB3`, "
            "and require `server signing = mandatory`."
        ),
    ),
    "AD-008": DirectoryRule(
        rule_id="AD-008",
        title="Disabled LDAPS / SSSD TLS Certificate Verification",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="Transport Security",
        description=(
            "Setting `TLS_REQCERT never` / `allow` or `ldap_tls_reqcert = never` "
            "disables server certificate validation and allows MitM attacks against "
            "directory authentication."
        ),
        remediation=(
            "Set `TLS_REQCERT demand` and `ldap_tls_reqcert = demand` with an explicit "
            "`TLS_CACERT` / `ldap_tls_cacert` trust bundle."
        ),
    ),
    "AD-009": DirectoryRule(
        rule_id="AD-009",
        title="Overly Permissive Directory ACL Granting Broad Write/Manage Access",
        severity="HIGH",
        cwe="CWE-269",
        mitre_attack="T1484.001",
        category="Directory Access Control",
        description=(
            "OpenLDAP `olcAccess` / `access to` rules granting `by * write`, `by * manage`, "
            "or `by anonymous write` let unprivileged or anonymous users modify directory "
            "entries, groups, or password hashes."
        ),
        remediation=(
            "Restrict write/manage permissions to dedicated admin DNs and default-deny "
            "anonymous access (`by * none`)."
        ),
    ),
    "AD-010": DirectoryRule(
        rule_id="AD-010",
        title="Weak Domain Password Policy or Disabled Account Lockout",
        severity="HIGH",
        cwe="CWE-521",
        mitre_attack="T1110",
        category="Password & Lockout Policy",
        description=(
            "Setting minimum password length below 12, disabling complexity, or setting "
            "`lockoutThreshold: 0` exposes domain accounts to password spraying and "
            "brute-force attacks."
        ),
        remediation=(
            "Enforce minimum password length >= 14, complexity/breached-password checks, "
            "and a smart lockout threshold (e.g., 5–10 invalid attempts)."
        ),
    ),
    "AD-011": DirectoryRule(
        rule_id="AD-011",
        title="Excessive Kerberos Ticket or Renewal Lifetime",
        severity="MEDIUM",
        cwe="CWE-613",
        mitre_attack="T1558",
        category="Session & Ticket Hygiene",
        description=(
            "Configuring multi-day `ticket_lifetime` (>= 2d) or multi-week `renew_lifetime` "
            "(>= 14d) widens the blast window for stolen TGTs and Golden/Silver tickets."
        ),
        remediation=(
            "Keep `ticket_lifetime` at `8h`–`10h` and `renew_lifetime` at `<= 7d`."
        ),
    ),
    "AD-012": DirectoryRule(
        rule_id="AD-012",
        title="Directory Services Audit Logging Disabled",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.001",
        category="Auditability & Forensics",
        description=(
            "Disabling OpenLDAP/Samba/AD audit logging (`loglevel 0`, `log level = 0`, "
            "`audit_logging: false`) blinds defenders to LDAP reconnaissance, password "
            "spraying, and DCSync/ACL abuse."
        ),
        remediation=(
            "Enable structured directory audit logging (`loglevel stats`, `log level = 2`, "
            "`audit_logging: true`) and ship events to a centralized SIEM."
        ),
    ),
}


DIR_FILE_KEYWORDS = (
    "krb5",
    "slapd",
    "ldap",
    "sssd",
    "smb",
    "samba",
    "kerberos",
    "active_directory",
    "activedirectory",
    "ad_policy",
    "domain_policy",
    "directory",
    "freeipa",
)

DIR_EXTENSIONS = {".conf", ".cfg", ".ini", ".ldif", ".yml", ".yaml", ".json", ".py", ".js", ".ts"}

CONTENT_MARKERS = re.compile(
    r"(?i)(?:permitted_enctypes|default_tgs_enctypes|olcAccess|rootpw|TLS_REQCERT|"
    r"ldap_tls_reqcert|ldap_default_authtok|sAMAccountName|TRUSTED_FOR_DELEGATION|"
    r"DONT_REQ_PREAUTH|restrict anonymous|server min protocol|ldap3|python-ldap|"
    r"search_s\(|ldap://|ldaps://|ticket_lifetime)"
)

PLACEHOLDER_VALUES = re.compile(
    r"(?i)^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|env\(|<[^>]+>|YOUR_|REPLACE_|EXAMPLE|REDACTED|\*{3,}|\{(?:SSHA|SHA256|SHA512|ARGON2|CRYPT)\})"
)


# Compiled rule regexes
_RE_AD_001 = re.compile(
    r"(?i)(?:f[\"'][^\"']*\((?:uid|cn|sAMAccountName|mail|userPrincipalName)\s*=\s*\{[^}]+\}[^\"']*[\"']|"
    r"[\"'][^\"']*\((?:uid|cn|sAMAccountName|mail)\s*=\s*[\"']\s*\+\s*[A-Za-z_]|"
    r"\((?:uid|cn|sAMAccountName|mail)\s*=\s*%s\)|"
    r"\((?:uid|cn|sAMAccountName|mail)\s*=\s*\{\}\)\.format\()"
)

_RE_AD_002 = re.compile(
    r"(?i)(?:\ballow\s+bind_anon(?:_dn|_cred)?\b|"
    r"\brestrict\s+anonymous\s*=\s*0\b|"
    r"\bmap\s+to\s+guest\s*=\s*Bad\s+(?:User|Password)\b|"
    r"\banonymous_bind\s*[:=]\s*[\"']?true[\"']?)"
)

_RE_AD_003 = re.compile(
    r"(?i)(?:\bTRUSTED_FOR_DELEGATION\b|"
    r"\b(?:TrustedForDelegation|allow_unconstrained_delegation)\s*[:=]\s*[\"']?true[\"']?)"
)

_RE_AD_004 = re.compile(
    r"(?i)(?:rootpw|ldap_default_authtok|bind_pw|LDAP_BIND_PASSWORD|bind_password)\s*(?:[:=]\s*|\s+)[\"']?([^\s\"';,#]+)[\"']?"
)

_RE_AD_005 = re.compile(
    r"(?i)(?:permitted_enctypes|default_tgs_enctypes|default_tkt_enctypes|supported_enctypes)\s*[:=]\s*[^\n]*(?:rc4-hmac|arcfour-hmac|des-cbc-crc|des-cbc-md5)"
)

_RE_AD_006 = re.compile(
    r"(?i)(?:\bDONT_REQ_PREAUTH\b|"
    r"\bdoes_not_require_preauth\s*[:=]\s*[\"']?true[\"']?|"
    r"\brequire_preauth\s*[:=]\s*[\"']?false[\"']?)"
)

_RE_AD_007 = re.compile(
    r"(?i)(?:ldap://(?!(?:localhost|127\.0\.0\.1|\[::1\]))[^\s\"']+|"
    r"\b(?:client|server)\s+min\s+protocol\s*=\s*(?:NT1|CORE|LANMAN\d?)\b|"
    r"\bserver\s+signing\s*=\s*(?:disabled|off)\b|"
    r"\bldap_id_use_start_tls\s*=\s*false\b)"
)

_RE_AD_008 = re.compile(
    r"(?i)(?:\bTLS_REQCERT\s+(?:never|allow)\b|"
    r"\bldap_tls_reqcert\s*=\s*(?:never|allow)\b)"
)

_RE_AD_009 = re.compile(
    r"(?i)\bby\s+(?:\*|anonymous)\s+(?:write|manage)\b"
)

_RE_AD_010 = re.compile(
    r"(?i)(?:\b(?:min_pwd_length|minPasswordLength|password_min_length)\s*[:=]\s*(?:[0-9]|1[01])\b|"
    r"\b(?:pwdComplexity|password_complexity)\s*[:=]\s*[\"']?false[\"']?|"
    r"\blockoutThreshold\s*[:=]\s*0\b)"
)

_RE_AD_011 = re.compile(
    r"(?i)(?:\bticket_lifetime\s*=\s*(?:[2-9]\d*d|[1-9]\d+d|\d{3,}h)\b|"
    r"\brenew_lifetime\s*=\s*(?:1[4-9]d|[2-9]\d+d|\d{3,}d)\b)"
)

_RE_AD_012 = re.compile(
    r"(?i)(?:^\s*loglevel\s+(?:0|none)\b|"
    r"\blog\s+level\s*=\s*0\b|"
    r"\baudit_logging\s*[:=]\s*[\"']?false[\"']?)"
)


def _redact_evidence(snippet: str) -> str:
    cleaned = snippet.strip()
    if len(cleaned) > 180:
        cleaned = cleaned[:177] + "..."

    def _mask(match: re.Match[str]) -> str:
        prefix, secret, suffix = match.group(1), match.group(2), match.group(3)
        if PLACEHOLDER_VALUES.match(secret):
            return match.group(0)
        return f"{prefix}[REDACTED]{suffix}"

    return SECRET_REDACT_REGEX.sub(_mask, cleaned)


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("#", ";", "//"))


def _compute_risk_and_grade(findings: List[DirectoryFinding]) -> Tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in findings))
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
    return score, grade


class DirectoryKerberosAuditor:
    """Static security auditor for LDAP, Active Directory, Samba AD & Kerberos."""

    def is_candidate_file(self, path: Path) -> bool:
        name_lower = path.name.lower()
        if any(kw in name_lower for kw in DIR_FILE_KEYWORDS):
            return True
        if path.suffix.lower() in DIR_EXTENSIONS:
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    return False
                head = path.read_text(encoding="utf-8", errors="ignore")[:8192]
                return bool(CONTENT_MARKERS.search(head))
            except OSError:
                return False
        return False

    def audit_content(self, content: str, file_path: str) -> List[DirectoryFinding]:
        findings: List[DirectoryFinding] = []
        seen: set[str] = set()
        lines = content.splitlines()

        def add_finding(rule_id: str, line_no: int, raw_line: str) -> None:
            rule = RULES[rule_id]
            evidence = _redact_evidence(raw_line)
            finding = DirectoryFinding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                cwe=rule.cwe,
                mitre_attack=rule.mitre_attack,
                category=rule.category,
                file_path=file_path,
                line_number=line_no,
                evidence=evidence,
                remediation=rule.remediation,
            )
            if finding.fingerprint not in seen:
                seen.add(finding.fingerprint)
                findings.append(finding)

        for idx, line in enumerate(lines, start=1):
            if not line.strip() or _is_comment_line(line):
                continue

            if _RE_AD_001.search(line):
                add_finding("AD-001", idx, line)

            if _RE_AD_002.search(line):
                add_finding("AD-002", idx, line)

            if _RE_AD_003.search(line):
                add_finding("AD-003", idx, line)

            m_pw = _RE_AD_004.search(line)
            if m_pw:
                val = m_pw.group(1).strip()
                if len(val) >= 6 and not PLACEHOLDER_VALUES.match(val):
                    add_finding("AD-004", idx, line)

            if _RE_AD_005.search(line):
                add_finding("AD-005", idx, line)

            if _RE_AD_006.search(line):
                add_finding("AD-006", idx, line)

            if _RE_AD_007.search(line):
                add_finding("AD-007", idx, line)

            if _RE_AD_008.search(line):
                add_finding("AD-008", idx, line)

            if _RE_AD_009.search(line):
                add_finding("AD-009", idx, line)

            if _RE_AD_010.search(line):
                add_finding("AD-010", idx, line)

            if _RE_AD_011.search(line):
                add_finding("AD-011", idx, line)

            if _RE_AD_012.search(line):
                add_finding("AD-012", idx, line)

        return findings

    def audit_file(self, path: Path, base_dir: Path | None = None) -> List[DirectoryFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> DirectoryAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[DirectoryFinding] = []
        seen_fingerprints: set[str] = set()
        scanned_files = 0

        if root.is_file():
            scanned_files = 1
            for finding in self.audit_file(root, root.parent):
                if finding.fingerprint not in seen_fingerprints:
                    seen_fingerprints.add(finding.fingerprint)
                    all_findings.append(finding)
        else:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if not self.is_candidate_file(fpath):
                        continue
                    scanned_files += 1
                    for finding in self.audit_file(fpath, root):
                        if finding.fingerprint not in seen_fingerprints:
                            seen_fingerprints.add(finding.fingerprint)
                            all_findings.append(finding)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        all_findings.sort(
            key=lambda f: (
                severity_order.get(f.severity, 5),
                f.rule_id,
                f.file_path,
                f.line_number,
            )
        )

        risk_score, grade = _compute_risk_and_grade(all_findings)
        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in all_findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return DirectoryAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_directory_services(target_path: str | Path) -> DirectoryAuditReport:
    """Convenience entrypoint for auditing LDAP, AD & Kerberos configurations."""
    return DirectoryKerberosAuditor().audit_directory(target_path)
