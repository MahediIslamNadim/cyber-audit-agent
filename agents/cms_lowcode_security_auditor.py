"""RT-66: CMS, Headless CMS & Low-Code Platform Security Auditor.

Deterministic static Red Team auditor for WordPress (wp-config.php, .htaccess,
plugin PHP), Drupal (settings.php), Strapi, Directus, Ghost, and self-hosted
low-code automation platforms (n8n, Node-RED). Detects production debug flags,
enabled dashboard file editors / shell nodes, default salts and weak secrets,
disabled admin auth / open registration, unfiltered uploads, missing HTTPS
cookie/admin enforcement, XML-RPC / REST exposure, unsafe $wpdb SQL queries,
disabled SSRF guards, exposed config/stack traces, disabled CSRF, and disabled
core security auto-updates.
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
    "vendor",
    ".tox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:DB_PASSWORD|ADMIN_JWT_SECRET|N8N_ENCRYPTION_KEY|APP_KEYS|SECRET|API_TOKEN)\s*[:=,\s]\s*["\']?)([^\s"\';,)]{4,})(["\']?)',
    re.IGNORECASE,
)


@dataclass
class CMSRule:
    """Metadata for a single CMS / low-code security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class CMSFinding:
    """A single deduplicated CMS / low-code security finding."""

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
class CMSAuditReport:
    """Aggregated CMS, Headless CMS & Low-Code security audit report."""

    target: str
    scanned_files: int
    findings: List[CMSFinding] = field(default_factory=list)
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
        lines: List[str] = [
            "# CMS, Headless CMS & Low-Code Security Audit Report (RT-66)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No CMS or low-code platform security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "## Findings",
                "",
                "| Rule | Severity | CWE | MITRE | Location | Evidence |",
                "|------|----------|-----|-------|----------|----------|",
            ]
        )
        for f in self.findings:
            ev = f.evidence.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | {f.mitre_attack} | "
                f"`{f.file_path}:{f.line_number}` | `{ev}` |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rule_map: Dict[str, CMSRule] = {r.rule_id: r for r in CMS_RULES}
        sarif_rules = []
        seen_rules = set()
        for f in self.findings:
            if f.rule_id in seen_rules:
                continue
            seen_rules.add(f.rule_id)
            meta = rule_map.get(f.rule_id)
            sarif_rules.append(
                {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {
                        "text": meta.description if meta else f.title
                    },
                    "help": {"text": f.remediation},
                    "properties": {
                        "security-severity": _sarif_score(f.severity),
                        "tags": [f.cwe, f.mitre_attack, f.category],
                    },
                }
            )

        results = [
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVELS.get(f.severity, "warning"),
                "message": {"text": f"{f.title}: {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line_number)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            }
            for f in self.findings
        ]

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent-cms-lowcode-auditor",
                            "version": "1.0.0",
                            "rules": sarif_rules,
                        }
                    },
                    "results": results,
                }
            ],
        }


def _sarif_score(severity: str) -> str:
    return {
        "CRITICAL": "9.5",
        "HIGH": "8.0",
        "MEDIUM": "5.5",
        "LOW": "3.0",
        "INFO": "1.0",
    }.get(severity, "5.0")


CMS_RULES: Tuple[CMSRule, ...] = (
    CMSRule(
        rule_id="CMS-001",
        title="Production Debug / Error Display Mode Enabled",
        severity="CRITICAL",
        cwe="CWE-489",
        mitre_attack="T1190",
        category="Debug & Error Handling",
        description=(
            "Enabling WP_DEBUG, WP_DEBUG_DISPLAY, APP_DEBUG=true, or PHP "
            "display_errors=On exposes filesystem paths, database errors, and "
            "sensitive configuration details to remote attackers."
        ),
        remediation=(
            "Disable WP_DEBUG, WP_DEBUG_DISPLAY, and APP_DEBUG in production "
            "and route PHP/CMS errors strictly to private server logs."
        ),
    ),
    CMSRule(
        rule_id="CMS-002",
        title="In-Dashboard Code Editor or Unsandboxed Workflow Execution Enabled",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_attack="T1190",
        category="Remote Code Execution",
        description=(
            "Allowing DISALLOW_FILE_EDIT=false in WordPress or setting "
            "N8N_BLOCK_ENV_ACCESS_IN_NODE=false lets any compromised admin or "
            "workflow author execute arbitrary host code or read env secrets."
        ),
        remediation=(
            "Set define('DISALLOW_FILE_EDIT', true) and "
            "N8N_BLOCK_ENV_ACCESS_IN_NODE=true, and disable shell/execute nodes "
            "in multi-user automation instances."
        ),
    ),
    CMSRule(
        rule_id="CMS-003",
        title="Default CMS Salts, Placeholder Encryption Keys, or Weak Secrets",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Leaving WordPress 'put your unique phrase here' salts or default "
            "Strapi/Directus/n8n secrets (toBeModified, changeme, replace-with-a-secure-key) "
            "allows session forgery and credential decryption."
        ),
        remediation=(
            "Generate cryptographically random 64-byte salts and encryption keys "
            "per environment and inject them via a secrets manager."
        ),
    ),
    CMSRule(
        rule_id="CMS-004",
        title="Admin Authentication Disabled or Unrestricted Public Signup",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre_attack="T1190",
        category="Authentication",
        description=(
            "Disabling N8N_BASIC_AUTH_ACTIVE or enabling unrestricted "
            "PUBLIC_REGISTRATION / ALLOW_PUBLIC_SIGNUP exposes internal "
            "workflows and admin APIs without authentication."
        ),
        remediation=(
            "Enforce strong authentication/SSO on all CMS and workflow admin "
            "consoles and disable open public registration."
        ),
    ),
    CMSRule(
        rule_id="CMS-005",
        title="Unrestricted File Uploads (ALLOW_UNFILTERED_UPLOADS / Executable Extensions)",
        severity="CRITICAL",
        cwe="CWE-434",
        mitre_attack="T1190",
        category="File Upload Security",
        description=(
            "Enabling ALLOW_UNFILTERED_UPLOADS in WordPress or allowing .php/"
            ".phtml/.jsp/.svg uploads without sanitization leads to stored XSS "
            "and webshell RCE."
        ),
        remediation=(
            "Remove ALLOW_UNFILTERED_UPLOADS, enforce strict MIME/extension "
            "allowlists, and disable PHP execution inside upload directories."
        ),
    ),
    CMSRule(
        rule_id="CMS-006",
        title="Admin Panel or Session Cookies Missing Forced HTTPS",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description=(
            "Disabling FORCE_SSL_ADMIN, N8N_SECURE_COOKIE, or COOKIE_SECURE "
            "allows admin session cookies to traverse plaintext HTTP."
        ),
        remediation=(
            "Enforce FORCE_SSL_ADMIN=true, N8N_SECURE_COOKIE=true, and "
            "COOKIE_SECURE=true behind TLS 1.2+."
        ),
    ),
    CMSRule(
        rule_id="CMS-007",
        title="Exposed CMS XML-RPC or Anonymous REST User Enumeration",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1190",
        category="API & Attack Surface",
        description=(
            "Explicitly permitting xmlrpc.php or anonymous REST user access "
            "enables brute-force amplification, pingback SSRF, and user discovery."
        ),
        remediation=(
            "Block xmlrpc.php at the reverse proxy/WAF and restrict REST user "
            "endpoints to authenticated roles."
        ),
    ),
    CMSRule(
        rule_id="CMS-008",
        title="Direct SQL Interpolation in CMS Plugin ($wpdb->query with Superglobal)",
        severity="HIGH",
        cwe="CWE-89",
        mitre_attack="T1190",
        category="SQL Injection",
        description=(
            "Interpolating $_GET, $_POST, or $_REQUEST directly into "
            "$wpdb->query() or raw CMS SQL calls enables unauthenticated SQLi."
        ),
        remediation=(
            "Always parameterize CMS database queries with $wpdb->prepare() or "
            "ORM query builders."
        ),
    ),
    CMSRule(
        rule_id="CMS-009",
        title="SSRF Protection Disabled in Low-Code / Headless CMS Webhooks",
        severity="HIGH",
        cwe="CWE-918",
        mitre_attack="T1190",
        category="SSRF Protection",
        description=(
            "Setting N8N_DISABLE_SSRF_PROTECTION=true or WEBHOOK_ALLOW_PRIVATE_IP=true "
            "lets workflow/CMS webhooks pivot to cloud metadata (169.254.169.254) "
            "and internal VPS services."
        ),
        remediation=(
            "Keep outbound SSRF protection enabled and block RFC1918, loopback, "
            "and link-local IP ranges for user-configured webhooks."
        ),
    ),
    CMSRule(
        rule_id="CMS-010",
        title="Verbose Stack Traces or Directory Indexing Exposed",
        severity="HIGH",
        cwe="CWE-200",
        mitre_attack="T1592",
        category="Information Disclosure",
        description=(
            "Setting EXPOSE_STACK_TRACE=true or Options +Indexes in CMS "
            "webroots leaks plugin versions, backup files, and internal paths."
        ),
        remediation=(
            "Set EXPOSE_STACK_TRACE=false and Options -Indexes in .htaccess / "
            "web server configs."
        ),
    ),
    CMSRule(
        rule_id="CMS-011",
        title="CMS CSRF Protection Disabled",
        severity="MEDIUM",
        cwe="CWE-352",
        mitre_attack="T1185",
        category="CSRF Protection",
        description=(
            "Disabling CSRF protection (CSRF_PROTECTION=false, DISABLE_CSRF=true) "
            "allows malicious websites to forge authenticated admin mutations."
        ),
        remediation=(
            "Enable built-in CSRF token validation and set SameSite=Lax/Strict "
            "on admin session cookies."
        ),
    ),
    CMSRule(
        rule_id="CMS-012",
        title="Automatic CMS Core Security Updates Disabled",
        severity="MEDIUM",
        cwe="CWE-1104",
        mitre_attack="T1190",
        category="Patch Management",
        description=(
            "Setting AUTOMATIC_UPDATER_DISABLED=true or WP_AUTO_UPDATE_CORE=false "
            "leaves production CMS sites exposed to n-day security exploits."
        ),
        remediation=(
            "Enable minor security auto-updates (WP_AUTO_UPDATE_CORE='minor') "
            "or manage timely patched builds via CI/CD."
        ),
    ),
)

_RULE_BY_ID: Dict[str, CMSRule] = {r.rule_id: r for r in CMS_RULES}

_CMS_FILENAME_HINTS = (
    "wp-config",
    "settings.php",
    "strapi",
    "directus",
    "ghost",
    "n8n",
    "cms",
    "wordpress",
    "drupal",
    ".htaccess",
    "plugin",
    "nodered",
)

_CMS_EXTENSIONS = {
    ".php",
    ".env",
    ".yml",
    ".yaml",
    ".json",
    ".js",
    ".ts",
    ".ini",
    ".htaccess",
    ".conf",
}

_RE_CMS_DEBUG = re.compile(
    r"(?:define\s*\(\s*['\"](?:WP_DEBUG|WP_DEBUG_DISPLAY)['\"]\s*,\s*true\s*\)|"
    r"\bAPP_DEBUG\s*[:=]\s*[\"']?true[\"']?\b|"
    r"\bdisplay_errors\s*=\s*(?:On|1|true)\b)",
    re.IGNORECASE,
)

_RE_FILE_EDIT_OR_EXEC = re.compile(
    r"(?:define\s*\(\s*['\"]DISALLOW_FILE_(?:EDIT|MODS)['\"]\s*,\s*false\s*\)|"
    r"\bN8N_BLOCK_ENV_ACCESS_IN_NODE\s*[:=]\s*[\"']?false[\"']?\b)",
    re.IGNORECASE,
)

_RE_DEFAULT_SECRETS = re.compile(
    r"(?:put your unique phrase here|"
    r"\b(?:ADMIN_JWT_SECRET|APP_KEYS|N8N_ENCRYPTION_KEY|SECRET)\s*[:=]\s*[\"']?(?:changeme|toBeModified|replace-with-a-secure-key|secret123)[\"']?\b)",
    re.IGNORECASE,
)

_RE_AUTH_DISABLED = re.compile(
    r"(?:\bN8N_BASIC_AUTH_ACTIVE\s*[:=]\s*[\"']?false[\"']?\b|"
    r"\b(?:PUBLIC_REGISTRATION|ALLOW_PUBLIC_SIGNUP)\s*[:=]\s*[\"']?true[\"']?\b)",
    re.IGNORECASE,
)

_RE_UNFILTERED_UPLOAD = re.compile(
    r"(?:define\s*\(\s*['\"]ALLOW_UNFILTERED_UPLOADS['\"]\s*,\s*true\s*\)|"
    r"\b(?:upload_allow_svg|allow_php_uploads)\s*[:=]\s*[\"']?true[\"']?\b)",
    re.IGNORECASE,
)

_RE_INSECURE_SSL_COOKIE = re.compile(
    r"(?:define\s*\(\s*['\"]FORCE_SSL_ADMIN['\"]\s*,\s*false\s*\)|"
    r"\b(?:N8N_SECURE_COOKIE|COOKIE_SECURE|SESSION_SECURE_COOKIE)\s*[:=]\s*[\"']?false[\"']?\b)",
    re.IGNORECASE,
)

_RE_XMLRPC_REST = re.compile(
    r"(?:\brest_allow_anonymous_users\s*[:=]\s*[\"']?true[\"']?\b|"
    r"\bENABLE_XMLRPC\s*[:=]\s*[\"']?true[\"']?\b)",
    re.IGNORECASE,
)

_RE_WPDB_SQLI = re.compile(
    r"\$wpdb->(?:query|get_results|get_var|get_row)\s*\([^\n;]*(?:\$_(?:GET|POST|REQUEST|COOKIE))",
    re.IGNORECASE,
)

_RE_SSRF_DISABLED = re.compile(
    r"(?:\bN8N_DISABLE_SSRF_PROTECTION\s*[:=]\s*[\"']?true[\"']?\b|"
    r"\b(?:WEBHOOK_ALLOW_PRIVATE_IP|ALLOW_LOCALHOST_WEBHOOKS)\s*[:=]\s*[\"']?true[\"']?\b)",
    re.IGNORECASE,
)

_RE_INFO_DISCLOSURE = re.compile(
    r"(?:\bEXPOSE_STACK_TRACE\s*[:=]\s*[\"']?true[\"']?\b|"
    r"\bOptions\s+[^\n#]*\+?Indexes\b)",
    re.IGNORECASE,
)

_RE_CSRF_DISABLED = re.compile(
    r"(?:\bCSRF_PROTECTION\s*[:=]\s*[\"']?false[\"']?\b|"
    r"\bDISABLE_CSRF\s*[:=]\s*[\"']?true[\"']?\b)",
    re.IGNORECASE,
)

_RE_AUTO_UPDATE_OFF = re.compile(
    r"(?:define\s*\(\s*['\"]AUTOMATIC_UPDATER_DISABLED['\"]\s*,\s*true\s*\)|"
    r"define\s*\(\s*['\"]WP_AUTO_UPDATE_CORE['\"]\s*,\s*false\s*\))",
    re.IGNORECASE,
)


def redact_evidence(text: str, max_len: int = 160) -> str:
    """Redact embedded secrets/passwords from evidence lines."""
    redacted = SECRET_REDACT_REGEX.sub(r"\1***REDACTED***\3", text.strip())
    if len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped
        or stripped.startswith("#")
        or stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
    )


def _is_cms_candidate(path: Path) -> bool:
    name_lower = path.name.lower()
    if any(hint in name_lower for hint in _CMS_FILENAME_HINTS):
        return path.suffix.lower() in _CMS_EXTENSIONS or name_lower.startswith(".env") or name_lower == ".htaccess"
    full_lower = str(path).lower()
    if any(seg in full_lower for seg in ("wp-content", "wordpress", "strapi", "directus", "n8n", "cms")):
        return path.suffix.lower() in _CMS_EXTENSIONS
    return False


def _compute_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 20:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


class CMSLowCodeSecurityAuditor:
    """Static Red Team auditor for CMS, headless CMS, and low-code automation platforms."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _make_finding(
        self, rule_id: str, file_path: str, line_number: int, evidence: str
    ) -> CMSFinding:
        rule = _RULE_BY_ID[rule_id]
        return CMSFinding(
            rule_id=rule.rule_id,
            title=rule.title,
            severity=rule.severity,
            cwe=rule.cwe,
            mitre_attack=rule.mitre_attack,
            category=rule.category,
            file_path=file_path,
            line_number=line_number,
            evidence=redact_evidence(evidence),
            remediation=rule.remediation,
        )

    def audit_content(
        self, content: str, file_path: str = "wp-config.php"
    ) -> List[CMSFinding]:
        """Audit a single CMS or low-code configuration/plugin file."""
        findings: List[CMSFinding] = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue

            if _RE_CMS_DEBUG.search(line):
                findings.append(self._make_finding("CMS-001", file_path, idx, line))

            if _RE_FILE_EDIT_OR_EXEC.search(line):
                findings.append(self._make_finding("CMS-002", file_path, idx, line))

            if _RE_DEFAULT_SECRETS.search(line):
                findings.append(self._make_finding("CMS-003", file_path, idx, line))

            if _RE_AUTH_DISABLED.search(line):
                findings.append(self._make_finding("CMS-004", file_path, idx, line))

            if _RE_UNFILTERED_UPLOAD.search(line):
                findings.append(self._make_finding("CMS-005", file_path, idx, line))

            if _RE_INSECURE_SSL_COOKIE.search(line):
                findings.append(self._make_finding("CMS-006", file_path, idx, line))

            if _RE_XMLRPC_REST.search(line):
                findings.append(self._make_finding("CMS-007", file_path, idx, line))

            if _RE_WPDB_SQLI.search(line):
                findings.append(self._make_finding("CMS-008", file_path, idx, line))

            if _RE_SSRF_DISABLED.search(line):
                findings.append(self._make_finding("CMS-009", file_path, idx, line))

            if _RE_INFO_DISCLOSURE.search(line):
                findings.append(self._make_finding("CMS-010", file_path, idx, line))

            if _RE_CSRF_DISABLED.search(line):
                findings.append(self._make_finding("CMS-011", file_path, idx, line))

            if _RE_AUTO_UPDATE_OFF.search(line):
                findings.append(self._make_finding("CMS-012", file_path, idx, line))

        return self._deduplicate(findings)

    def _deduplicate(self, findings: List[CMSFinding]) -> List[CMSFinding]:
        seen = set()
        unique: List[CMSFinding] = []
        for f in findings:
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                unique.append(f)
        return unique

    def audit_directory(self, target_dir: str | os.PathLike[str]) -> CMSAuditReport:
        """Recursively scan a directory for CMS and low-code configs/plugins."""
        root = Path(target_dir)
        all_findings: List[CMSFinding] = []
        scanned = 0

        if root.is_file():
            try:
                if root.stat().st_size <= self.max_file_bytes:
                    text = root.read_text(encoding="utf-8", errors="ignore")
                    all_findings.extend(self.audit_content(text, str(root)))
                    scanned = 1
            except OSError:
                pass
        elif root.is_dir():
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if not _is_cms_candidate(fpath):
                        continue
                    try:
                        if fpath.stat().st_size > self.max_file_bytes:
                            continue
                        text = fpath.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    scanned += 1
                    rel = str(fpath.relative_to(root))
                    all_findings.extend(self.audit_content(text, rel))

        return self._build_report(str(target_dir), scanned, all_findings)

    def _build_report(
        self, target: str, scanned_files: int, findings: List[CMSFinding]
    ) -> CMSAuditReport:
        unique = self._deduplicate(findings)
        raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in unique)
        risk_score = min(100, raw_score)
        grade = _compute_grade(risk_score)

        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in unique:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return CMSAuditReport(
            target=target,
            scanned_files=scanned_files,
            findings=unique,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_cms_lowcode(target: str | os.PathLike[str]) -> CMSAuditReport:
    """Convenience entrypoint to audit a CMS or low-code file or directory."""
    return CMSLowCodeSecurityAuditor().audit_directory(target)
