"""RT-60: Relational & NoSQL Database Configuration Security Auditor.

Deterministic static Red Team auditor for PostgreSQL (pg_hba.conf,
postgresql.conf), MySQL/MariaDB (my.cnf), MongoDB (mongod.conf), Redis
(redis.conf), and application database DSN configs. Detects trust/disabled
authentication, 0.0.0.0 public bindings, hardcoded credentials, local_infile
and dangerous file primitives, disabled TLS, weak password hashing, missing
connection limits, and disabled audit logging.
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
    r'((?:requirepass|password|db_pass|MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD)\s*[:=\s]\s*["\']?)([^\s"\';,#]{4,})(["\']?)'
    r'|((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^:\s/@]+:)([^@\s]+)(@)',
    re.IGNORECASE,
)


@dataclass
class DBRule:
    """Metadata for a single database security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class DBFinding:
    """A single deduplicated database security finding."""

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
class DBAuditReport:
    """Aggregated report for an RT-60 Database Security Audit."""

    target_dir: str
    scanned_files: int
    findings: List[DBFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: Dict[str, int] = field(default_factory=dict)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "auditor": "RT-60 DatabaseSecurityAuditor",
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
            "# RT-60 Relational & NoSQL Database Configuration Security Audit",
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
            lines.append("No database configuration security issues detected.")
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
                            "name": "cyber-audit-agent/database-security-auditor",
                            "version": "1.0.0",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, DBRule] = {
    "DB-001": DBRule(
        rule_id="DB-001",
        title="Passwordless or Disabled Database Authentication",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1190",
        category="Authentication",
        description="Database permits unauthenticated access via PostgreSQL trust, MongoDB authorization disabled, MySQL skip-grant-tables, or Redis protected-mode no.",
        remediation="Enforce scram-sha-256 in pg_hba.conf, authorization: enabled in MongoDB, remove skip-grant-tables, and enable Redis protected-mode/ACL auth.",
    ),
    "DB-002": DBRule(
        rule_id="DB-002",
        title="Database Listener Exposed on All Interfaces (0.0.0.0 / *)",
        severity="CRITICAL",
        cwe="CWE-668",
        mitre_attack="T1190",
        category="Network Exposure",
        description="Database binds directly to 0.0.0.0 or '*' instead of loopback or an isolated private subnet.",
        remediation="Bind database listeners to 127.0.0.1 or a private VPC interface behind strict firewall rules.",
    ),
    "DB-003": DBRule(
        rule_id="DB-003",
        title="Hardcoded or Default Database Password in Configuration",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Credential Hygiene",
        description="A database password or credentialed DSN is hardcoded directly in configuration or source code.",
        remediation="Inject database credentials via secrets manager or chmod-600 environment variables and rotate exposed passwords.",
    ),
    "DB-004": DBRule(
        rule_id="DB-004",
        title="Dangerous Database File / Host Interaction Enabled",
        severity="CRITICAL",
        cwe="CWE-73",
        mitre_attack="T1059",
        category="Privilege Escalation",
        description="MySQL local_infile=1 or unrestricted secure_file_priv allows arbitrary client/server file read or write primitives.",
        remediation="Set local_infile = 0 and restrict secure_file_priv to NULL or a dedicated isolated directory.",
    ),
    "DB-005": DBRule(
        rule_id="DB-005",
        title="Database TLS/SSL Transport Encryption Disabled",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description="SSL/TLS is explicitly disabled in the database configuration, exposing credentials and query data to eavesdropping.",
        remediation="Enable SSL/TLS (ssl = on in PostgreSQL, mode: requireTLS in MongoDB, require_secure_transport = ON in MySQL).",
    ),
    "DB-006": DBRule(
        rule_id="DB-006",
        title="Weak or Deprecated Database Password Hashing",
        severity="HIGH",
        cwe="CWE-328",
        mitre_attack="T1110",
        category="Cryptography",
        description="Database uses deprecated md5 or mysql_native_password hashing instead of SCRAM-SHA-256 or caching_sha2_password.",
        remediation="Upgrade password_encryption to scram-sha-256 (PostgreSQL) and default_authentication_plugin to caching_sha2_password (MySQL 8+).",
    ),
    "DB-007": DBRule(
        rule_id="DB-007",
        title="Weak or Empty Redis Authentication / Dangerous Command Exposure",
        severity="HIGH",
        cwe="CWE-287",
        mitre_attack="T1190",
        category="NoSQL Hardening",
        description="Redis requirepass is blank/weak or FLUSHALL/CONFIG/DEBUG/MODULE commands are left exposed.",
        remediation="Configure strong Redis ACLs or requirepass and disable dangerous commands via rename-command CMD \"\".",
    ),
    "DB-008": DBRule(
        rule_id="DB-008",
        title="Unrestricted Remote Superuser / Host Wildcard Entry",
        severity="HIGH",
        cwe="CWE-250",
        mitre_attack="T1078",
        category="Access Control",
        description="pg_hba.conf grants host access to all databases for postgres/all users from 0.0.0.0/0 or ::/0.",
        remediation="Restrict pg_hba.conf to explicit subnets, dedicated least-privilege roles, and hostssl entries.",
    ),
    "DB-009": DBRule(
        rule_id="DB-009",
        title="Database Connection or Audit Logging Disabled",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562",
        category="Observability & Forensics",
        description="Database connection, disconnection, or audit logging is disabled, blinding forensic investigations.",
        remediation="Enable log_connections = on, log_disconnections = on, or pgAudit / MongoDB auditLog.",
    ),
    "DB-010": DBRule(
        rule_id="DB-010",
        title="Unencrypted or Disabled Backup Integrity Setting",
        severity="MEDIUM",
        cwe="CWE-311",
        mitre_attack="T1530",
        category="Data Protection",
        description="PostgreSQL data_checksums or archive integrity is disabled, weakening tamper and corruption detection.",
        remediation="Enable data checksums on initdb and enforce encrypted off-host backups.",
    ),
    "DB-011": DBRule(
        rule_id="DB-011",
        title="Disabled Idle Transaction Timeout / Resource Cap",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T1499",
        category="Availability & DoS",
        description="idle_in_transaction_session_timeout or statement_timeout is set to 0, risking connection pool exhaustion.",
        remediation="Configure bounded idle_in_transaction_session_timeout and statement_timeout thresholds.",
    ),
    "DB-012": DBRule(
        rule_id="DB-012",
        title="Database Client TLS Verification Bypassed in DSN",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="TLS Verification",
        description="Database connection URI disables SSL/TLS verification (sslmode=disable or tlsAllowInvalidCertificates=true).",
        remediation="Require sslmode=verify-full (PostgreSQL) and tls=true with valid CA verification.",
    ),
}

PATTERN_SPECS: Sequence[Tuple[str, re.Pattern[str]]] = (
    (
        "DB-001",
        re.compile(
            r"(?:^\s*(?:host|hostssl|hostnossl|local)\s+\S+\s+\S+\s+(?:\S+\s+)?trust\b"
            r"|authorization:\s*[\"']?disabled[\"']?\b"
            r"|skip-grant-tables\b"
            r"|protected-mode\s+no\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-002",
        re.compile(
            r"(?:listen_addresses\s*=\s*[\"']\*[\"']"
            r"|bind-address\s*=\s*0\.0\.0\.0\b"
            r"|bindIp:\s*0\.0\.0\.0\b"
            r"|^\s*bind\s+0\.0\.0\.0\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-003",
        re.compile(
            r"(?:(?:MYSQL_ROOT_PASSWORD|POSTGRES_PASSWORD)\s*[:=]\s*[\"']?(?!\$\{)(?:root|admin|postgres|password|123456|[A-Za-z0-9._\-!@#]{8,})[\"']?\b"
            r"|(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?)://[^:\s/@]+:(?!\$\{)[^@\s]{4,}@(?!localhost\b|127\.0\.0\.1\b))",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-004",
        re.compile(
            r"(?:local[_-]infile\s*=\s*(?:1|ON|true)\b"
            r"|secure[_-]file[_-]priv\s*=\s*[\"'][\"'])",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-005",
        re.compile(
            r"(?:^\s*ssl\s*=\s*off\b"
            r"|mode:\s*[\"']?disabled[\"']?\b"
            r"|require_secure_transport\s*=\s*(?:OFF|0)\b"
            r"|tls-port\s+0\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-006",
        re.compile(
            r"(?:password_encryption\s*=\s*[\"']?md5[\"']?\b"
            r"|^\s*host\s+\S+\s+\S+\s+\S+\s+md5\b"
            r"|default_authentication_plugin\s*=\s*mysql_native_password\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-007",
        re.compile(
            r"(?:^\s*requirepass\s+(?:[\"'][\"']|password|redis|123456|admin)\s*$"
            r"|rename-command\s+(?:CONFIG|FLUSHALL|DEBUG)\s+(?:CONFIG|FLUSHALL|DEBUG)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-008",
        re.compile(
            r"^\s*host(?:nossl)?\s+all\s+(?:all|postgres)\s+(?:0\.0\.0\.0/0|::/0)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-009",
        re.compile(
            r"(?:log_connections\s*=\s*off\b"
            r"|log_disconnections\s*=\s*off\b"
            r"|general_log\s*=\s*(?:0|OFF)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-010",
        re.compile(
            r"(?:data_checksums\s*=\s*off\b"
            r"|wal_level\s*=\s*minimal\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-011",
        re.compile(
            r"(?:idle_in_transaction_session_timeout\s*=\s*0\b"
            r"|statement_timeout\s*=\s*0\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DB-012",
        re.compile(
            r"(?:sslmode=disable\b"
            r"|tlsAllowInvalidCertificates\s*[:=]\s*(?:true|True)\b"
            r"|ssl=false\b)",
            re.IGNORECASE,
        ),
    ),
)

DB_FILENAME_MARKERS = (
    "pg_hba",
    "postgresql",
    "my.cnf",
    "mysqld",
    "mariadb",
    "mongod",
    "redis.conf",
    "database",
    "db_config",
    "db.conf",
)

DB_EXTENSIONS = {".conf", ".cnf", ".yml", ".yaml", ".json", ".ini", ".env", ".py"}


def _is_db_candidate_file(path: Path) -> bool:
    name_low = path.name.lower()
    if name_low in {"my.cnf", "pg_hba.conf", "postgresql.conf", "mongod.conf", "redis.conf"}:
        return True
    if path.suffix.lower() not in DB_EXTENSIONS:
        return False
    return any(marker in name_low for marker in DB_FILENAME_MARKERS)


def _sanitize_evidence(line: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            return f"{match.group(1)}***REDACTED***{match.group(3)}"
        return f"{match.group(4)}***REDACTED***{match.group(6)}"

    return SECRET_REDACT_REGEX.sub(_repl, line.strip())[:220]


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


class DatabaseSecurityAuditor:
    """Offline static Red Team auditor for PostgreSQL, MySQL, MongoDB, and Redis."""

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
                if not _is_db_candidate_file(fpath):
                    continue
                try:
                    if fpath.stat().st_size <= self.max_file_bytes:
                        found.append(fpath)
                except OSError:
                    continue
        return found

    def audit_content(self, file_label: str, content: str) -> List[DBFinding]:
        findings: List[DBFinding] = []
        seen_fps: set[str] = set()
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", ";")):
                continue

            for rule_id, pattern in PATTERN_SPECS:
                if pattern.search(line):
                    rule = RULES[rule_id]
                    finding = DBFinding(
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

    def audit_directory(self, target_dir: str | Path) -> DBAuditReport:
        root = Path(target_dir)
        files = self.discover_files(root)
        all_findings: List[DBFinding] = []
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
        return DBAuditReport(
            target_dir=str(target_dir),
            scanned_files=len(files),
            findings=all_findings,
            risk_score=risk_score,
            grade=_compute_grade(risk_score),
            severity_counts=counts,
        )


def run_database_security_audit(target_dir: str | Path) -> Dict[str, Any]:
    """Convenience entry point returning a JSON-serializable RT-60 audit dictionary."""
    return DatabaseSecurityAuditor().audit_directory(target_dir).to_dict()
