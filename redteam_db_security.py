"""RT-22: Database, SQL & ORM Security Posture Auditor.

Offline, Docker-free, stdlib-only static analyzer for:
- Python SQL/ORM code (AST-based SQL injection detection in .execute/.executemany/.executescript/text/.raw)
- Database connection URIs (plaintext inline credentials, sslmode=disable / tls=false)
- SQL schema & migration scripts (GRANT ALL PRIVILEGES, TO PUBLIC, WITH GRANT OPTION, SUPERUSER)
- PostgreSQL pg_hba.conf (trust/md5 auth, 0.0.0.0/0 or ::/0 public exposure)
- DB server configs (postgresql.conf, my.cnf, redis.conf public bind, ssl=off, protected-mode no)

Produces CWE + MITRE ATT&CK tags, a 0-100 DB security score, risk grade (A-F),
and actionable remediation recommendations.
"""

from __future__ import annotations

import ast
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

MAX_FILE_BYTES = 512 * 1024

SQL_EXEC_METHODS = {"execute", "executemany", "executescript", "raw", "extra"}
SQL_FUNC_NAMES = {"text"}

SQL_KEYWORD_RE = re.compile(
    r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|GRANT|UNION|WHERE|FROM)\b",
    flags=re.IGNORECASE,
)

DB_URI_CRED_RE = re.compile(
    r"\b(?:postgres(?:ql)?|mysql(?:\+\w+)?|mongodb(?:\+srv)?|redis|mariadb)://[^/\s:@]+:[^/\s@]+@[^\s\"']+",
    flags=re.IGNORECASE,
)

DB_URI_NO_TLS_RE = re.compile(
    r"\b(?:sslmode\s*=\s*disable|ssl\s*=\s*(?:false|0|off)|tls\s*=\s*(?:false|0|off))\b",
    flags=re.IGNORECASE,
)

SQL_OVERPRIV_RE = re.compile(
    r"\b(?:GRANT\s+ALL(?:\s+PRIVILEGES)?|TO\s+PUBLIC|WITH\s+GRANT\s+OPTION|ALTER\s+(?:USER|ROLE)\b[^\n;]*\bSUPERUSER)\b",
    flags=re.IGNORECASE,
)

SQL_PRAGMA_WEAK_RE = re.compile(
    r"\bPRAGMA\s+(?:foreign_keys|journal_mode)\s*=\s*(?:OFF|0)\b",
    flags=re.IGNORECASE,
)


@dataclass
class DBFinding:
    rule_id: str
    title: str
    severity: str
    category: str  # sqli | transport | privilege | auth | exposure | pragma
    source: str
    line: int
    description: str
    evidence: str
    remediation: str
    cwe: str
    mitre_attack: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DBAuditReport:
    target: str
    files_scanned: int = 0
    db_security_score: int = 100
    risk_grade: str = "A"
    findings: List[DBFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "db_security_score": self.db_security_score,
            "risk_grade": self.risk_grade,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


def _compute_score_and_grade(findings: Sequence[DBFinding]) -> Tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _expr_contains_sql_literal(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
            if SQL_KEYWORD_RE.search(sub.value):
                return True
    return False


def _is_dynamic_sql_expr(node: ast.AST) -> Tuple[bool, str]:
    """Return (is_dynamic, reason) for an AST expression passed to a SQL execution call."""
    if isinstance(node, ast.JoinedStr):
        if _expr_contains_sql_literal(node):
            return True, "f-string interpolation"
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Mod, ast.Add)):
        if _expr_contains_sql_literal(node):
            op_name = "%-formatting" if isinstance(node.op, ast.Mod) else "string concatenation (+)"
            return True, op_name
    if (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and node.func.attr == "format"
        and _expr_contains_sql_literal(node.func.value)
    ):
        return True, ".format() interpolation"
    return False, ""


def audit_python_sql_source(code: str, source: str = "<python>") -> List[DBFinding]:
    """Analyze Python source code for SQL injection via AST and insecure DB URI strings."""
    findings: List[DBFinding] = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        tree = None

    if tree is not None:
        # Track simple local variable assignments holding dynamic SQL
        tainted_vars: Dict[str, str] = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                is_dyn, reason = _is_dynamic_sql_expr(node.value)
                if is_dyn:
                    tainted_vars[node.targets[0].id] = reason

        for node in ast.walk(tree):
            if not isinstance(node, ast.Call) or not node.args:
                continue
            call_name = ""
            if isinstance(node.func, ast.Attribute) and node.func.attr in SQL_EXEC_METHODS:
                call_name = node.func.attr
            elif isinstance(node.func, ast.Name) and node.func.id in SQL_FUNC_NAMES:
                call_name = node.func.id
            if not call_name:
                continue

            arg0 = node.args[0]
            is_dyn, reason = _is_dynamic_sql_expr(arg0)
            if not is_dyn and isinstance(arg0, ast.Name) and arg0.id in tainted_vars:
                is_dyn, reason = True, f"tainted variable '{arg0.id}' ({tainted_vars[arg0.id]})"

            if is_dyn:
                findings.append(
                    DBFinding(
                        rule_id="DB-001",
                        title=f"Dynamic SQL Construction in {call_name}()",
                        severity="CRITICAL",
                        category="sqli",
                        source=source,
                        line=getattr(node, "lineno", 1),
                        description=f"SQL query passed to `{call_name}()` uses {reason}, risking SQL injection.",
                        evidence=f"call={call_name}(), pattern={reason}",
                        remediation="Use parameterized queries (`cursor.execute('SELECT ... WHERE id = ?', (val,))` or SQLAlchemy bound parameters).",
                        cwe="CWE-89",
                        mitre_attack="T1190",
                    )
                )

    for line_no, line in enumerate(code.splitlines(), start=1):
        if DB_URI_CRED_RE.search(line):
            findings.append(
                DBFinding(
                    rule_id="DB-002",
                    title="Hardcoded Database Credentials in Connection URI",
                    severity="HIGH",
                    category="transport",
                    source=source,
                    line=line_no,
                    description="Database connection URI contains inline username/password credentials.",
                    evidence=line.strip()[:120],
                    remediation="Load database credentials from environment variables or a secret manager.",
                    cwe="CWE-798",
                    mitre_attack="T1552.001",
                )
            )
        if DB_URI_NO_TLS_RE.search(line):
            findings.append(
                DBFinding(
                    rule_id="DB-002",
                    title="Database Connection Disables TLS Encryption",
                    severity="HIGH",
                    category="transport",
                    source=source,
                    line=line_no,
                    description="Database connection explicitly disables SSL/TLS (`sslmode=disable` / `ssl=false`).",
                    evidence=line.strip()[:120],
                    remediation="Enforce encrypted connections (`sslmode=verify-full` or `ssl=true`).",
                    cwe="CWE-319",
                    mitre_attack="T1557",
                )
            )
    return findings


def audit_sql_script(sql_text: str, source: str = "<sql>") -> List[DBFinding]:
    """Analyze SQL schema/migration scripts for over-privileged grants and weak pragmas."""
    findings: List[DBFinding] = []
    for line_no, line in enumerate(sql_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("--"):
            continue
        if SQL_OVERPRIV_RE.search(stripped):
            findings.append(
                DBFinding(
                    rule_id="DB-003",
                    title="Over-Privileged SQL Grant or Superuser Assignment",
                    severity="HIGH",
                    category="privilege",
                    source=source,
                    line=line_no,
                    description="SQL statement grants broad privileges (ALL, PUBLIC, WITH GRANT OPTION, or SUPERUSER).",
                    evidence=stripped[:140],
                    remediation="Grant only minimal table/column privileges (SELECT/INSERT/UPDATE) to dedicated application roles.",
                    cwe="CWE-250",
                    mitre_attack="T1078",
                )
            )
        if SQL_PRAGMA_WEAK_RE.search(stripped):
            findings.append(
                DBFinding(
                    rule_id="DB-006",
                    title="Weak SQLite Integrity/Durability Pragma",
                    severity="MEDIUM",
                    category="pragma",
                    source=source,
                    line=line_no,
                    description="Disabling foreign_keys or journal_mode weakens relational integrity and crash safety.",
                    evidence=stripped[:140],
                    remediation="Enable `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;`.",
                    cwe="CWE-693",
                    mitre_attack="T1485",
                )
            )
    return findings


def audit_pg_hba_conf(conf_text: str, source: str = "pg_hba.conf") -> List[DBFinding]:
    """Analyze PostgreSQL pg_hba.conf host-based authentication rules."""
    findings: List[DBFinding] = []
    for line_no, line in enumerate(conf_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split()
        if len(parts) < 4:
            continue
        conn_type = parts[0].lower()
        method = parts[-1].lower()
        addr = parts[3] if conn_type.startswith("host") and len(parts) >= 5 else ""

        if method == "trust":
            findings.append(
                DBFinding(
                    rule_id="DB-004",
                    title="PostgreSQL pg_hba.conf Uses Unauthenticated 'trust' Method",
                    severity="CRITICAL",
                    category="auth",
                    source=source,
                    line=line_no,
                    description="Auth method 'trust' allows database login without any password or certificate.",
                    evidence=stripped[:140],
                    remediation="Replace 'trust' with 'scram-sha-256' (or 'peer' for local Unix sockets).",
                    cwe="CWE-287",
                    mitre_attack="T1078",
                )
            )
        elif method == "md5":
            findings.append(
                DBFinding(
                    rule_id="DB-004",
                    title="PostgreSQL pg_hba.conf Uses Legacy 'md5' Auth",
                    severity="MEDIUM",
                    category="auth",
                    source=source,
                    line=line_no,
                    description="MD5 password authentication is cryptographically weak compared to SCRAM-SHA-256.",
                    evidence=stripped[:140],
                    remediation="Migrate password_encryption and pg_hba.conf entries to `scram-sha-256`.",
                    cwe="CWE-327",
                    mitre_attack="T1110",
                )
            )

        if addr in ("0.0.0.0/0", "::/0", "all"):
            findings.append(
                DBFinding(
                    rule_id="DB-005",
                    title=f"PostgreSQL pg_hba.conf Allows Public Network Range ({addr})",
                    severity="HIGH",
                    category="exposure",
                    source=source,
                    line=line_no,
                    description="Database host rule permits connections from any IP address on the internet.",
                    evidence=stripped[:140],
                    remediation="Restrict CIDR ranges to loopback (`127.0.0.1/32`) or private VPC/VPN subnets.",
                    cwe="CWE-284",
                    mitre_attack="T1190",
                )
            )
    return findings


def audit_db_server_config(conf_text: str, source: str = "db.conf") -> List[DBFinding]:
    """Analyze postgresql.conf, my.cnf, or redis.conf for public binding and disabled TLS/protection."""
    findings: List[DBFinding] = []
    for line_no, line in enumerate(conf_text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith(("#", ";")):
            continue
        low = stripped.lower()

        if re.search(r"(?:listen_addresses\s*=\s*['\"]?\*['\"]?|bind-address\s*=\s*0\.0\.0\.0|^bind\s+0\.0\.0\.0\b)", low):
            findings.append(
                DBFinding(
                    rule_id="DB-005",
                    title="Database Server Binds to All Network Interfaces",
                    severity="HIGH",
                    category="exposure",
                    source=source,
                    line=line_no,
                    description="Database listens on all interfaces (`*` / `0.0.0.0`), expanding network attack surface.",
                    evidence=stripped[:140],
                    remediation="Bind database to `127.0.0.1` or a private internal interface behind UFW firewall rules.",
                    cwe="CWE-284",
                    mitre_attack="T1190",
                )
            )

        if re.search(r"^ssl\s*=\s*(?:off|false|0)\b", low):
            findings.append(
                DBFinding(
                    rule_id="DB-002",
                    title="Database Server TLS Explicitly Disabled (ssl = off)",
                    severity="HIGH",
                    category="transport",
                    source=source,
                    line=line_no,
                    description="Database server disables TLS encryption for client traffic.",
                    evidence=stripped[:140],
                    remediation="Set `ssl = on` with valid server certificate and private key.",
                    cwe="CWE-319",
                    mitre_attack="T1557",
                )
            )

        if re.search(r"^protected-mode\s+no\b", low):
            findings.append(
                DBFinding(
                    rule_id="DB-005",
                    title="Redis Protected Mode Disabled",
                    severity="CRITICAL",
                    category="exposure",
                    source=source,
                    line=line_no,
                    description="Disabling Redis protected-mode permits unauthenticated remote access if bound externally.",
                    evidence=stripped[:140],
                    remediation="Set `protected-mode yes`, bind `127.0.0.1`, and require strong ACL/requirepass auth.",
                    cwe="CWE-306",
                    mitre_attack="T1190",
                )
            )
    return findings


def audit_db_path(
    target_path: str | Path,
    allowed_extensions: Iterable[str] = (".py", ".sql", ".conf", ".cnf"),
) -> DBAuditReport:
    """Scan a file or directory for database, SQL, ORM, and DB config security weaknesses."""
    root = Path(target_path).resolve()
    report = DBAuditReport(target=str(root))
    exts = {e.lower() for e in allowed_extensions}

    if not root.exists():
        report.errors.append(f"Target path does not exist: {root}")
        return report

    files: List[Path] = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in exts
    )

    for file_path in files:
        try:
            raw = file_path.read_bytes()
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError(f"File exceeds {MAX_FILE_BYTES} byte limit")
            text = raw.decode("utf-8", errors="replace")
        except Exception as exc:
            report.errors.append(f"{file_path.name}: {exc}")
            continue

        suffix = file_path.suffix.lower()
        name_low = file_path.name.lower()
        file_findings: List[DBFinding] = []
        if suffix == ".py":
            file_findings = audit_python_sql_source(text, source=str(file_path))
        elif suffix == ".sql":
            file_findings = audit_sql_script(text, source=str(file_path))
        elif name_low == "pg_hba.conf":
            file_findings = audit_pg_hba_conf(text, source=str(file_path))
        elif suffix in (".conf", ".cnf"):
            file_findings = audit_db_server_config(text, source=str(file_path))

        report.files_scanned += 1
        report.findings.extend(file_findings)

    report.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
    report.db_security_score, report.risk_grade = _compute_score_and_grade(report.findings)
    return report
