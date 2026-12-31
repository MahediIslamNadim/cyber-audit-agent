"""RT-67: Data Warehouse, ETL Pipeline & Analytics Platform Security Auditor.

Deterministic static Red Team auditor for Apache Airflow (airflow.cfg, DAGs),
dbt (profiles.yml, models/*.sql), Apache Spark (spark-defaults.conf, PySpark),
Snowflake, BigQuery, Databricks, Redshift, Apache Superset, and Metabase.
Detects dag_run.conf Bash/SQL injection, unauthenticated ETL/BI UIs, hardcoded
warehouse/Databricks/Fernet secrets, ACCOUNTADMIN/superuser dbt roles, public
dataset grants (allUsers/PUBLIC), disabled Spark/warehouse TLS, exposed
sensitive Airflow variables, unsafe Superset Jinja / cloudpickle execution,
unmasked PII external exports, default webserver secret keys, disabled audit
logs, and unbounded query timeouts/cost limits.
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
    r'((?:SNOWFLAKE_PASSWORD|REDSHIFT_PASSWORD|DATABRICKS_TOKEN|AIRFLOW__CORE__FERNET_KEY|fernet_key|SECRET_KEY|password)\s*[:=]\s*["\']?)([^\s"\';,#]{4,})(["\']?)'
    r'|(dapi[0-9a-f]{24,})',
    re.IGNORECASE,
)


@dataclass
class DataRule:
    """Metadata for a single data warehouse / ETL security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class DataFinding:
    """A single deduplicated data warehouse / ETL security finding."""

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
class DataAuditReport:
    """Aggregated data warehouse, ETL & analytics security audit report."""

    target: str
    scanned_files: int
    findings: List[DataFinding] = field(default_factory=list)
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
            "# Data Warehouse, ETL Pipeline & Analytics Security Audit Report (RT-67)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No data warehouse, ETL pipeline, or analytics security issues detected.")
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
        rule_map: Dict[str, DataRule] = {r.rule_id: r for r in DATA_RULES}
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
                            "name": "cyber-audit-agent-data-warehouse-auditor",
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


DATA_RULES: Tuple[DataRule, ...] = (
    DataRule(
        rule_id="DATA-001",
        title="Airflow DAG Command / SQL Injection via dag_run.conf",
        severity="CRITICAL",
        cwe="CWE-78",
        mitre_attack="T1059",
        category="Pipeline Injection",
        description=(
            "Interpolating untrusted {{ dag_run.conf[...] }} directly into "
            "bash_command or raw SQL strings in Airflow DAGs allows remote "
            "command or SQL execution by anyone able to trigger a DAG run."
        ),
        remediation=(
            "Pass dag_run.conf parameters via environment variables or strict "
            "Python allowlist validators and parameterized SQL queries."
        ),
    ),
    DataRule(
        rule_id="DATA-002",
        title="Unauthenticated ETL / Spark / BI Console Access",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1190",
        category="Authentication",
        description=(
            "Disabling authentication in Airflow (authenticate = False), Spark "
            "(spark.authenticate false), or granting PUBLIC_ROLE_LIKE = Admin in "
            "Superset exposes pipeline execution and sensitive datasets."
        ),
        remediation=(
            "Enable RBAC/SSO authentication on Airflow, Spark, Superset, and "
            "Metabase, and bind internal UIs to private networks."
        ),
    ),
    DataRule(
        rule_id="DATA-003",
        title="Hardcoded Data Warehouse, Databricks, or ETL Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Embedding literal passwords or Databricks personal access tokens "
            "(dapi*) in dbt profiles.yml, Airflow configs, or ETL scripts leaks "
            "warehouse credentials in version control."
        ),
        remediation=(
            "Use dbt env_var('...') macros, Airflow secrets backends, or "
            "short-lived OIDC/workload identity federation."
        ),
    ),
    DataRule(
        rule_id="DATA-004",
        title="Over-Privileged Data Warehouse Role (ACCOUNTADMIN / Superuser)",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre_attack="T1078",
        category="Least Privilege",
        description=(
            "Configuring dbt or ETL jobs with Snowflake ACCOUNTADMIN/SECURITYADMIN "
            "or BigQuery roles/bigquery.admin expands blast radius to full "
            "organization data exfiltration and deletion."
        ),
        remediation=(
            "Create dedicated least-privilege transform/loader roles scoped only "
            "to target schemas and tables."
        ),
    ),
    DataRule(
        rule_id="DATA-005",
        title="Public Data Warehouse Dataset or External Stage Exposure",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre_attack="T1530",
        category="Data Exposure",
        description=(
            "Granting BigQuery allUsers/allAuthenticatedUsers or Snowflake "
            "GRANT ... TO ROLE PUBLIC exposes analytics tables to unauthorized "
            "or anonymous principals."
        ),
        remediation=(
            "Revoke PUBLIC / allUsers grants and enforce explicit group-based "
            "RBAC and row/column access policies."
        ),
    ),
    DataRule(
        rule_id="DATA-006",
        title="Unencrypted Spark, Warehouse, or BI Transport",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description=(
            "Setting spark.ssl.enabled false, spark.network.crypto.enabled false, "
            "or sslmode: disable transmits shuffle blocks and warehouse data in "
            "cleartext."
        ),
        remediation=(
            "Enable TLS/RPC encryption across Spark shuffle/UI and require "
            "sslmode=verify-full for warehouse connections."
        ),
    ),
    DataRule(
        rule_id="DATA-007",
        title="Airflow Sensitive Variable Masking Disabled",
        severity="HIGH",
        cwe="CWE-311",
        mitre_attack="T1530",
        category="Secrets Hygiene",
        description=(
            "Setting hide_sensitive_var_conn_fields = False exposes connection "
            "passwords and API keys in Airflow UI and task logs."
        ),
        remediation=(
            "Set hide_sensitive_var_conn_fields = True and configure a strong "
            "Fernet key stored in an external secrets manager."
        ),
    ),
    DataRule(
        rule_id="DATA-008",
        title="Unsafe Deserialization or Arbitrary Template Execution in Analytics",
        severity="HIGH",
        cwe="CWE-94",
        mitre_attack="T1059",
        category="Code Execution",
        description=(
            "Using cloudpickle.loads/dill.loads on untrusted data or enabling "
            "unsafe Superset template execution (ENABLE_TEMPLATE_PROCESSING=True) "
            "can lead to server-side RCE."
        ),
        remediation=(
            "Avoid pickle/cloudpickle/dill for untrusted payloads and restrict "
            "Jinja template macros in BI tools to audited, read-only helpers."
        ),
    ),
    DataRule(
        rule_id="DATA-009",
        title="Unmasked PII Exported to External Stage / Bucket",
        severity="HIGH",
        cwe="CWE-200",
        mitre_attack="T1530",
        category="Data Privacy",
        description=(
            "Executing COPY INTO @stage or UNLOAD with raw PII columns (ssn, "
            "credit_card, dob, email) without masking/tokenization risks "
            "downstream data leakage."
        ),
        remediation=(
            "Apply dynamic data masking, SHA-256 salted hashing, or column "
            "exclusion before unloading data to external object storage."
        ),
    ),
    DataRule(
        rule_id="DATA-010",
        title="Default BI/ETL Secret Key or Example DAGs Enabled in Production",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1190",
        category="Configuration Hygiene",
        description=(
            "Leaving Superset CHANGE_ME_TO_A_COMPLEX_RANDOM_SECRET, Airflow "
            "temporary_key, or load_examples = True enables session forgery and "
            "unnecessary attack surface."
        ),
        remediation=(
            "Set a high-entropy random secret key via environment variables and "
            "set load_examples = False in production."
        ),
    ),
    DataRule(
        rule_id="DATA-011",
        title="ETL / Spark / BI Audit & Event Logging Disabled",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562",
        category="Observability & Audit",
        description=(
            "Disabling spark.eventLog.enabled or audit_log_enabled removes "
            "forensic visibility into unauthorized queries and data exports."
        ),
        remediation=(
            "Enable Spark event logging, warehouse query history, and BI audit "
            "logs with immutable retention."
        ),
    ),
    DataRule(
        rule_id="DATA-012",
        title="Unbounded Data Warehouse Query Timeout or Cost Limit",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T1499",
        category="Availability & Cost",
        description=(
            "Setting STATEMENT_TIMEOUT_IN_SECONDS = 0, maximum_bytes_billed = 0, "
            "or execution_timeout = None permits runaway queries and cloud "
            "billing exhaustion."
        ),
        remediation=(
            "Enforce bounded query timeouts, BigQuery maximum_bytes_billed caps, "
            "and Airflow task execution_timeout limits."
        ),
    ),
)

_RULE_BY_ID: Dict[str, DataRule] = {r.rule_id: r for r in DATA_RULES}

_DATA_FILENAME_HINTS = (
    "airflow",
    "dag",
    "profiles.yml",
    "dbt_project",
    "spark",
    "snowflake",
    "bigquery",
    "databricks",
    "superset",
    "metabase",
    "redshift",
    "etl",
    "warehouse",
    "pipeline",
)

_DATA_EXTENSIONS = {
    ".py",
    ".yml",
    ".yaml",
    ".sql",
    ".cfg",
    ".conf",
    ".ini",
    ".json",
    ".env",
    ".properties",
}

_RE_DAG_INJECTION = re.compile(
    r"(?:bash_command|sql)\s*=\s*[^\n]*\{\{\s*dag_run\.conf",
    re.IGNORECASE,
)

_RE_UNAUTH_ETL_UI = re.compile(
    r"(?:^\s*authenticate\s*=\s*False\b|"
    r"^\s*spark\.authenticate\s+false\b|"
    r"\bPUBLIC_ROLE_LIKE\s*=\s*[\"']Admin[\"'])",
    re.IGNORECASE,
)

_RE_WAREHOUSE_SECRET = re.compile(
    r"(?:dapi[0-9a-f]{24,}|"
    r"\b(?:SNOWFLAKE_PASSWORD|REDSHIFT_PASSWORD|DATABRICKS_TOKEN)\s*[:=]\s*[\"'][^\"'\s]{6,}[\"']|"
    r"^\s*password\s*:\s*(?!\{\{\s*env_var)[\"']?[A-Za-z0-9!@#$%^&*_+=.-]{6,}[\"']?\s*$)",
    re.IGNORECASE,
)

_RE_OVERPRIV_ROLE = re.compile(
    r"(?:\brole\s*[:=]\s*[\"']?(?:ACCOUNTADMIN|SECURITYADMIN|ORGADMIN)[\"']?\b|"
    r"\broles/bigquery\.admin\b)",
    re.IGNORECASE,
)

_RE_PUBLIC_DATASET = re.compile(
    r"(?:\b(?:allUsers|allAuthenticatedUsers)\b|"
    r"\bGRANT\s+(?:SELECT|ALL|USAGE)\b[^\n;]*\bTO\s+ROLE\s+PUBLIC\b)",
    re.IGNORECASE,
)

_RE_UNENCRYPTED_DATA = re.compile(
    r"(?:\bspark\.(?:ssl\.enabled|network\.crypto\.enabled)\s+(?:false|0)\b|"
    r"\bsslmode\s*[:=]\s*[\"']?disable[\"']?\b|"
    r"\binsecure_mode\s*[:=]\s*true\b)",
    re.IGNORECASE,
)

_RE_HIDE_VARS_OFF = re.compile(
    r"\bhide_sensitive_var_conn_fields\s*=\s*False\b",
    re.IGNORECASE,
)

_RE_UNSAFE_ANALYTICS_EXEC = re.compile(
    r"(?:\b(?:cloudpickle|dill)\.loads?\s*\(|"
    r"\bENABLE_TEMPLATE_PROCESSING\s*[:=]\s*True\b)",
    re.IGNORECASE,
)

_RE_UNMASKED_PII_EXPORT = re.compile(
    r"(?:\b(?:COPY\s+INTO|UNLOAD)\b[^\n;]*\b(?:ssn|credit_card|card_number|dob|passport_number)\b)",
    re.IGNORECASE,
)

_RE_DEFAULT_SECRET_OR_EXAMPLES = re.compile(
    r"(?:CHANGE_ME_TO_A_COMPLEX_RANDOM_SECRET|"
    r"\bwebserver_secret_key\s*=\s*temporary_key\b|"
    r"^\s*load_examples\s*=\s*True\b)",
    re.IGNORECASE,
)

_RE_AUDIT_LOG_OFF = re.compile(
    r"(?:\bspark\.eventLog\.enabled\s+false\b|"
    r"\baudit_log_enabled\s*[:=]\s*false\b)",
    re.IGNORECASE,
)

_RE_UNBOUNDED_QUERY = re.compile(
    r"(?:\bSTATEMENT_TIMEOUT_IN_SECONDS\s*=\s*0\b|"
    r"\bmaximum_bytes_billed\s*=\s*(?:0|None)\b|"
    r"\bexecution_timeout\s*=\s*None\b)",
    re.IGNORECASE,
)


def redact_evidence(text: str, max_len: int = 160) -> str:
    """Redact warehouse passwords and Databricks tokens from evidence lines."""
    def _repl(match: re.Match[str]) -> str:
        if match.group(1):
            return f"{match.group(1)}***REDACTED***{match.group(3)}"
        return "***REDACTED_DATABRICKS_TOKEN***"

    redacted = SECRET_REDACT_REGEX.sub(_repl, text.strip())
    if len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped
        or stripped.startswith("#")
        or stripped.startswith("--")
        or stripped.startswith("//")
    )


def _is_data_candidate(path: Path) -> bool:
    name_lower = path.name.lower()
    if any(hint in name_lower for hint in _DATA_FILENAME_HINTS):
        return path.suffix.lower() in _DATA_EXTENSIONS or name_lower.startswith(".env")
    full_lower = str(path).lower()
    if any(seg in full_lower for seg in ("dags", "dbt", "spark", "superset", "airflow", "etl", "warehouse")):
        return path.suffix.lower() in _DATA_EXTENSIONS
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


class DataPipelineWarehouseAuditor:
    """Static Red Team auditor for data warehouses, ETL pipelines, and BI platforms."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _make_finding(
        self, rule_id: str, file_path: str, line_number: int, evidence: str
    ) -> DataFinding:
        rule = _RULE_BY_ID[rule_id]
        return DataFinding(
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
        self, content: str, file_path: str = "etl_dag.py"
    ) -> List[DataFinding]:
        """Audit a single data warehouse, ETL, or BI configuration/code file."""
        findings: List[DataFinding] = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue

            if _RE_DAG_INJECTION.search(line):
                findings.append(self._make_finding("DATA-001", file_path, idx, line))

            if _RE_UNAUTH_ETL_UI.search(line):
                findings.append(self._make_finding("DATA-002", file_path, idx, line))

            if _RE_WAREHOUSE_SECRET.search(line):
                findings.append(self._make_finding("DATA-003", file_path, idx, line))

            if _RE_OVERPRIV_ROLE.search(line):
                findings.append(self._make_finding("DATA-004", file_path, idx, line))

            if _RE_PUBLIC_DATASET.search(line):
                findings.append(self._make_finding("DATA-005", file_path, idx, line))

            if _RE_UNENCRYPTED_DATA.search(line):
                findings.append(self._make_finding("DATA-006", file_path, idx, line))

            if _RE_HIDE_VARS_OFF.search(line):
                findings.append(self._make_finding("DATA-007", file_path, idx, line))

            if _RE_UNSAFE_ANALYTICS_EXEC.search(line):
                findings.append(self._make_finding("DATA-008", file_path, idx, line))

            if _RE_UNMASKED_PII_EXPORT.search(line):
                findings.append(self._make_finding("DATA-009", file_path, idx, line))

            if _RE_DEFAULT_SECRET_OR_EXAMPLES.search(line):
                findings.append(self._make_finding("DATA-010", file_path, idx, line))

            if _RE_AUDIT_LOG_OFF.search(line):
                findings.append(self._make_finding("DATA-011", file_path, idx, line))

            if _RE_UNBOUNDED_QUERY.search(line):
                findings.append(self._make_finding("DATA-012", file_path, idx, line))

        return self._deduplicate(findings)

    def _deduplicate(self, findings: List[DataFinding]) -> List[DataFinding]:
        seen = set()
        unique: List[DataFinding] = []
        for f in findings:
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                unique.append(f)
        return unique

    def audit_directory(self, target_dir: str | os.PathLike[str]) -> DataAuditReport:
        """Recursively scan a directory for data warehouse, ETL, and BI files."""
        root = Path(target_dir)
        all_findings: List[DataFinding] = []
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
                    if not _is_data_candidate(fpath):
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
        self, target: str, scanned_files: int, findings: List[DataFinding]
    ) -> DataAuditReport:
        unique = self._deduplicate(findings)
        raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in unique)
        risk_score = min(100, raw_score)
        grade = _compute_grade(risk_score)

        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in unique:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return DataAuditReport(
            target=target,
            scanned_files=scanned_files,
            findings=unique,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_data_pipeline_warehouse(target: str | os.PathLike[str]) -> DataAuditReport:
    """Convenience entrypoint to audit a data warehouse / ETL file or directory."""
    return DataPipelineWarehouseAuditor().audit_directory(target)
