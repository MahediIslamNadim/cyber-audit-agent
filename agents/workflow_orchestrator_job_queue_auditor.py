"""RT-88: Workflow Orchestrator, Job Queue & Distributed Cron Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for Apache Airflow, Celery,
Flower, Prefect, Temporal, Dagster, Sidekiq, and BullMQ deployments.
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
        ".env",
        ".tf",
        ".hcl",
        ".sh",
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
    r"(?i)(\b(?:airflow__core__fernet_key|airflow__webserver__secret_key|"
    r"fernet_key|celery_broker_url|prefect_api_key|temporal_api_key)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)
_URL_PASS_REDACT_RE = re.compile(r"((?:amqp|amqps|redis|rediss)://[^:/@\s]*:)([^@\s'\"]+)(@)")


@dataclass(frozen=True)
class WorkflowQueueRule:
    """Declarative rule definition for workflow orchestrator & job queue security auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class WorkflowQueueFinding:
    """Single deduplicated workflow orchestrator or job queue security finding."""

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
class WorkflowQueueAuditReport:
    """Aggregated report returned by WorkflowOrchestratorJobQueueAuditor."""

    target: str
    files_scanned: int
    findings: list[WorkflowQueueFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "WorkflowOrchestratorJobQueueAuditor",
            "rule_pack": "RT-88",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": dict(self.severity_counts),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Workflow Orchestrator & Distributed Job Queue Security Audit Report",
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
            lines.append("No workflow orchestrator or job queue security issues detected.")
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
                            "name": "cyber-audit-agent/WorkflowOrchestratorJobQueueAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


DEFAULT_RULES: tuple[WorkflowQueueRule, ...] = (
    WorkflowQueueRule(
        rule_id="WFQ-001",
        title="Unsafe Pickle / YAML Deserialization in Celery or Airflow XCom",
        severity="CRITICAL",
        cwe="CWE-502",
        mitre_attack="T1059",
        description=(
            "Enabling Python `pickle` or `yaml` task serialization in Celery or Airflow XCom "
            "allows anyone with broker write access to achieve instant worker RCE."
        ),
        remediation="Enforce `task_serializer = 'json'`, `accept_content = ['json']`, and `enable_xcom_pickling = False`.",
        pattern=re.compile(
            r"(?i)(?:\b(?:CELERY_)?(?:task_serializer|result_serializer)\s*[:=]\s*['\"](?:pickle|yaml)['\"]|"
            r"\b(?:CELERY_)?accept_content\s*[:=]\s*\[[^\]\n]*['\"](?:pickle|yaml)['\"]|"
            r"\benable_xcom_pickling\s*[:=]\s*true\b)"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-002",
        title="Unauthenticated Workflow Orchestrator or Queue Dashboard",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1190",
        description=(
            "Disabling authentication on Airflow, Temporal, Celery Flower, or BullBoard "
            "exposes DAG triggers, worker secrets, and arbitrary task execution."
        ),
        remediation="Enable RBAC/SSO authentication on Airflow, Temporal, Flower, and BullBoard UIs.",
        pattern=re.compile(
            r"(?i)(?:\bAIRFLOW__WEBSERVER__RBAC\s*[:=]\s*false\b|"
            r"\bauthenticate\s*[:=]\s*false\b|"
            r"\btemporal_?auth_?enabled\s*[:=]\s*false\b|"
            r"\bbull_?board_?auth\s*[:=]\s*false\b)"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-003",
        title="Hardcoded Airflow Fernet Key, Secret Key, or Broker Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "Hardcoded Airflow Fernet/webserver keys or broker URLs with embedded passwords "
            "allow decrypting all stored Airflow Connections/Variables and hijacking task queues."
        ),
        remediation="Load Fernet keys and broker credentials strictly from KMS/Vault or runtime env vars.",
        pattern=re.compile(
            r"(?i)(?:\b(?:AIRFLOW__CORE__FERNET_KEY|AIRFLOW__WEBSERVER__SECRET_KEY|"
            r"fernet_key|PREFECT_API_KEY|TEMPORAL_API_KEY)\s*[:=]\s*['\"]?[A-Za-z0-9_.:/+= -]{12,}['\"]?|"
            r"(?:amqp|redis)://[^:/@\s]*:[^@\s'\"]{4,}@(?!localhost\b|127\.0\.0\.1\b))"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-004",
        title="Airflow BashOperator Command Injection via dag_run.conf",
        severity="CRITICAL",
        cwe="CWE-78",
        mitre_attack="T1059.004",
        description=(
            "Interpolating untrusted `dag_run.conf` parameters directly into Airflow "
            "`BashOperator` shell commands enables arbitrary OS command execution on workers."
        ),
        remediation="Pass parameters via sanitized Python callables or strict allowlisted environment variables.",
        pattern=re.compile(
            r"(?i)\bbash_command\s*=\s*[^\n]*dag_run\.conf\b"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-005",
        title="Cleartext Broker or Workflow Engine Transport (No TLS)",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "Disabling TLS on Celery brokers (`broker_use_ssl = False`), Temporal gRPC, "
            "or connecting over cleartext `redis://`/`amqp://` exposes task payloads in transit."
        ),
        remediation="Enforce `amqps://`/`rediss://` and mTLS for all broker and Temporal connections.",
        pattern=re.compile(
            r"(?i)(?:\bbroker_use_ssl\s*[:=]\s*false\b|"
            r"\btemporal_?tls_?enabled\s*[:=]\s*false\b|"
            r"\bcelery_broker_url\s*[:=]\s*['\"](?:redis|amqp)://(?!localhost\b|127\.0\.0\.1\b))"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-006",
        title="Airflow expose_config Enabled (Leaks Secrets & DB URIs)",
        severity="HIGH",
        cwe="CWE-200",
        mitre_attack="T1552",
        description=(
            "Setting `expose_config = True` in Airflow exposes `airflow.cfg` (including "
            "database strings and secret settings) in the web UI."
        ),
        remediation="Set `expose_config = False` (or `non-sensitive-only`) in production Airflow.",
        pattern=re.compile(
            r"(?i)(?:\bexpose_config\s*[:=]\s*true\b|"
            r"\bAIRFLOW__WEBSERVER__EXPOSE_CONFIG\s*[:=]\s*true\b)"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-007",
        title="Disabled DAG Integrity / Git-Sync TLS Verification",
        severity="HIGH",
        cwe="CWE-345",
        mitre_attack="T1195",
        description=(
            "Disabling DAG signature verification or Git-Sync SSL verification lets an "
            "attacker inject malicious DAG Python files executed automatically by the scheduler."
        ),
        remediation="Enforce signed commits/DAG verification and strict TLS verification on Git-Sync.",
        pattern=re.compile(
            r"(?i)(?:\bdag_?signature_?check\s*[:=]\s*false\b|"
            r"\ballow_?untrusted_?dags\s*[:=]\s*true\b|"
            r"\bgit_?sync_?verify_?ssl\s*[:=]\s*false\b)"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-008",
        title="Distributed Queue Worker Running as Root (C_FORCE_ROOT)",
        severity="HIGH",
        cwe="CWE-250",
        mitre_attack="T1068",
        description=(
            "Running Celery or workflow workers with `C_FORCE_ROOT=1` or as root escalates "
            "any task-level vulnerability to full host compromise."
        ),
        remediation="Run workers under a dedicated unprivileged OS user and remove `C_FORCE_ROOT`.",
        pattern=re.compile(
            r"(?i)(?:\bC_FORCE_ROOT\s*[:=]\s*['\"]?(?:1|true|yes)['\"]?\b|"
            r"\brun_?worker_?as_?root\s*[:=]\s*true\b)"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-009",
        title="Unbounded Task Execution Timeout or Concurrency Limits",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre_attack="T1499",
        description=(
            "Disabling task execution timeouts (`task_time_limit = None`, `execution_timeout=None`) "
            "or concurrency caps lets stuck or malicious jobs starve the entire worker pool."
        ),
        remediation="Set explicit `task_time_limit`, `task_soft_time_limit`, and per-queue concurrency caps.",
        pattern=re.compile(
            r"(?i)(?:\btask_time_limit\s*[:=]\s*(?:None|null|0)\b|"
            r"\bexecution_timeout\s*[:=]\s*(?:None|null)\b|"
            r"\bworker_?concurrency_?limit\s*[:=]\s*false\b)"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-010",
        title="Unencrypted Workflow Payloads or Cleartext Secrets in Task Arguments",
        severity="HIGH",
        cwe="CWE-312",
        mitre_attack="T1552",
        description=(
            "Passing raw passwords/secrets into task arguments (`delay`/`apply_async`/`xcom_push`) "
            "or disabling Temporal payload encryption persists secrets in broker and history DBs."
        ),
        remediation="Enable Temporal Data Converter encryption and pass opaque secret references instead of values.",
        pattern=re.compile(
            r"(?i)(?:\bencrypt_?workflow_?payload\s*[:=]\s*false\b|"
            r"\b(?:delay|apply_async|xcom_push)\s*\([^)\n]*(?:password\s*=|secret_?key\s*=|api_?token\s*=))"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-011",
        title="Workflow / Queue Control Plane Bound to Wildcard 0.0.0.0",
        severity="HIGH",
        cwe="CWE-668",
        mitre_attack="T1190",
        description=(
            "Binding Celery Flower, Prefect API, or Airflow webserver directly to `0.0.0.0` "
            "without an authenticating reverse proxy exposes internal job control planes."
        ),
        remediation="Bind control-plane services to `127.0.0.1` behind an authenticated TLS reverse proxy.",
        pattern=re.compile(
            r"(?i)(?:\bflower\b[^\n]*--address\s*=\s*0\.0\.0\.0\b|"
            r"\bPREFECT_SERVER_API_HOST\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?\b|"
            r"\bwebserver_?host\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?\b)"
        ),
    ),
    WorkflowQueueRule(
        rule_id="WFQ-012",
        title="Disabled Workflow Execution Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.008",
        description=(
            "Disabling Airflow or distributed workflow audit logging blinds security teams "
            "to unauthorized DAG edits, manual triggers, and secret access."
        ),
        remediation="Enable immutable audit logging for DAG mutations, task triggers, and variable reads.",
        pattern=re.compile(
            r"(?i)(?:\bairflow_?audit_?log\s*[:=]\s*false\b|"
            r"\bworkflow_?audit_?enabled\s*[:=]\s*false\b|"
            r"\bjob_?queue_?audit_?log\s*[:=]\s*false\b)"
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    redacted = line.strip()
    redacted = _URL_PASS_REDACT_RE.sub(r"\1[REDACTED]\3", redacted)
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
    if ext in {".py", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".rb", ".tf", ".hcl", ".env", ".sh"}:
        return stripped.startswith("#") or stripped.startswith("//")
    return False


def _score_and_grade(findings: Iterable[WorkflowQueueFinding]) -> tuple[int, str, dict[str, int]]:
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


class WorkflowOrchestratorJobQueueAuditor:
    """Static Red Team auditor for workflow orchestrators and distributed job queues."""

    def __init__(self, rules: Iterable[WorkflowQueueRule] = DEFAULT_RULES) -> None:
        self.rules: tuple[WorkflowQueueRule, ...] = tuple(rules)

    def audit_file(self, file_path: str | Path, root: Path | None = None) -> list[WorkflowQueueFinding]:
        path = Path(file_path)
        if not path.is_file():
            return []
        ext = path.suffix.lower()
        rel_path = str(path.relative_to(root)) if root else path.name
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        findings: list[WorkflowQueueFinding] = []
        seen_fingerprints: set[str] = set()
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            if _is_comment_line(raw_line, ext):
                continue
            for rule in self.rules:
                if rule.pattern.search(raw_line):
                    finding = WorkflowQueueFinding(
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

    def audit_path(self, target: str | Path) -> WorkflowQueueAuditReport:
        target_path = Path(target)
        findings: list[WorkflowQueueFinding] = []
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
        return WorkflowQueueAuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=findings,
            risk_score=score,
            grade=grade,
            severity_counts=counts,
        )
