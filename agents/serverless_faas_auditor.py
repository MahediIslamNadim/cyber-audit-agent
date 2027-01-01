"""RT-73: Serverless, FaaS, Edge Workers & Event-Driven Cloud Function Security Auditor.

Deterministic static Red Team auditor for AWS SAM / Lambda (`template.yaml`),
Serverless Framework (`serverless.yml`), Cloudflare Workers (`wrangler.toml`),
Vercel (`vercel.json`), Netlify (`netlify.toml`), Google Cloud Functions,
Azure Functions (`function.json`, `host.json`), and Lambda/Worker handler code.
Detects wildcard IAM execution roles, unauthenticated public function URLs and
HTTP triggers, event-driven command/code injection, hardcoded secrets in
function environment blocks, wildcard CORS, EOL/deprecated runtimes, handler
SSRF, unencrypted env vars, warm-container `/tmp` secret leakage, missing
concurrency/timeout bounds (Denial-of-Wallet), disabled tracing/logging, and
disabled Dead-Letter Queues (DLQs).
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
    r'((?:DB_PASSWORD|API_SECRET|JWT_SECRET|STRIPE_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|DATABASE_PASSWORD|ADMIN_TOKEN)\s*[:=]\s*["\']?)([^\s"\';,#]{4,})(["\']?)',
    re.IGNORECASE,
)


@dataclass
class ServerlessRule:
    """Metadata for a single Serverless / FaaS / Edge Worker security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class ServerlessFinding:
    """A single deduplicated Serverless / FaaS security finding."""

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
class ServerlessAuditReport:
    """Aggregated Serverless, FaaS & Edge Worker security audit report."""

    target: str
    scanned_files: int
    findings: List[ServerlessFinding] = field(default_factory=list)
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
            "# Serverless, FaaS & Edge Worker Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No serverless, FaaS, or edge worker security issues detected.")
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
                            "name": "cyber-audit-agent/serverless-faas-auditor",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/MahediIslamNadim/cyber-audit-agent",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, ServerlessRule] = {
    "SLS-001": ServerlessRule(
        rule_id="SLS-001",
        title="Over-Privileged Wildcard Function IAM Role",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre_attack="T1078.004",
        category="IAM & Least Privilege",
        description=(
            "Granting wildcard IAM actions (`Action: \"*\"`, `iam:*`, `*:*`) or "
            "unrestricted `Resource: \"*\"` to a serverless function allows any "
            "function compromise to escalate across the entire cloud account."
        ),
        remediation=(
            "Assign a dedicated least-privilege execution role per function scoped "
            "to exact resource ARNs and minimal API actions."
        ),
    ),
    "SLS-002": ServerlessRule(
        rule_id="SLS-002",
        title="Unauthenticated Public Function URL or HTTP Trigger",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1190",
        category="Authentication & Exposure",
        description=(
            "Exposing a Lambda Function URL with `AuthType: NONE`, Azure Function "
            "`authLevel: \"anonymous\"`, or GCP `--allow-unauthenticated` lets "
            "anyone invoke backend logic and drive compute/data abuse."
        ),
        remediation=(
            "Require `AuthType: AWS_IAM`, API Gateway JWT/Cognito authorizers, "
            "Azure `function`/`admin` authLevel, or GCP IAM invoker bindings."
        ),
    ),
    "SLS-003": ServerlessRule(
        rule_id="SLS-003",
        title="Event-Driven Command or Code Injection in Serverless Handler",
        severity="CRITICAL",
        cwe="CWE-78",
        mitre_attack="T1059",
        category="Event Injection",
        description=(
            "Passing untrusted `event` / `Records` / `req` payload data into "
            "`subprocess(..., shell=True)`, `os.system`, `execSync`, or `eval` "
            "enables remote code execution and execution-role credential theft."
        ),
        remediation=(
            "Validate event schemas strictly (Pydantic/Zod), avoid shell invocation "
            "(`shell=False` with argument arrays), and never pass event data to `eval`."
        ),
    ),
    "SLS-004": ServerlessRule(
        rule_id="SLS-004",
        title="Hardcoded Secrets in Serverless Environment Configuration",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Embedding literal `DB_PASSWORD`, `API_SECRET`, `JWT_SECRET`, or "
            "`PRIVATE_KEY` values in `serverless.yml`, `template.yaml`, or "
            "`wrangler.toml` exposes credentials in version control and function metadata."
        ),
        remediation=(
            "Store secrets in AWS Secrets Manager / SSM Parameter Store, Cloudflare "
            "Worker Secrets (`wrangler secret put`), or GCP Secret Manager."
        ),
    ),
    "SLS-005": ServerlessRule(
        rule_id="SLS-005",
        title="Wildcard CORS on Serverless Function or API Gateway",
        severity="HIGH",
        cwe="CWE-942",
        mitre_attack="T1190",
        category="API & Edge Exposure",
        description=(
            "Allowing wildcard CORS (`AllowOrigins: [\"*\"]`, `origin: \"*\"`, or "
            "`Access-Control-Allow-Origin: *`) enables untrusted web origins to "
            "interact with serverless endpoints from victim browsers."
        ),
        remediation=(
            "Restrict CORS to an explicit allowlist of trusted frontend origins."
        ),
    ),
    "SLS-006": ServerlessRule(
        rule_id="SLS-006",
        title="Deprecated or End-of-Life Serverless Runtime",
        severity="HIGH",
        cwe="CWE-1104",
        mitre_attack="T1195",
        category="Runtime Hygiene",
        description=(
            "Running functions on deprecated runtimes (`python3.7`, `python3.8`, "
            "`nodejs14.x`, `nodejs16.x`, `dotnetcore3.1`, `ruby2.7`) leaves the "
            "execution environment without security patches."
        ),
        remediation=(
            "Upgrade to a currently supported LTS runtime (e.g., `python3.12`, "
            "`nodejs20.x` / `nodejs22.x`)."
        ),
    ),
    "SLS-007": ServerlessRule(
        rule_id="SLS-007",
        title="Potential SSRF via Unvalidated Event URL Fetch in Handler",
        severity="HIGH",
        cwe="CWE-918",
        mitre_attack="T1190",
        category="Event Injection",
        description=(
            "Fetching URLs sourced directly from `event[...]` or `req.body` "
            "without host/IP allowlisting enables SSRF against internal VPC "
            "services or cloud metadata endpoints."
        ),
        remediation=(
            "Validate outbound URLs against a strict HTTPS domain allowlist and "
            "block private/link-local IP ranges before issuing requests."
        ),
    ),
    "SLS-008": ServerlessRule(
        rule_id="SLS-008",
        title="Unencrypted Function Environment Variables / Missing KMS Key",
        severity="HIGH",
        cwe="CWE-311",
        mitre_attack="T1530",
        category="Data-at-Rest Protection",
        description=(
            "Leaving `kmsKeyArn` unset/empty or setting `encrypt_env: false` "
            "weakens protection of sensitive runtime configuration."
        ),
        remediation=(
            "Encrypt sensitive function environment variables with a dedicated "
            "customer-managed KMS key (`KmsKeyArn`)."
        ),
    ),
    "SLS-009": ServerlessRule(
        rule_id="SLS-009",
        title="Warm-Container `/tmp` Sensitive File Persistence Risk",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1530",
        category="Execution Isolation",
        description=(
            "Writing credentials, tokens, or private keys to `/tmp/` in serverless "
            "handlers risks cross-invocation data leakage across reused warm containers."
        ),
        remediation=(
            "Keep secrets in memory only, or use ephemeral per-invocation temp "
            "files that are deterministically wiped in a `finally` block."
        ),
    ),
    "SLS-010": ServerlessRule(
        rule_id="SLS-010",
        title="Missing Concurrency Cap or Excessive Timeout (Denial-of-Wallet)",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T1499",
        category="Availability & Cost Protection",
        description=(
            "Configuring maximum 15-minute timeouts (`timeout: 900`) or disabling "
            "reserved concurrency (`reservedConcurrency: 0`) exposes serverless "
            "accounts to Denial-of-Wallet billing spikes and concurrency starvation."
        ),
        remediation=(
            "Set tight function timeouts (e.g., `10`–`30` seconds) and configure "
            "explicit `ReservedConcurrentExecutions` / rate limits."
        ),
    ),
    "SLS-011": ServerlessRule(
        rule_id="SLS-011",
        title="Serverless Distributed Tracing or Execution Logging Disabled",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.001",
        category="Auditability & Observability",
        description=(
            "Disabling X-Ray/OpenTelemetry tracing (`tracing: false`, `ActiveTracing: false`) "
            "or setting `logRetentionInDays: 0` / `disableLogs: true` blinds incident "
            "response during serverless intrusions."
        ),
        remediation=(
            "Enable active tracing (`Tracing: Active`) and retain structured JSON "
            "execution logs for at least 30–90 days."
        ),
    ),
    "SLS-012": ServerlessRule(
        rule_id="SLS-012",
        title="Missing Dead-Letter Queue (DLQ) on Async Serverless Function",
        severity="MEDIUM",
        cwe="CWE-755",
        mitre_attack="T1499",
        category="Resilience & Error Handling",
        description=(
            "Disabling Dead-Letter Queues (`deadLetterConfig: null`, `dlq_enabled: false`, "
            "`onError: null`) silently drops failed asynchronous events and hides "
            "poison-pill exploitation attempts."
        ),
        remediation=(
            "Attach an encrypted SQS/SNS Dead-Letter Queue or `OnFailure` destination "
            "with alerting on failed invocations."
        ),
    ),
}


SLS_FILE_KEYWORDS = (
    "serverless",
    "wrangler",
    "vercel",
    "netlify",
    "lambda",
    "function",
    "worker",
    "sam",
    "template",
    "cloudbuild",
    "faas",
    "handler",
)

SLS_EXTENSIONS = {".yml", ".yaml", ".toml", ".json", ".py", ".js", ".ts"}

CONTENT_MARKERS = re.compile(
    r"(?i)(?:AWS::Serverless::Function|serverless\.yml|iamRoleStatements|AuthType:|"
    r"authLevel|wrangler|lambda_handler|exports\.handler|allow-unauthenticated|"
    r"ReservedConcurrentExecutions|reservedConcurrency|deadLetterConfig|logRetentionInDays)"
)

PLACEHOLDER_VALUES = re.compile(
    r"(?i)^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|env\(|<[^>]+>|YOUR_|REPLACE_|EXAMPLE|REDACTED|\*{3,}|none|null|true|false|ssm:|secretsmanager:)$"
)


# Compiled rule regexes
_RE_SLS_001 = re.compile(
    r"(?i)(?:Action\s*:\s*(?:\[\s*)?[\"'](?:\*|\*:\*|iam:\*)[\"']|"
    r"actions?\s*[:=]\s*\[\s*[\"'](?:\*|\*:\*|iam:\*)[\"'])"
)

_RE_SLS_002 = re.compile(
    r"(?i)(?:\bAuthType\s*:\s*[\"']?NONE[\"']?\b|"
    r"\"authLevel\"\s*:\s*\"anonymous\"|"
    r"\bauthLevel\s*:\s*[\"']?anonymous[\"']?|"
    r"--allow-unauthenticated\b)"
)

_RE_SLS_003 = re.compile(
    r"(?i)(?:subprocess\.(?:run|Popen|call)\([^)]*shell\s*=\s*True|"
    r"(?:os\.system|execSync|eval)\s*\([^)]*(?:event|Records|req\.|request\.))"
)

_RE_SLS_004 = re.compile(
    r"(?i)(?:DB_PASSWORD|API_SECRET|JWT_SECRET|STRIPE_SECRET|WEBHOOK_SECRET|PRIVATE_KEY|DATABASE_PASSWORD|ADMIN_TOKEN)\s*[:=]\s*[\"']?([^\s\"';,#]+)[\"']?"
)

_RE_SLS_005 = re.compile(
    r"(?i)(?:(?:AllowOrigins|allow_origins|origin)\s*:\s*(?:\[\s*)?[\"']\*[\"']|"
    r"Access-Control-Allow-Origin[\"']?\s*[:=]\s*[\"']\*[\"'])"
)

_RE_SLS_006 = re.compile(
    r"(?i)\b(?:runtime|Runtime)\s*[:=]\s*[\"']?(?:python3\.[678]|nodejs1[246]\.x|dotnetcore3\.1|ruby2\.7|go1\.x)[\"']?"
)

_RE_SLS_007 = re.compile(
    r"(?i)(?:requests\.(?:get|post|request)|urllib\.request\.urlopen|fetch)\s*\(\s*(?:event\[|event\.get\(|req\.body|request\.)"
)

_RE_SLS_008 = re.compile(
    r"(?i)(?:\bkmsKeyArn\s*:\s*(?:null|\"\"|'')\b|"
    r"\bencrypt_env\s*[:=]\s*[\"']?false[\"']?|"
    r"\bplaintext_secrets\s*[:=]\s*[\"']?true[\"']?)"
)

_RE_SLS_009 = re.compile(
    r"(?i)(?:open\(\s*[\"']/tmp/[^\"']*(?:secret|token|key|cred|password)[^\"']*[\"']|"
    r"writeFileSync\(\s*[\"']/tmp/[^\"']*(?:secret|token|key|cred|password)[^\"']*[\"'])"
)

_RE_SLS_010 = re.compile(
    r"(?i)(?:\b(?:timeout|Timeout|timeoutSeconds)\s*[:=]\s*(?:900|[1-9]\d{3,})\b|"
    r"\b(?:reservedConcurrency|ReservedConcurrentExecutions)\s*[:=]\s*0\b)"
)

_RE_SLS_011 = re.compile(
    r"(?i)(?:\b(?:tracing|ActiveTracing)\s*[:=]\s*[\"']?false[\"']?|"
    r"\bTracing\s*:\s*[\"']?PassThrough[\"']?|"
    r"\blogRetentionInDays\s*[:=]\s*0\b|"
    r"\bdisableLogs\s*[:=]\s*[\"']?true[\"']?)"
)

_RE_SLS_012 = re.compile(
    r"(?i)(?:\b(?:deadLetterConfig|DeadLetterConfig|onError)\s*:\s*null\b|"
    r"\bdlq_enabled\s*[:=]\s*[\"']?false[\"']?)"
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
    return stripped.startswith(("#", "//", ";"))


def _compute_risk_and_grade(findings: List[ServerlessFinding]) -> Tuple[int, str]:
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


class ServerlessFaaSAuditor:
    """Static security auditor for Serverless, FaaS, Edge Workers & Cloud Functions."""

    def is_candidate_file(self, path: Path) -> bool:
        name_lower = path.name.lower()
        if any(kw in name_lower for kw in SLS_FILE_KEYWORDS):
            return True
        if path.suffix.lower() in SLS_EXTENSIONS:
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    return False
                head = path.read_text(encoding="utf-8", errors="ignore")[:8192]
                return bool(CONTENT_MARKERS.search(head))
            except OSError:
                return False
        return False

    def audit_content(self, content: str, file_path: str) -> List[ServerlessFinding]:
        findings: List[ServerlessFinding] = []
        seen: set[str] = set()
        lines = content.splitlines()

        def add_finding(rule_id: str, line_no: int, raw_line: str) -> None:
            rule = RULES[rule_id]
            evidence = _redact_evidence(raw_line)
            finding = ServerlessFinding(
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

            if _RE_SLS_001.search(line):
                add_finding("SLS-001", idx, line)

            if _RE_SLS_002.search(line):
                add_finding("SLS-002", idx, line)

            if _RE_SLS_003.search(line):
                add_finding("SLS-003", idx, line)

            m_sec = _RE_SLS_004.search(line)
            if m_sec:
                val = m_sec.group(1).strip()
                if len(val) >= 6 and not PLACEHOLDER_VALUES.match(val):
                    add_finding("SLS-004", idx, line)

            if _RE_SLS_005.search(line):
                add_finding("SLS-005", idx, line)

            if _RE_SLS_006.search(line):
                add_finding("SLS-006", idx, line)

            if _RE_SLS_007.search(line):
                add_finding("SLS-007", idx, line)

            if _RE_SLS_008.search(line):
                add_finding("SLS-008", idx, line)

            if _RE_SLS_009.search(line):
                add_finding("SLS-009", idx, line)

            if _RE_SLS_010.search(line):
                add_finding("SLS-010", idx, line)

            if _RE_SLS_011.search(line):
                add_finding("SLS-011", idx, line)

            if _RE_SLS_012.search(line):
                add_finding("SLS-012", idx, line)

        return findings

    def audit_file(self, path: Path, base_dir: Path | None = None) -> List[ServerlessFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> ServerlessAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[ServerlessFinding] = []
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

        return ServerlessAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_serverless_stack(target_path: str | Path) -> ServerlessAuditReport:
    """Convenience entrypoint for auditing a Serverless / FaaS directory or file."""
    return ServerlessFaaSAuditor().audit_directory(target_path)
