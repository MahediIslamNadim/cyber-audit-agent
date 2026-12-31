"""RT-68: Observability, SIEM, Logging & Telemetry Stack Security Auditor.

Deterministic static Red Team auditor for Prometheus, Alertmanager, Grafana,
OpenTelemetry Collector, Fluentd / Fluent Bit, Logstash, Vector, Datadog Agent,
Sentry, and Kibana / ELK configurations. Detects anonymous admin/unauthenticated
UIs, hardcoded SIEM/telemetry API keys and passwords, arbitrary command execution
in log pipelines, exposed Prometheus admin/lifecycle APIs and public OTel bindings,
PII/header leakage into error tracking and logs, plaintext telemetry transport,
disabled TLS certificate verification, default Grafana/Kibana secret keys,
unsigned plugins and unsanitized HTML, wildcard CORS, disabled audit logging or
short retention, and unbounded telemetry ingestion / sampling.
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
    r'((?:DD_API_KEY|SPLUNK_TOKEN|GF_SECURITY_ADMIN_PASSWORD|api_key|hec_token|bearer_token|admin_password|password|secret_key|encryptionKey)\s*[:=]\s*["\']?)([^\s"\';,#]{4,})(["\']?)',
    re.IGNORECASE,
)


@dataclass
class ObservabilityRule:
    """Metadata for a single observability/SIEM security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class ObservabilityFinding:
    """A single deduplicated observability/telemetry security finding."""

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
class ObservabilityAuditReport:
    """Aggregated observability, SIEM & telemetry stack security audit report."""

    target: str
    scanned_files: int
    findings: List[ObservabilityFinding] = field(default_factory=list)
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
            "# Observability, SIEM & Telemetry Stack Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No observability or telemetry security issues detected.")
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
                            "name": "cyber-audit-agent/observability-telemetry-auditor",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/MahediIslamNadim/cyber-audit-agent",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, ObservabilityRule] = {
    "OBS-001": ObservabilityRule(
        rule_id="OBS-001",
        title="Unauthenticated Observability/SIEM UI or Anonymous Admin Access",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1190",
        category="Authentication & Access Control",
        description=(
            "Grafana anonymous authentication (especially with Admin/Editor role) or "
            "disabled Kibana/SIEM security exposes dashboards, alerting rules, and "
            "underlying datasource queries to unauthenticated attackers."
        ),
        remediation=(
            "Disable anonymous access (`[auth.anonymous] enabled = false`), enforce SSO/OAuth "
            "or MFA-backed authentication, and enable `xpack.security.enabled: true`."
        ),
    ),
    "OBS-002": ObservabilityRule(
        rule_id="OBS-002",
        title="Hardcoded Observability/SIEM API Key, Token, or Admin Password",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Hardcoded Datadog API keys, Splunk HEC tokens, Grafana admin passwords, "
            "or Prometheus bearer/basic-auth credentials in configuration files allow "
            "unauthorized log injection, metric poisoning, or full SIEM takeover."
        ),
        remediation=(
            "Inject observability credentials via environment variables (`${VAR}`), "
            "secret files (`bearer_token_file` / `password_file`), or a secrets manager."
        ),
    ),
    "OBS-003": ObservabilityRule(
        rule_id="OBS-003",
        title="Arbitrary Command or Script Execution in Log/Telemetry Pipeline",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_attack="T1059",
        category="Pipeline Execution Security",
        description=(
            "Enabling Fluentd `@type exec`, Vector `type = \"exec\"`, or Logstash Ruby "
            "filters invoking OS commands (`system`/`exec`/`eval`/`IO.popen`) lets "
            "tampered logs or config drift trigger arbitrary command execution."
        ),
        remediation=(
            "Replace exec/shell plugins with native structured parsers, disable arbitrary "
            "Ruby OS calls in Logstash, and run log collectors with least-privilege users."
        ),
    ),
    "OBS-004": ObservabilityRule(
        rule_id="OBS-004",
        title="Exposed Prometheus Admin/Lifecycle API or Public Telemetry Collector",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre_attack="T1190",
        category="Network Exposure",
        description=(
            "Enabling `--web.enable-admin-api` or `--web.enable-lifecycle` in Prometheus, "
            "or binding OpenTelemetry/pprof receivers to `0.0.0.0` without authentication, "
            "allows attackers to delete TSDB series, trigger reloads, or flood telemetry."
        ),
        remediation=(
            "Remove `--web.enable-admin-api` and `--web.enable-lifecycle` in production, "
            "bind collectors to `127.0.0.1` or private interfaces, and require mTLS/auth."
        ),
    ),
    "OBS-005": ObservabilityRule(
        rule_id="OBS-005",
        title="PII or Auth Headers Leaked into Error Tracking or Logs",
        severity="HIGH",
        cwe="CWE-532",
        mitre_attack="T1552.001",
        category="Data Privacy & Scrubbing",
        description=(
            "Enabling Sentry `send_default_pii`, disabling Datadog argument scrubbing, "
            "or logging `Authorization`/`Cookie` headers leaks user PII and session "
            "tokens into centralized log stores and third-party SaaS platforms."
        ),
        remediation=(
            "Set `send_default_pii = False`, keep `scrub_args: true`, and configure "
            "redaction processors to strip Authorization, Cookie, password, and PII fields."
        ),
    ),
    "OBS-006": ObservabilityRule(
        rule_id="OBS-006",
        title="Unencrypted Telemetry Transport or Plaintext Remote Write",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description=(
            "Sending metrics, traces, or logs over plaintext HTTP (`insecure: true`, "
            "`tls Off`, or non-localhost `http://` remote_write/webhook endpoints) "
            "exposes operational telemetry and embedded tokens to network interception."
        ),
        remediation=(
            "Enforce TLS/mTLS (`insecure: false`, `tls On`, and `https://` endpoints) "
            "for all OpenTelemetry, Prometheus remote_write, Alertmanager, and log shippers."
        ),
    ),
    "OBS-007": ObservabilityRule(
        rule_id="OBS-007",
        title="Disabled TLS Certificate Verification in Telemetry Pipeline",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="Transport Security",
        description=(
            "Setting `insecure_skip_verify: true`, `ssl_verification_mode: none`, "
            "`tls.verify Off`, or `verify_ssl: false` allows man-in-the-middle attackers "
            "to intercept or spoof SIEM and metrics traffic."
        ),
        remediation=(
            "Enable strict TLS certificate verification and pin or trust your internal "
            "CA bundle via `ca_file` / `certificate_authorities`."
        ),
    ),
    "OBS-008": ObservabilityRule(
        rule_id="OBS-008",
        title="Default Observability Secret Key or Weak Admin Credentials",
        severity="HIGH",
        cwe="CWE-798",
        mitre_attack="T1078",
        category="Secrets Management",
        description=(
            "Using Grafana's default `secret_key = SW2YcwTIb9zpOOhoPsMm`, default "
            "`admin_password = admin`, or placeholder Kibana encryption keys enables "
            "credential stuffing and decryption of stored datasource secrets."
        ),
        remediation=(
            "Rotate to a cryptographically random 32+ byte secret key and strong unique "
            "admin password managed outside version control."
        ),
    ),
    "OBS-009": ObservabilityRule(
        rule_id="OBS-009",
        title="Unsigned Plugins, Unsanitized HTML, or Unsafe Dashboard Embedding",
        severity="HIGH",
        cwe="CWE-345",
        mitre_attack="T1195.002",
        category="Platform Hardening",
        description=(
            "Loading unsigned Grafana plugins (`allow_loading_unsigned_plugins`), "
            "disabling HTML sanitization (`disable_sanitize_html = true`), or enabling "
            "iframe embedding (`allow_embedding = true`) introduces XSS, clickjacking, "
            "and supply-chain code execution risks."
        ),
        remediation=(
            "Allow only cryptographically signed plugins, set `disable_sanitize_html = false`, "
            "and set `allow_embedding = false` unless strictly required with CSP frame-ancestors."
        ),
    ),
    "OBS-010": ObservabilityRule(
        rule_id="OBS-010",
        title="Overly Permissive Wildcard CORS on Telemetry/SIEM API",
        severity="MEDIUM",
        cwe="CWE-942",
        mitre_attack="T1190",
        category="Network Exposure",
        description=(
            "Wildcard CORS (`*`) on OpenTelemetry HTTP receivers, Kibana, or Grafana "
            "allows arbitrary third-party web pages to send forged telemetry or probe "
            "authenticated endpoints from victim browsers."
        ),
        remediation=(
            "Restrict `allowed_origins` / `server.cors.origin` to an explicit allowlist "
            "of trusted internal dashboard or application origins."
        ),
    ),
    "OBS-011": ObservabilityRule(
        rule_id="OBS-011",
        title="Security Audit Logging Disabled or Insufficient Retention",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.001",
        category="Auditability & Forensics",
        description=(
            "Disabling SIEM/dashboard audit logging (`audit.enabled: false`, `log_level: off`) "
            "or configuring ultra-short TSDB retention (`< 7d`) blinds incident response "
            "and makes attacker tamper detection impossible."
        ),
        remediation=(
            "Enable security audit logging (`audit.enabled: true`) and retain telemetry "
            "for at least 30–90 days in accordance with incident-response policies."
        ),
    ),
    "OBS-012": ObservabilityRule(
        rule_id="OBS-012",
        title="Unbounded Telemetry Ingestion or 100% Production Trace Sampling",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T1499",
        category="Availability & Resource Limits",
        description=(
            "Disabling Prometheus `sample_limit`/`target_limit` (`0`) or setting "
            "`traces_sample_rate: 1.0` enables cardinality-explosion DoS, collector OOM "
            "crashes, and runaway observability billing."
        ),
        remediation=(
            "Configure explicit `sample_limit` / `target_limit` caps, add an OpenTelemetry "
            "`memory_limiter` processor, and use bounded production trace sampling (e.g., 0.05–0.2)."
        ),
    ),
}


OBS_FILE_KEYWORDS = (
    "prometheus",
    "alertmanager",
    "grafana",
    "otel",
    "opentelemetry",
    "collector",
    "fluent",
    "logstash",
    "vector",
    "datadog",
    "sentry",
    "kibana",
    "loki",
    "tempo",
    "jaeger",
    "splunk",
    "telemetry",
    "observability",
    "monitoring",
    "siem",
    "datasource",
)

OBS_EXTENSIONS = {
    ".yml",
    ".yaml",
    ".ini",
    ".conf",
    ".cfg",
    ".toml",
    ".py",
    ".json",
    ".env",
    ".sh",
    ".service",
}

CONTENT_MARKERS = re.compile(
    r"(?i)(?:scrape_configs|alerting:|remote_write|\[auth\.anonymous\]|"
    r"grafana|xpack\.security|exporters:|receivers:|processors:|fluent|"
    r"logstash|sentry_sdk|send_default_pii|datadog|DD_API_KEY|splunk|"
    r"prometheus|otlp|traces_sample_rate|allow_loading_unsigned_plugins)"
)

PLACEHOLDER_VALUES = re.compile(
    r"(?i)^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|env\(|<[^>]+>|YOUR_|REPLACE_|EXAMPLE|DUMMY|REDACTED|\*{3,}|none|null|true|false)$"
)

WEAK_DEFAULTS = {"admin", "password", "grafana", "changeme", "123456", "default", "secret", "test"}


# Compiled rule regexes
_RE_OBS_001_LINE = re.compile(
    r"(?i)(?:GF_AUTH_ANONYMOUS_ENABLED\s*[:=]\s*[\"']?true[\"']?|"
    r"(?:xpack\.)?security\.enabled\s*[:=]\s*[\"']?false[\"']?|"
    r"org_role\s*[:=]\s*[\"']?Admin[\"']?)"
)
_RE_OBS_001_ANON_SECTION = re.compile(r"(?i)^\s*\[auth\.anonymous\]")
_RE_OBS_001_ENABLED_TRUE = re.compile(r"(?i)^\s*enabled\s*[:=]\s*[\"']?true[\"']?")

_RE_OBS_002 = re.compile(
    r"(?i)(?:DD_API_KEY|SPLUNK_TOKEN|GF_SECURITY_ADMIN_PASSWORD|api_key|hec_token|bearer_token|admin_password|password)\s*[:=]\s*[\"']?([^\s\"';,#]+)[\"']?"
)

_RE_OBS_003 = re.compile(
    r"(?i)(?:@type\s+exec(?:_filter)?\b|"
    r"\btype\s*=\s*[\"']exec[\"']|"
    r"ruby\s*\{[^}]*(?:system|exec|eval|IO\.popen|%x)|"
    r"code\s*=>\s*[\"'][^\"']*(?:system\(|exec\(|IO\.popen|eval\())"
)

_RE_OBS_004 = re.compile(
    r"(?i)(?:--web\.enable-admin-api\b|"
    r"--web\.enable-lifecycle\b|"
    r"endpoint\s*[:=]\s*[\"']?0\.0\.0\.0:(?:4317|4318|55679|1777)[\"']?)"
)

_RE_OBS_005 = re.compile(
    r"(?i)(?:send_default_pii\s*[:=]\s*[\"']?true[\"']?|"
    r"scrub_args\s*[:=]\s*[\"']?false[\"']?|"
    r"record_headers\s*[:=]\s*[\"']?true[\"']?|"
    r"(?:include_headers|log_headers)\s*[:=]\s*[^\n]*(?:Authorization|Cookie|X-Api-Key))"
)

_RE_OBS_006 = re.compile(
    r"(?i)(?:\binsecure\s*[:=]\s*[\"']?true[\"']?|"
    r"^\s*tls\s+off\b|"
    r"(?:url|endpoint|host)\s*[:=]\s*[\"']?http://(?!(?:localhost|127\.0\.0\.1|\[::1\]))[^\s\"']+|"
    r"\bscheme\s*[:=]\s*[\"']?http[\"']?\b)"
)

_RE_OBS_007 = re.compile(
    r"(?i)(?:insecure_skip_verify\s*[:=]\s*[\"']?true[\"']?|"
    r"ssl_verification_mode\s*[:=]\s*[\"']?none[\"']?|"
    r"tls\.verify\s+off\b|"
    r"skip_ssl_validation\s*[:=]\s*[\"']?true[\"']?|"
    r"verify_ssl\s*[:=]\s*[\"']?false[\"']?)"
)

_RE_OBS_008 = re.compile(
    r"(?i)(?:secret_key\s*[:=]\s*[\"']?SW2YcwTIb9zpOOhoPsMm[\"']?|"
    r"admin_password\s*[:=]\s*[\"']?(?:admin|password|grafana|changeme|123456)[\"']?(?:\s|$|#)|"
    r"xpack\.security\.encryptionKey\s*[:=]\s*[\"']?(?:changeme|default|secret|test)[\"']?(?:\s|$|#))"
)

_RE_OBS_009 = re.compile(
    r"(?i)(?:allow_loading_unsigned_plugins\s*[:=]\s*[\"']?[A-Za-z0-9_.*,-]+|"
    r"disable_sanitize_html\s*[:=]\s*[\"']?true[\"']?|"
    r"allow_embedding\s*[:=]\s*[\"']?true[\"']?)"
)

_RE_OBS_010 = re.compile(
    r"(?i)(?:allowed_origins|cors_allowed_origins|server\.cors\.origin|cors_allow_origin)\s*[:=]\s*(?:\[\s*)?[\"']?\*[\"']?"
)

_RE_OBS_011 = re.compile(
    r"(?i)(?:(?:audit_log_enabled|audit\.enabled|xpack\.security\.audit\.enabled)\s*[:=]\s*[\"']?false[\"']?|"
    r"--storage\.tsdb\.retention\.time=(?:0|[1-6]d|\d+h)\b|"
    r"log_level\s*[:=]\s*[\"']?(?:off|none)[\"']?\b)"
)

_RE_OBS_012 = re.compile(
    r"(?i)(?:(?:sample_limit|max_samples_per_send|target_limit)\s*[:=]\s*0\b|"
    r"traces_sample_rate\s*[:=]\s*1(?:\.0+)?(?:\s|,|\)|$))"
)


def _redact_evidence(snippet: str) -> str:
    """Redact sensitive tokens/passwords in evidence snippets."""
    cleaned = snippet.strip()
    if len(cleaned) > 180:
        cleaned = cleaned[:177] + "..."

    def _mask(match: re.Match[str]) -> str:
        prefix, secret, suffix = match.group(1), match.group(2), match.group(3)
        if PLACEHOLDER_VALUES.match(secret):
            return match.group(0)
        if secret.lower() in WEAK_DEFAULTS or secret == "SW2YcwTIb9zpOOhoPsMm":
            return match.group(0)
        return f"{prefix}[REDACTED]{suffix}"

    return SECRET_REDACT_REGEX.sub(_mask, cleaned)


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("#", "//", ";", "/*"))


def _compute_risk_and_grade(findings: List[ObservabilityFinding]) -> Tuple[int, str]:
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


class ObservabilityTelemetryAuditor:
    """Static security auditor for observability, SIEM, logging & telemetry stacks."""

    def is_candidate_file(self, path: Path) -> bool:
        name_lower = path.name.lower()
        if any(kw in name_lower for kw in OBS_FILE_KEYWORDS):
            return True
        if path.suffix.lower() in OBS_EXTENSIONS:
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    return False
                head = path.read_text(encoding="utf-8", errors="ignore")[:8192]
                return bool(CONTENT_MARKERS.search(head))
            except OSError:
                return False
        return False

    def audit_content(self, content: str, file_path: str) -> List[ObservabilityFinding]:
        findings: List[ObservabilityFinding] = []
        seen: set[str] = set()
        lines = content.splitlines()

        in_anon_section = False

        def add_finding(rule_id: str, line_no: int, raw_line: str) -> None:
            rule = RULES[rule_id]
            evidence = _redact_evidence(raw_line)
            finding = ObservabilityFinding(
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
            stripped = line.strip()
            if not stripped:
                continue

            if stripped.startswith("[") and stripped.endswith("]"):
                in_anon_section = bool(_RE_OBS_001_ANON_SECTION.match(stripped))
                continue

            if _is_comment_line(line):
                continue

            # OBS-001: Anonymous admin / unauthenticated UI
            if in_anon_section and _RE_OBS_001_ENABLED_TRUE.match(stripped):
                add_finding("OBS-001", idx, line)
            elif _RE_OBS_001_LINE.search(line):
                add_finding("OBS-001", idx, line)

            # OBS-008: Default secret key or weak admin password (check before OBS-002)
            is_default_weak = bool(_RE_OBS_008.search(line))
            if is_default_weak:
                add_finding("OBS-008", idx, line)

            # OBS-002: Hardcoded SIEM/telemetry API key, token, or admin password
            if not is_default_weak:
                m_sec = _RE_OBS_002.search(line)
                if m_sec:
                    val = m_sec.group(1).strip()
                    if (
                        len(val) >= 8
                        and not PLACEHOLDER_VALUES.match(val)
                        and val.lower() not in WEAK_DEFAULTS
                        and not val.startswith(("/", "./", "file:"))
                    ):
                        add_finding("OBS-002", idx, line)

            # OBS-003: Arbitrary command/script execution in log pipeline
            if _RE_OBS_003.search(line):
                add_finding("OBS-003", idx, line)

            # OBS-004: Exposed Prometheus admin/lifecycle API or public OTel collector
            if _RE_OBS_004.search(line):
                add_finding("OBS-004", idx, line)

            # OBS-005: PII or auth headers leaked into error tracking or logs
            if _RE_OBS_005.search(line):
                add_finding("OBS-005", idx, line)

            # OBS-006: Unencrypted telemetry transport
            if _RE_OBS_006.search(line):
                add_finding("OBS-006", idx, line)

            # OBS-007: Disabled TLS certificate verification
            if _RE_OBS_007.search(line):
                add_finding("OBS-007", idx, line)

            # OBS-009: Unsigned plugins, unsanitized HTML, or unsafe embedding
            if _RE_OBS_009.search(line):
                add_finding("OBS-009", idx, line)

            # OBS-010: Overly permissive wildcard CORS
            if _RE_OBS_010.search(line):
                add_finding("OBS-010", idx, line)

            # OBS-011: Security audit logging disabled or insufficient retention
            if _RE_OBS_011.search(line):
                add_finding("OBS-011", idx, line)

            # OBS-012: Unbounded telemetry ingestion or 100% trace sampling
            if _RE_OBS_012.search(line):
                add_finding("OBS-012", idx, line)

        return findings

    def audit_file(self, path: Path, base_dir: Path | None = None) -> List[ObservabilityFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> ObservabilityAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[ObservabilityFinding] = []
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

        return ObservabilityAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_observability_stack(target_path: str | Path) -> ObservabilityAuditReport:
    """Convenience entrypoint for auditing an observability/SIEM directory or file."""
    return ObservabilityTelemetryAuditor().audit_directory(target_path)
