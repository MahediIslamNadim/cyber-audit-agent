"""Red Team Observability, Metrics, Debug Console & Admin Panel Exposure Auditor (RT-46).

Pure-stdlib static security auditor for observability stacks, metrics exporters,
debug consoles, and internal admin panels (Grafana, Prometheus, Spring Boot
Actuator, Flask/Werkzeug/Django debuggers, Celery Flower, Go pprof, PHP/Node
stack-trace & source-map leaks).

Rules:
- OA-001 (CRITICAL, CWE-489): Production debug console / interactive debugger enabled
- OA-002 (CRITICAL, CWE-306): Grafana anonymous access, open sign-up, or default admin password
- OA-003 (HIGH,     CWE-284): Prometheus / Alertmanager dangerous admin or lifecycle APIs enabled
- OA-004 (CRITICAL, CWE-200): Spring Boot Actuator wildcard or sensitive endpoint exposure
- OA-005 (HIGH,     CWE-306): Unauthenticated Flower, pprof, or admin UI public exposure
- OA-006 (MEDIUM,   CWE-200): Verbose error traces, production source maps, or exposed PHP info

100% offline, Docker-free Ubuntu VPS compatible, with automatic credential
redaction in evidence snippets and 1 MB bounded file reads.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_FILE_BYTES: int = 1_048_576  # 1 MB per-file safety limit

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "coverage",
        ".tox",
        "vendor",
    }
)

SCANNABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".conf",
        ".cfg",
        ".ini",
        ".env",
        ".properties",
        ".xml",
        ".sh",
        ".bash",
        ".go",
        ".java",
        ".rb",
        ".php",
        ".service",
    }
)

SCANNABLE_FILENAMES: frozenset[str] = frozenset(
    {
        "grafana.ini",
        "prometheus.yml",
        "application.properties",
        "application.yml",
        "application.yaml",
        "php.ini",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        ".env",
        ".env.example",
        "Dockerfile",
    }
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?i)(https?://)([^:@/\s]+):([^@/\s]+)@"),
        r"\1[REDACTED]:[REDACTED]@",
    ),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|auth[_-]?token|basic[_-]?auth)"
            r'(\s*[:=]\s*["\']?)([A-Za-z0-9_\-./+=:]{6,})(["\']?)'
        ),
        r"\1\2[REDACTED]\4",
    ),
    (
        re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16})\b"),
        "[REDACTED]",
    ),
)

# --- Rule Regexes ---

# OA-001: Production debug console / interactive debugger enabled
_OA001_DEBUG_CONSOLE_RE = re.compile(
    r"(?:"
    r"\b(?:app|application|server)\.run\s*\([^\n]*\bdebug\s*=\s*True\b"
    r"|\buse_debugger\s*=\s*True\b"
    r"|\bWERKZEUG_DEBUG_PIN\b\s*[:=]\s*[\"']?off[\"']?"
    r"|^\s*DEBUG\s*=\s*True\b"
    r"|\b(?:APP_DEBUG|DJANGO_DEBUG|FLASK_DEBUG)\b\s*[:=]\s*[\"']?(?:true|1|on)[\"']?"
    r")",
    re.IGNORECASE,
)

# OA-002: Grafana anonymous access, open sign-up, or default admin password
_OA002_GRAFANA_RE = re.compile(
    r"(?:"
    r"\bGF_AUTH_ANONYMOUS_ENABLED\b\s*[:=]\s*[\"']?true[\"']?"
    r"|\bGF_AUTH_ANONYMOUS_ORG_ROLE\b\s*[:=]\s*[\"']?(?:Admin|Editor)[\"']?"
    r"|\bGF_USERS_ALLOW_SIGN_UP\b\s*[:=]\s*[\"']?true[\"']?"
    r"|\bGF_SECURITY_ADMIN_PASSWORD\b\s*[:=]\s*[\"']?(?:admin|password|123456|grafana)[\"']?"
    r"|\badmin_password\s*=\s*[\"']?(?:admin|password|grafana)[\"']?"
    r")",
    re.IGNORECASE,
)

# OA-003: Prometheus / Alertmanager dangerous admin or lifecycle APIs enabled
_OA003_PROMETHEUS_RE = re.compile(
    r"(?:"
    r"--web\.enable-admin-api\b"
    r"|--web\.enable-lifecycle\b"
    r"|--web\.enable-remote-write-receiver\b"
    r"|--web\.listen-address\s*[=\s]\s*[\"']?0\.0\.0\.0:(?:9090|9093)[\"']?"
    r")",
    re.IGNORECASE,
)

# OA-004: Spring Boot Actuator wildcard or sensitive endpoint exposure
_OA004_ACTUATOR_RE = re.compile(
    r"(?:"
    r"[\"']?(?:management\.endpoints\.web\.exposure\.include|exposure\.include)[\"']?"
    r"\s*[:=]\s*[\"']?(?:\*|[^\n\"']*\b(?:heapdump|env|jolokia|shutdown|threaddump|beans)\b)"
    r"|[\"']?management\.endpoint\.shutdown\.enabled[\"']?\s*[:=]\s*[\"']?true[\"']?"
    r")",
    re.IGNORECASE,
)

# OA-005: Unauthenticated Flower, pprof, or internal admin panel exposure
_OA005_ADMIN_PROFILER_RE = re.compile(
    r"(?:"
    r"\bflower\b[^\n]*--unauthenticated_api\b"
    r"|\bhttp\.ListenAndServe\s*\(\s*[\"'](?:0\.0\.0\.0)?:6060[\"']"
    r"|\bPGADMIN_CONFIG_SERVER_MODE\b\s*[:=]\s*[\"']?False[\"']?"
    r"|[\"']?0\.0\.0\.0:(?:5555|6060|5601|16686)[\"']?"
    r")",
    re.IGNORECASE,
)

# OA-006: Verbose error traces, production source maps, or exposed PHP info
_OA006_VERBOSE_ERRORS_RE = re.compile(
    r"(?:"
    r"\b(?:display_errors|display_startup_errors|expose_php)\b\s*[:=]\s*[\"']?(?:On|1|true)[\"']?"
    r"|[\"']?productionSourceMap[\"']?\s*[:=]\s*true\b"
    r"|[\"']?(?:show_stacktrace|include_stacktrace|propagate_exceptions|ENABLE_SWAGGER)[\"']?\s*[:=]\s*[\"']?true[\"']?"
    r"|\bphpinfo\s*\(\s*\)"
    r")",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    """Mask embedded credentials, API keys, and tokens in evidence snippets."""
    masked = text
    for pattern, replacement in _SECRET_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def _truncate_snippet(line: str, max_len: int = 180) -> str:
    cleaned = redact_secrets(line.strip())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


@dataclass(frozen=True)
class ObservabilityAdminFinding:
    """Single security finding from the observability & admin exposure auditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "mitre_attack": self.mitre_attack,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class ObservabilityAdminAuditReport:
    """Aggregated report for RT-46 observability & admin panel exposure audit."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list[ObservabilityAdminFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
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
            "auditor": "RT-46 Observability, Metrics, Debug Console & Admin Panel Exposure Auditor",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines: list[str] = [
            "# RT-46 Observability, Metrics, Debug Console & Admin Panel Exposure Audit",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned} (Skipped: {self.files_skipped})",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, "
                f"MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No observability, debug console, or admin panel exposure vulnerabilities detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Finding |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| {f.rule_id} | {f.severity} | {f.cwe} | {f.mitre_attack} | {loc} | {f.title} |"
            )

        lines.append("")
        lines.append("## Remediation Details")
        lines.append("")
        for f in self.findings:
            lines.append(f"### {f.rule_id}: {f.title} ({f.severity})")
            lines.append(f"- **Location:** `{f.file_path}:{f.line_number}`")
            lines.append(f"- **Evidence:** `{f.evidence}`")
            lines.append(f"- **Remediation:** {f.remediation}")
            lines.append("")
        return "\n".join(lines)


class ObservabilityAdminSecurityAuditor:
    """Static security auditor for observability stacks, debug consoles, and admin UIs."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        if path.name in SCANNABLE_FILENAMES:
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def scan_text(self, content: str, source_name: str = "<inline>") -> list[ObservabilityAdminFinding]:
        """Scan text content and return all matched observability/admin findings."""
        findings: list[ObservabilityAdminFinding] = []
        lines = content.splitlines()
        seen: set[tuple[str, int]] = set()

        def add_finding(
            rule_id: str,
            title: str,
            severity: str,
            cwe: str,
            mitre_attack: str,
            line_idx: int,
            remediation: str,
        ) -> None:
            key = (rule_id, line_idx + 1)
            if key in seen:
                return
            seen.add(key)
            findings.append(
                ObservabilityAdminFinding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    cwe=cwe,
                    mitre_attack=mitre_attack,
                    file_path=source_name,
                    line_number=line_idx + 1,
                    evidence=_truncate_snippet(lines[line_idx]),
                    remediation=remediation,
                )
            )

        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", ";")):
                continue

            # OA-001: Production debug console / interactive debugger enabled
            if _OA001_DEBUG_CONSOLE_RE.search(line):
                add_finding(
                    rule_id="OA-001",
                    title="Production Debug Mode or Interactive Debugger Enabled",
                    severity="CRITICAL",
                    cwe="CWE-489",
                    mitre_attack="T1190",
                    line_idx=idx,
                    remediation=(
                        "Set DEBUG=False and app.run(debug=False) in production, never disable "
                        "WERKZEUG_DEBUG_PIN, and serve Python apps behind Gunicorn/Uvicorn."
                    ),
                )

            # OA-002: Grafana anonymous access, open sign-up, or default admin password
            if _OA002_GRAFANA_RE.search(line):
                add_finding(
                    rule_id="OA-002",
                    title="Grafana Anonymous Access, Open Sign-Up, or Default Admin Password",
                    severity="CRITICAL",
                    cwe="CWE-306",
                    mitre_attack="T1190",
                    line_idx=idx,
                    remediation=(
                        "Disable GF_AUTH_ANONYMOUS_ENABLED and GF_USERS_ALLOW_SIGN_UP, rotate "
                        "GF_SECURITY_ADMIN_PASSWORD via a secret manager, and enforce SSO/MFA."
                    ),
                )

            # OA-003: Prometheus / Alertmanager dangerous admin or lifecycle APIs enabled
            if _OA003_PROMETHEUS_RE.search(line):
                add_finding(
                    rule_id="OA-003",
                    title="Prometheus / Alertmanager Admin, Lifecycle, or Public Listener Enabled",
                    severity="HIGH",
                    cwe="CWE-284",
                    mitre_attack="T1499",
                    line_idx=idx,
                    remediation=(
                        "Remove --web.enable-admin-api and --web.enable-lifecycle unless strictly "
                        "protected behind mTLS/reverse-proxy auth, and bind to 127.0.0.1."
                    ),
                )

            # OA-004: Spring Boot Actuator wildcard or sensitive endpoint exposure
            if _OA004_ACTUATOR_RE.search(line):
                add_finding(
                    rule_id="OA-004",
                    title="Spring Boot Actuator Wildcard or Sensitive Endpoint Exposure",
                    severity="CRITICAL",
                    cwe="CWE-200",
                    mitre_attack="T1552",
                    line_idx=idx,
                    remediation=(
                        "Restrict management.endpoints.web.exposure.include to 'health,info', "
                        "disable shutdown/heapdump/env/jolokia over web, and require admin auth."
                    ),
                )

            # OA-005: Unauthenticated Flower, pprof, or internal admin panel exposure
            if _OA005_ADMIN_PROFILER_RE.search(line):
                add_finding(
                    rule_id="OA-005",
                    title="Unauthenticated Profiler, Task Dashboard, or Admin Panel Public Exposure",
                    severity="HIGH",
                    cwe="CWE-306",
                    mitre_attack="T1190",
                    line_idx=idx,
                    remediation=(
                        "Bind pprof, Flower, Kibana, and Jaeger UIs to 127.0.0.1 or a private VPN, "
                        "remove --unauthenticated_api, and enforce strong authentication."
                    ),
                )

            # OA-006: Verbose error traces, production source maps, or exposed PHP info
            if _OA006_VERBOSE_ERRORS_RE.search(line):
                add_finding(
                    rule_id="OA-006",
                    title="Verbose Stack Traces, Production Source Maps, or phpinfo() Exposure",
                    severity="MEDIUM",
                    cwe="CWE-200",
                    mitre_attack="T1592",
                    line_idx=idx,
                    remediation=(
                        "Disable display_errors, expose_php, productionSourceMap, and verbose "
                        "stack traces in production; remove phpinfo() endpoints and gate Swagger docs."
                    ),
                )

        return findings

    def scan_file(self, file_path: str | Path) -> ObservabilityAdminAuditReport:
        """Scan a single file and return an ObservabilityAdminAuditReport."""
        path = Path(file_path)
        report = ObservabilityAdminAuditReport(target=str(path))
        if not path.is_file():
            report.files_skipped += 1
            return report

        try:
            size = path.stat().st_size
        except OSError:
            report.files_skipped += 1
            return report

        if size > self.max_file_bytes:
            report.files_skipped += 1
            return report

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            report.files_skipped += 1
            return report

        report.files_scanned = 1
        report.findings.extend(self.scan_text(content, source_name=str(path)))
        return report

    def scan_directory(self, directory: str | Path) -> ObservabilityAdminAuditReport:
        """Recursively scan a directory for observability & admin exposure risks."""
        root = Path(directory)
        report = ObservabilityAdminAuditReport(target=str(root))
        if not root.exists():
            return report

        if root.is_file():
            return self.scan_file(root)

        for path in sorted(root.rglob("*")):
            if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
                continue
            if not path.is_file():
                continue
            if not self._is_scannable(path):
                continue

            try:
                size = path.stat().st_size
            except OSError:
                report.files_skipped += 1
                continue

            if size > self.max_file_bytes:
                report.files_skipped += 1
                continue

            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                report.files_skipped += 1
                continue

            report.files_scanned += 1
            rel_path = str(path.relative_to(root))
            report.findings.extend(self.scan_text(content, source_name=rel_path))

        return report


def run_observability_admin_audit(target: str | Path) -> ObservabilityAdminAuditReport:
    """Convenience entrypoint to audit a file or directory for RT-46 issues."""
    auditor = ObservabilityAdminSecurityAuditor()
    return auditor.scan_directory(target)
