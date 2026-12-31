"""RT-55: Service Mesh (Istio, Envoy, Linkerd, Consul) & East-West mTLS Auditor.

Pure-stdlib static security auditor for Istio PeerAuthentication/AuthorizationPolicy/
DestinationRule manifests, Envoy sidecar configs, Linkerd annotations, and Consul
Connect service-mesh policies. Designed for Docker-free Ubuntu VPS deployment.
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
        ".yaml",
        ".yml",
        ".json",
        ".hcl",
        ".tf",
        ".toml",
        ".conf",
        ".cfg",
        ".ini",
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
        r"""(["']?(?:acl_?token|consul_?token|gossip_?key|encrypt)["']?\s*[:=]\s*["']?)([^"'\s,;}\n\r]{6,})(["']?)""",
        re.IGNORECASE,
    ),
)


def _redact_snippet(line: str) -> str:
    """Mask mesh ACL tokens or gossip keys in evidence snippets."""
    redacted = _REDACT_PATTERNS[0].sub(r"\1[REDACTED]\3", line)
    return redacted.strip()[:240]


@dataclass(frozen=True)
class AuditRule:
    """Definition of a Service Mesh / mTLS static audit rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class ServiceMeshFinding:
    """Single finding produced by the Service Mesh & mTLS auditor."""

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
class ServiceMeshAuditReport:
    """Aggregated report for a Service Mesh & East-West mTLS audit."""

    target: str
    files_scanned: int
    findings: list[ServiceMeshFinding] = field(default_factory=list)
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
            "auditor": "RT-55 Service Mesh (Istio, Envoy, Linkerd, Consul) & East-West mTLS Auditor",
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
            "# RT-55 Service Mesh & East-West mTLS Security Audit",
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
            lines.append("No service mesh or east-west mTLS security issues detected.")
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
        rule_id="MESH-001",
        title="Disabled or Permissive Service Mesh mTLS Mode",
        severity="critical",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "Service mesh mTLS is disabled or set to PERMISSIVE (Istio mode: DISABLE/PERMISSIVE "
            "or Consul verify_incoming/verify_outgoing = false), allowing plaintext east-west traffic."
        ),
        remediation=(
            "Enforce STRICT mTLS across all namespaces (mtls.mode: STRICT in Istio PeerAuthentication "
            "and verify_incoming = true / verify_outgoing = true in Consul)."
        ),
        pattern=re.compile(
            r"""(?:["']?mode["']?\s*[:=]\s*["']?(?:DISABLE|PERMISSIVE)["']?(?:\s|$|,)"""
            r"""|["']?(?:verify_incoming|verify_outgoing|verify_server_hostname)["']?\s*[:=]\s*false\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="MESH-002",
        title="Overly Permissive Mesh AuthorizationPolicy (Wildcard Principals/Rules)",
        severity="critical",
        cwe="CWE-284",
        mitre_attack="T1021",
        description=(
            "Mesh AuthorizationPolicy grants wildcard access (principals: ['*'], namespaces: ['*'], "
            "or empty allow-all rules: [{}]), permitting unrestricted lateral movement between workloads."
        ),
        remediation=(
            "Adopt default-deny mesh AuthorizationPolicies and explicitly list allowed SPIFFE "
            "principals, namespaces, HTTP methods, and paths."
        ),
        pattern=re.compile(
            r"""(?:["']?(?:principals|namespaces|source_?principals)["']?\s*:\s*\[\s*["']\*["']\s*\]"""
            r"""|["']?rules["']?\s*:\s*\[\s*\{\s*\}\s*\])""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="MESH-003",
        title="Exposed Envoy Admin Interface on All Interfaces (0.0.0.0:9901)",
        severity="critical",
        cwe="CWE-284",
        mitre_attack="T1190",
        description=(
            "Envoy proxy admin listener binds to 0.0.0.0 or port 9901 externally, exposing "
            "/config_dump, /certs, and /quitquitquit without authentication."
        ),
        remediation=(
            "Bind Envoy admin strictly to 127.0.0.1 (or a Unix domain socket) and block port 9901 "
            "in NetworkPolicies and host firewalls."
        ),
        pattern=re.compile(
            r"""(?:["']?address["']?\s*:\s*["']?0\.0\.0\.0(?::9901)?["']?[^\n]*(?:9901|admin)"""
            r"""|["']?port_value["']?\s*:\s*9901\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="MESH-004",
        title="Unrestricted Mesh Outbound Egress (ALLOW_ANY)",
        severity="high",
        cwe="CWE-284",
        mitre_attack="T1071",
        description=(
            "Istio outboundTrafficPolicy is set to ALLOW_ANY, permitting compromised sidecar pods "
            "to exfiltrate data or reach arbitrary external C2 hosts."
        ),
        remediation=(
            "Set outboundTrafficPolicy.mode to REGISTRY_ONLY and declare explicit ServiceEntry "
            "resources for approved external dependencies."
        ),
        pattern=re.compile(
            r"""["']?mode["']?\s*[:=]\s*["']?ALLOW_ANY["']?""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="MESH-005",
        title="Disabled Sidecar TLS Verification or Weak Minimum TLS Protocol",
        severity="high",
        cwe="CWE-295",
        mitre_attack="T1557",
        description=(
            "Sidecar or mesh TLS config skips certificate verification (insecureSkipVerify / "
            "allow_expired_certificate) or allows deprecated TLS 1.0/1.1."
        ),
        remediation=(
            "Remove insecureSkipVerify/allow_expired_certificate and set tls_minimum_protocol_version "
            "to TLSv1_2 or TLSv1_3."
        ),
        pattern=re.compile(
            r"""(?:["']?(?:insecureSkipVerify|allow_expired_certificate)["']?\s*[:=]\s*true\b"""
            r"""|["']?(?:tls_minimum_protocol_version|minProtocolVersion)["']?\s*[:=]\s*["']?TLSv?1_[01]["']?)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="MESH-006",
        title="Sidecar Injection Bypass or Disabled Mesh Access Logging",
        severity="medium",
        cwe="CWE-778",
        mitre_attack="T1562.001",
        description=(
            "Workload explicitly disables Istio/Linkerd sidecar injection (bypassing mTLS and "
            "policy enforcement) or disables Envoy access logging (accessLogFile: '')."
        ),
        remediation=(
            "Enable sidecar injection on all production workloads and direct Envoy access logs "
            "to /dev/stdout or a centralized SIEM collector."
        ),
        pattern=re.compile(
            r"""(?:["']?sidecar\.istio\.io/inject["']?\s*:\s*["']?false["']?"""
            r"""|["']?linkerd\.io/inject["']?\s*:\s*["']?disabled["']?"""
            r"""|["']?accessLogFile["']?\s*:\s*(?:""|''))""",
            re.IGNORECASE,
        ),
    ),
)


class ServiceMeshAuditor:
    """Static security auditor for Istio, Envoy, Linkerd, and Consul Connect."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def scan_text(self, text: str, file_path: str = "<memory>") -> list[ServiceMeshFinding]:
        """Scan in-memory service mesh manifest or config text against all rules."""
        findings: list[ServiceMeshFinding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue
            for rule in RULES:
                if rule.pattern.search(line):
                    findings.append(
                        ServiceMeshFinding(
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

    def scan_file(self, file_path: str | Path) -> tuple[list[ServiceMeshFinding], bool]:
        """Scan a single file safely within the byte limit. Returns (findings, skipped)."""
        path = Path(file_path)
        try:
            if path.stat().st_size > self.max_file_bytes:
                return [], True
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return [], True
        return self.scan_text(content, str(path)), False

    def scan_directory(self, directory: str | Path) -> ServiceMeshAuditReport:
        """Recursively scan a repository or mesh manifest directory."""
        root = Path(directory)
        report = ServiceMeshAuditReport(target=str(root), files_scanned=0)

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


def run_service_mesh_audit(target: str | Path) -> ServiceMeshAuditReport:
    """Convenience entrypoint to run the RT-55 Service Mesh & mTLS audit."""
    auditor = ServiceMeshAuditor()
    return auditor.scan_directory(target)
