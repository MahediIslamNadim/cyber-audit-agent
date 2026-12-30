"""RT-41: Reverse Proxy, Load Balancer & API Gateway Security Auditor.

Offline, pure-stdlib static security auditor for Nginx, Caddy, HAProxy, Traefik,
and Envoy reverse proxy & API gateway configurations.

Rules:
    PRX-001 (Critical): Nginx off-by-slash alias path traversal vulnerability (CWE-22)
    PRX-002 (High):     Upstream TLS certificate verification disabled (CWE-295)
    PRX-003 (High):     Client IP spoofing via 0.0.0.0/0 trusted proxy or insecure forwarded headers (CWE-290)
    PRX-004 (Critical): Open proxy SSRF via user-controlled proxy_pass or Traefik api.insecure (CWE-918)
    PRX-005 (Medium):   Directory listing (autoindex on) or server_tokens version disclosure (CWE-200)
    PRX-006 (Medium):   Request smuggling / unbounded body size (client_max_body_size 0, merge_slashes off) (CWE-444)
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_FILE_BYTES = 1_000_000  # 1 MB bounded read

SUPPORTED_EXTENSIONS = {
    ".conf",
    ".cfg",
    ".nginx",
    ".caddy",
    ".yaml",
    ".yml",
    ".toml",
    ".json",
    ".haproxy",
}

SUPPORTED_FILENAMES = {
    "nginx.conf",
    "caddyfile",
    "haproxy.cfg",
    "traefik.yml",
    "traefik.yaml",
    "traefik.toml",
    "envoy.yaml",
    "envoy.yml",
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
    ".mypy_cache",
    ".ruff_cache",
}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}


def _trim_snippet(line: str, max_len: int = 180) -> str:
    cleaned = line.strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


@dataclass
class ProxyGatewayFinding:
    """Represents a single Reverse Proxy or API Gateway security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    snippet: str
    remediation: str
    category: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class ProxyGatewayAuditReport:
    """Aggregated Reverse Proxy & API Gateway security audit report."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: List[ProxyGatewayFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            sev = finding.severity.lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHTS.get(f.severity.lower(), 0) for f in self.findings)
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

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# Reverse Proxy, Load Balancer & API Gateway Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned} (Skipped: {self.files_skipped})",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(Critical: {counts['critical']}, High: {counts['high']}, "
                f"Medium: {counts['medium']}, Low: {counts['low']})"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No reverse proxy or API gateway security misconfigurations detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | Location | Title |",
                "|------|----------|-----|----------|-------|",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | {f.severity.upper()} | {f.cwe} | {loc} | {f.title} |"
            )
        return "\n".join(lines)


# Stateful Nginx off-by-slash alias patterns
_NGINX_LOCATION_RE = re.compile(r"""^\s*location\s+(/[^\s{]+)\s*\{""")
_NGINX_ALIAS_RE = re.compile(r"""^\s*alias\s+([^;\s]+)\s*;""")

# Line-level compiled rules (PRX-002 through PRX-006)
_RULE_DEFINITIONS: List[Tuple[str, str, str, str, str, str, str, List[re.Pattern[str]]]] = [
    (
        "PRX-002",
        "Upstream TLS Certificate Verification Disabled",
        "high",
        "CWE-295",
        "T1557",
        "proxy-upstream-tls",
        (
            "Enable strict upstream TLS verification (proxy_ssl_verify on, "
            "ssl verify required, insecureSkipVerify: false) with trusted CA bundles."
        ),
        [
            re.compile(r"""(?i)\bproxy_ssl_verify\s+off\s*;"""),
            re.compile(r"""(?i)\btls_insecure_skip_verify\b"""),
            re.compile(
                r"""(?i)["']?insecureSkipVerify["']?\s*[:=]\s*(?:true|"true"|'true')\b"""
            ),
            re.compile(r"""(?i)\bserver\s+\S+\s+\S+.*\bssl\b.*\bverify\s+none\b"""),
        ],
    ),
    (
        "PRX-003",
        "Client IP Spoofing via Overly Broad Trusted Proxy or Insecure Forwarded Headers",
        "high",
        "CWE-290",
        "T1090",
        "proxy-ip-spoofing",
        (
            "Restrict set_real_ip_from / trusted_proxies strictly to known load-balancer "
            "CIDRs (never 0.0.0.0/0 or ::/0) and set X-Real-IP from $remote_addr."
        ),
        [
            re.compile(r"""(?i)\bset_real_ip_from\s+(?:0\.0\.0\.0/0|::/0)\s*;"""),
            re.compile(r"""(?i)\btrusted_proxies\s+(?:0\.0\.0\.0/0|::/0)\b"""),
            re.compile(
                r"""(?i)\bproxy_set_header\s+X-Real-IP\s+\$http_x_forwarded_for\s*;"""
            ),
            re.compile(
                r"""(?i)\bforwardedHeaders\b[^=\n]{0,30}\binsecure["']?\s*[:=]\s*true\b"""
            ),
        ],
    ),
    (
        "PRX-004",
        "Open Proxy SSRF via User-Controlled proxy_pass or Exposed Gateway Admin API",
        "critical",
        "CWE-918",
        "T1090",
        "proxy-ssrf-admin",
        (
            "Never interpolate untrusted request headers ($http_host) or query args "
            "($arg_*) into proxy_pass; disable Traefik api.insecure and protect admin APIs."
        ),
        [
            re.compile(
                r"""(?i)\bproxy_pass\s+(?:https?://)?\$(?:http_host|http_x_forwarded_host|arg_\w+)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:api\.insecure|insecure_dashboard)["']?\s*[:=]\s*true\b"""
            ),
        ],
    ),
    (
        "PRX-005",
        "Reverse Proxy Directory Listing or Server Version Disclosure Enabled",
        "medium",
        "CWE-200",
        "T1592",
        "proxy-info-disclosure",
        (
            "Set autoindex off; and server_tokens off; in production Nginx configs "
            "to prevent directory enumeration and version fingerprinting."
        ),
        [
            re.compile(r"""(?i)\bautoindex\s+on\s*;"""),
            re.compile(r"""(?i)\bserver_tokens\s+on\s*;"""),
        ],
    ),
    (
        "PRX-006",
        "Request Smuggling or Unbounded Request Body Size in Reverse Proxy",
        "medium",
        "CWE-444",
        "T1499",
        "proxy-smuggling-dos",
        (
            "Enforce a finite client_max_body_size (e.g., 10m), keep merge_slashes on "
            "and ignore_invalid_headers on, and avoid underscores_in_headers on."
        ),
        [
            re.compile(r"""(?i)\bclient_max_body_size\s+0\s*;"""),
            re.compile(r"""(?i)\bmerge_slashes\s+off\s*;"""),
            re.compile(r"""(?i)\bignore_invalid_headers\s+off\s*;"""),
            re.compile(r"""(?i)\bunderscores_in_headers\s+on\s*;"""),
        ],
    ),
]


class ProxyGatewayAuditor:
    """Static security auditor for Nginx, Caddy, HAProxy, Traefik, and Envoy configs."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def scan_text(self, content: str, source_name: str = "<memory>") -> List[ProxyGatewayFinding]:
        """Scan reverse proxy configuration text for security misconfigurations."""
        findings: List[ProxyGatewayFinding] = []
        lines = content.splitlines()

        current_location: Optional[str] = None

        for line_no, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue

            # Track Nginx location blocks for PRX-001 off-by-slash alias check
            loc_match = _NGINX_LOCATION_RE.match(raw_line)
            if loc_match:
                current_location = loc_match.group(1)
            elif stripped == "}":
                current_location = None

            if current_location and not current_location.endswith("/"):
                alias_match = _NGINX_ALIAS_RE.match(raw_line)
                if alias_match and alias_match.group(1).endswith("/"):
                    findings.append(
                        ProxyGatewayFinding(
                            rule_id="PRX-001",
                            title="Nginx Off-by-Slash Alias Path Traversal Vulnerability",
                            severity="critical",
                            cwe="CWE-22",
                            mitre_attack="T1190",
                            file_path=source_name,
                            line_number=line_no,
                            snippet=_trim_snippet(raw_line),
                            remediation=(
                                f"Add a trailing slash to 'location {current_location}/' "
                                "to match the trailing slash on the 'alias' directive."
                            ),
                            category="nginx-alias-traversal",
                        )
                    )

            for (
                rule_id,
                title,
                severity,
                cwe,
                mitre,
                category,
                remediation,
                patterns,
            ) in _RULE_DEFINITIONS:
                for pat in patterns:
                    if pat.search(raw_line):
                        findings.append(
                            ProxyGatewayFinding(
                                rule_id=rule_id,
                                title=title,
                                severity=severity,
                                cwe=cwe,
                                mitre_attack=mitre,
                                file_path=source_name,
                                line_number=line_no,
                                snippet=_trim_snippet(raw_line),
                                remediation=remediation,
                                category=category,
                            )
                        )
                        break

        return findings

    def scan_file(self, file_path: str | Path) -> ProxyGatewayAuditReport:
        """Scan a single proxy config file and return a ProxyGatewayAuditReport."""
        path = Path(file_path)
        report = ProxyGatewayAuditReport(target=str(path))
        if not path.is_file():
            report.files_skipped += 1
            return report

        try:
            if path.stat().st_size > self.max_file_bytes:
                report.files_skipped += 1
                return report
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            report.files_skipped += 1
            return report

        report.files_scanned += 1
        report.findings.extend(self.scan_text(content, source_name=str(path)))
        return report

    def scan_directory(
        self,
        root_dir: str | Path,
        extensions: Optional[Sequence[str]] = None,
    ) -> ProxyGatewayAuditReport:
        """Recursively scan a directory for reverse proxy & gateway configs."""
        root = Path(root_dir)
        report = ProxyGatewayAuditReport(target=str(root))
        allowed_exts = (
            {e.lower() for e in extensions} if extensions is not None else SUPPORTED_EXTENSIONS
        )

        if not root.is_dir():
            return report

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                ext = fpath.suffix.lower()
                if ext not in allowed_exts and fname.lower() not in SUPPORTED_FILENAMES:
                    continue
                try:
                    if fpath.stat().st_size > self.max_file_bytes:
                        report.files_skipped += 1
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    report.files_skipped += 1
                    continue

                report.files_scanned += 1
                rel = str(fpath.relative_to(root))
                report.findings.extend(self.scan_text(content, source_name=rel))

        return report


def run_proxy_gateway_audit(target: str | Path) -> ProxyGatewayAuditReport:
    """Convenience entrypoint to audit a file or directory."""
    path = Path(target)
    auditor = ProxyGatewayAuditor()
    if path.is_file():
        return auditor.scan_file(path)
    return auditor.scan_directory(path)
