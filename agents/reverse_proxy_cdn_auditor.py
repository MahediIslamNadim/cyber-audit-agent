"""RT-61: Reverse Proxy, CDN, WAF & Edge Ingress Security Auditor.

Deterministic static Red Team auditor for Nginx (nginx.conf, sites-enabled/*),
HAProxy (haproxy.cfg), Caddy (Caddyfile), Traefik (traefik.yml/.toml), Apache
HTTPD (httpd.conf, .htaccess), Varnish (default.vcl), ModSecurity/WAF, and
CDN/Edge ingress configurations. Detects HTTP request smuggling risks, Nginx
off-by-slash alias path traversal, dynamic proxy_pass SSRF/open proxy,
X-Forwarded-For IP spoofing bypasses, deprecated TLS/ciphers, disabled
upstream TLS verification, web cache poisoning, exposed status/debug panels,
wildcard CORS with credentials, missing HSTS/security headers, DoS/body-limit
gaps, and disabled/detection-only WAF modes.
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
    r'((?:stats\s+auth\s+[^:\s]+:|Authorization\s+["\']?(?:Basic|Bearer)\s+|api[_-]?key\s*[:=]\s*["\']?|token\s*[:=]\s*["\']?))([^\s"\';,#]{4,})(["\']?)'
    r'|((?:https?)://[^:\s/@]+:)([^@\s]+)(@)',
    re.IGNORECASE,
)


@dataclass
class EdgeRule:
    """Metadata for a single reverse proxy / CDN / WAF security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class EdgeFinding:
    """A single deduplicated reverse proxy / CDN / WAF security finding."""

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
class EdgeAuditReport:
    """Aggregated reverse proxy, CDN, WAF & edge ingress audit report."""

    target: str
    scanned_files: int
    findings: List[EdgeFinding] = field(default_factory=list)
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
            "# Reverse Proxy, CDN, WAF & Edge Ingress Security Audit Report (RT-61)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No reverse proxy, CDN, or WAF security issues detected.")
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
        rule_map: Dict[str, EdgeRule] = {r.rule_id: r for r in EDGE_RULES}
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
                    "help": {
                        "text": f.remediation,
                    },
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
                            "name": "cyber-audit-agent-edge-auditor",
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


EDGE_RULES: Tuple[EdgeRule, ...] = (
    EdgeRule(
        rule_id="EDGE-001",
        title="HTTP Request Smuggling / Desync Configuration Risk",
        severity="CRITICAL",
        cwe="CWE-444",
        mitre_attack="T1190",
        category="Request Smuggling",
        description=(
            "Permissive HTTP header or request parsing (e.g., ignore_invalid_headers off, "
            "underscores_in_headers on, option accept-invalid-http-request, or merge_slashes off) "
            "enables HTTP desync / request smuggling and ACL bypass."
        ),
        remediation=(
            "Enforce strict HTTP parsing: keep ignore_invalid_headers on, merge_slashes on, "
            "remove underscores_in_headers on and option accept-invalid-http-request."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-002",
        title="Path Traversal (Off-by-Slash Alias) or Directory Listing Enabled",
        severity="CRITICAL",
        cwe="CWE-200",
        mitre_attack="T1190",
        category="Path Traversal",
        description=(
            "An Nginx location without a trailing slash paired with an alias ending in '/' "
            "permits off-by-slash directory traversal, or autoindex/Options +Indexes exposes "
            "directory contents."
        ),
        remediation=(
            "Match trailing slashes on both location and alias directives (e.g., location /static/ "
            "with alias /var/www/static/), and disable autoindex / Options -Indexes."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-003",
        title="Open Proxy / SSRF via Dynamic Upstream Target",
        severity="CRITICAL",
        cwe="CWE-918",
        mitre_attack="T1190",
        category="SSRF / Open Proxy",
        description=(
            "Dynamic proxy_pass using untrusted request variables ($http_host, $arg_*, "
            "$request_uri) or Apache ProxyRequests On allows attackers to pivot into internal "
            "services or cloud metadata endpoints."
        ),
        remediation=(
            "Route only to fixed upstream blocks or allowlisted hostnames, and set "
            "ProxyRequests Off in Apache."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-004",
        title="Wildcard Trusted Proxy / X-Forwarded-For IP Spoofing Bypass",
        severity="CRITICAL",
        cwe="CWE-290",
        mitre_attack="T1557",
        category="IP Spoofing",
        description=(
            "Trusting forwarded headers from 0.0.0.0/0, ::/0, or insecure forwardedHeaders "
            "allows any client to spoof X-Forwarded-For and bypass IP allowlists or rate limits."
        ),
        remediation=(
            "Restrict set_real_ip_from / trustedIPs strictly to your known CDN or load balancer "
            "CIDR ranges and disable forwardedHeaders.insecure."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-005",
        title="Deprecated TLS Protocol or Weak Cipher Suite Configured",
        severity="HIGH",
        cwe="CWE-327",
        mitre_attack="T1040",
        category="Transport Security",
        description=(
            "Allowing SSLv2, SSLv3, TLSv1, TLSv1.1, or weak ciphers (RC4, 3DES, NULL, EXPORT, "
            "MD5) exposes edge traffic to downgrade and cryptographic attacks."
        ),
        remediation=(
            "Restrict edge TLS listeners to TLSv1.2 and TLSv1.3 with modern AEAD cipher suites "
            "(ECDHE + AES-GCM / ChaCha20-Poly1305)."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-006",
        title="Upstream Backend TLS Certificate Verification Disabled",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="Transport Security",
        description=(
            "Disabling upstream TLS verification (proxy_ssl_verify off, ssl-server-verify none, "
            "insecureSkipVerify: true, tls_insecure_skip_verify) allows MITM attacks between "
            "the edge proxy and backend servers."
        ),
        remediation=(
            "Enable strict upstream certificate verification (proxy_ssl_verify on, "
            "ssl-server-verify required, insecureSkipVerify: false) with a trusted CA bundle."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-007",
        title="Web Cache Poisoning or Sensitive Response Caching",
        severity="HIGH",
        cwe="CWE-524",
        mitre_attack="T1557",
        category="Cache Security",
        description=(
            "Ignoring Set-Cookie/Cache-Control headers in proxy caches or caching unkeyed "
            "sensitive endpoints (/api, /auth, /admin) risks cross-user session leakage and "
            "web cache poisoning."
        ),
        remediation=(
            "Never ignore Set-Cookie or Cache-Control on authenticated routes, set "
            "Cache-Control: private, no-store on sensitive endpoints, and exclude untrusted "
            "headers from cache keys."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-008",
        title="Server Fingerprinting or Unauthenticated Status/Admin Endpoint",
        severity="HIGH",
        cwe="CWE-200",
        mitre_attack="T1592",
        category="Information Disclosure",
        description=(
            "Exposing server_tokens on, ServerTokens Full, Traefik api.insecure: true, "
            "unrestricted Nginx stub_status, or HAProxy stats without authentication leaks "
            "internal topology and version metadata."
        ),
        remediation=(
            "Set server_tokens off / ServerTokens Prod, disable api.insecure, and protect "
            "status/stats endpoints with strong auth and loopback/VPN IP restrictions."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-009",
        title="Permissive Wildcard or Reflected CORS with Credentials at Edge",
        severity="HIGH",
        cwe="CWE-942",
        mitre_attack="T1190",
        category="CORS Policy",
        description=(
            "Returning Access-Control-Allow-Origin '*' or reflecting $http_origin alongside "
            "Access-Control-Allow-Credentials 'true' allows malicious origins to read "
            "authenticated responses."
        ),
        remediation=(
            "Validate Origin against an explicit allowlist before setting "
            "Access-Control-Allow-Origin and never pair wildcard origins with credentials."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-010",
        title="Disabled or Weak Edge Security Headers (HSTS / Frame Protection)",
        severity="MEDIUM",
        cwe="CWE-693",
        mitre_attack="T1185",
        category="Security Headers",
        description=(
            "Disabling HSTS (Strict-Transport-Security max-age=0) or permitting unsafe "
            "framing (X-Frame-Options ALLOWALL) weakens browser-enforced transport and "
            "clickjacking protections."
        ),
        remediation=(
            "Enforce Strict-Transport-Security with max-age>=31536000; includeSubDomains "
            "and set X-Frame-Options DENY/SAMEORIGIN plus a strict Content-Security-Policy."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-011",
        title="Unlimited Request Body Size or Missing Edge DoS Guardrails",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T1499",
        category="Availability / DoS",
        description=(
            "Setting client_max_body_size 0 (unlimited) or excessive request/body timeouts "
            "exposes the reverse proxy and upstream services to memory exhaustion and "
            "Slowloris DoS attacks."
        ),
        remediation=(
            "Enforce an explicit client_max_body_size (e.g., 10m), conservative client "
            "header/body timeouts (10s–30s), and limit_req rate limiting zones."
        ),
    ),
    EdgeRule(
        rule_id="EDGE-012",
        title="WAF / Edge Security Filter Disabled or Detection-Only",
        severity="HIGH",
        cwe="CWE-693",
        mitre_attack="T1562",
        category="WAF & Filtering",
        description=(
            "Running ModSecurity or edge WAF in Off, DetectionOnly, or log/simulate mode "
            "leaves production ingress unprotected against active exploitation."
        ),
        remediation=(
            "Enable blocking enforcement (SecRuleEngine On / waf_mode: block) in production "
            "after tuning false positives."
        ),
    ),
)

_RULE_BY_ID: Dict[str, EdgeRule] = {r.rule_id: r for r in EDGE_RULES}

_EDGE_FILENAME_HINTS = (
    "nginx",
    "haproxy",
    "caddyfile",
    "traefik",
    "httpd",
    "apache",
    ".htaccess",
    "varnish",
    "default.vcl",
    "modsecurity",
    "modsec",
    "waf",
    "cloudflare",
    "cloudfront",
    "ingress",
    "proxy",
    "sites-enabled",
    "sites-available",
    "conf.d",
)

_EDGE_EXTENSIONS = {
    ".conf",
    ".cfg",
    ".vcl",
    ".yml",
    ".yaml",
    ".toml",
    ".json",
    ".htaccess",
    ".caddy",
}

# Compiled line-level patterns
_RE_SMUGGLING = re.compile(
    r"\b(?:ignore_invalid_headers\s+off|underscores_in_headers\s+on|merge_slashes\s+off|"
    r"option\s+accept-invalid-http-request|allow_invalid_headers\s*[:=]\s*true)\b",
    re.IGNORECASE,
)

_RE_AUTOINDEX = re.compile(
    r"\b(?:autoindex\s+on|Options\s+[^\n#]*\+?Indexes|file_server\s+browse)\b",
    re.IGNORECASE,
)

_RE_OPEN_PROXY = re.compile(
    r"(?:proxy_pass\s+https?://\$(?:http_host|host|arg_[a-zA-Z0-9_]+|request_uri)\b|"
    r"proxy_pass\s+\$(?:arg_[a-zA-Z0-9_]+|http_[a-zA-Z0-9_]+)\b|"
    r"\bProxyRequests\s+On\b|"
    r"reverse_proxy\s+\{http\.request\.(?:header|uri)\.[^}]+\})",
    re.IGNORECASE,
)

_RE_IP_SPOOF = re.compile(
    r"(?:set_real_ip_from\s+(?:0\.0\.0\.0/0|::/0|all)\b|"
    r"forwardedHeaders\s*:\s*\{?[^}\n]*insecure\s*:\s*true|"
    r"trusted_proxies\s*[:=\s]+(?:0\.0\.0\.0/0|::/0|private_ranges\s+0\.0\.0\.0/0))",
    re.IGNORECASE,
)

_RE_WEAK_TLS = re.compile(
    r"(?:(?:ssl_protocols|SSLProtocol|ssl-default-bind-options|minVersion)\b[^\n#]*"
    r"\b(?:SSLv2|SSLv3|TLSv1(?!\.[23])|TLSv1\.0|TLSv1\.1|VersionTLS10|VersionTLS11)\b|"
    r"(?:ssl_ciphers|SSLCipherSuite|ssl-default-bind-ciphers)\b[^\n#]*"
    r"(?:\bRC4\b|\b3DES\b|\bDES-CBC|\bNULL\b|\bEXPORT\b|\bMD5\b))",
    re.IGNORECASE,
)

_RE_UPSTREAM_TLS_SKIP = re.compile(
    r"(?:\bproxy_ssl_verify\s+off\b|\bssl-server-verify\s+none\b|"
    r"\binsecureSkipVerify\s*[:=]\s*true\b|\btls_insecure_skip_verify\b|"
    r"\bSSLProxyCheckPeer(?:CN|Name|Expire)\s+off\b|"
    r"\bverify\s+none\b)",
    re.IGNORECASE,
)

_RE_CACHE_POISON = re.compile(
    r"(?:\bproxy_ignore_headers\b[^\n#]*\b(?:Set-Cookie|Cache-Control|Expires)\b|"
    r"\bproxy_cache_key\b[^\n#]*\$http_x_forwarded_host\b|"
    r"\bCache-Control\s*[:=]\s*[\"']?public[^\n#]*(?:auth|session|private))",
    re.IGNORECASE,
)

_RE_INFO_LEAK = re.compile(
    r"(?:\bserver_tokens\s+on\b|\bServerTokens\s+(?:Full|OS|Minor|Minimal)\b|"
    r"\bServerSignature\s+On\b|\bapi\s*:\s*\{?[^}\n]*insecure\s*:\s*true)",
    re.IGNORECASE,
)

_RE_WEAK_HEADERS = re.compile(
    r"(?:Strict-Transport-Security[^\n#]*max-age\s*=\s*0\b|"
    r"X-Frame-Options[^\n#]*\bALLOWALL\b|"
    r"Content-Security-Policy[^\n#]*'unsafe-eval'[^\n#]*'unsafe-inline')",
    re.IGNORECASE,
)

_RE_DOS_LIMITS = re.compile(
    r"(?:\bclient_max_body_size\s+0\b|"
    r"\bclient_(?:body|header)_timeout\s+(?:[3-9]\d{2,}|[1-9]\d{3,})s?\b|"
    r"\bLimitRequestBody\s+0\b)",
    re.IGNORECASE,
)

_RE_WAF_DISABLED = re.compile(
    r"(?:\bSecRuleEngine\s+(?:Off|DetectionOnly)\b|"
    r"\bwaf[_-]?mode\s*[:=]\s*[\"']?(?:off|disabled|detect|detection|log|simulate)\b|"
    r"\baction\s*[:=]\s*[\"']?(?:log|simulate|allow)\b[^\n#]*waf)",
    re.IGNORECASE,
)


def redact_evidence(text: str, max_len: int = 160) -> str:
    """Redact embedded credentials/tokens from evidence lines."""
    redacted = SECRET_REDACT_REGEX.sub(
        lambda m: (
            f"{m.group(1)}***REDACTED***{m.group(3)}"
            if m.group(1)
            else f"{m.group(4)}***REDACTED***{m.group(6)}"
        ),
        text.strip(),
    )
    if len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped
        or stripped.startswith("#")
        or stripped.startswith("//")
        or stripped.startswith(";")
    )


def _is_edge_candidate(path: Path) -> bool:
    name_lower = path.name.lower()
    full_lower = str(path).lower()
    if any(hint in name_lower for hint in _EDGE_FILENAME_HINTS):
        return True
    if any(
        seg in full_lower
        for seg in ("nginx", "haproxy", "traefik", "caddy", "apache", "varnish", "modsec", "waf", "ingress")
    ):
        return path.suffix.lower() in _EDGE_EXTENSIONS or name_lower == "caddyfile"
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


class ReverseProxyCDNAuditor:
    """Static Red Team auditor for reverse proxy, CDN, WAF, and edge configs."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _make_finding(
        self, rule_id: str, file_path: str, line_number: int, evidence: str
    ) -> EdgeFinding:
        rule = _RULE_BY_ID[rule_id]
        return EdgeFinding(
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

    def audit_content(self, content: str, file_path: str = "edge.conf") -> List[EdgeFinding]:
        """Audit a single configuration text payload and return deduplicated findings."""
        findings: List[EdgeFinding] = []
        lines = content.splitlines()

        # Single-line deterministic rules
        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue

            if _RE_SMUGGLING.search(line):
                findings.append(self._make_finding("EDGE-001", file_path, idx, line))

            if _RE_AUTOINDEX.search(line):
                findings.append(self._make_finding("EDGE-002", file_path, idx, line))

            if _RE_OPEN_PROXY.search(line):
                findings.append(self._make_finding("EDGE-003", file_path, idx, line))

            if _RE_IP_SPOOF.search(line):
                findings.append(self._make_finding("EDGE-004", file_path, idx, line))

            if _RE_WEAK_TLS.search(line):
                findings.append(self._make_finding("EDGE-005", file_path, idx, line))

            if _RE_UPSTREAM_TLS_SKIP.search(line):
                findings.append(self._make_finding("EDGE-006", file_path, idx, line))

            if _RE_CACHE_POISON.search(line):
                findings.append(self._make_finding("EDGE-007", file_path, idx, line))

            if _RE_INFO_LEAK.search(line):
                findings.append(self._make_finding("EDGE-008", file_path, idx, line))

            if _RE_WEAK_HEADERS.search(line):
                findings.append(self._make_finding("EDGE-010", file_path, idx, line))

            if _RE_DOS_LIMITS.search(line):
                findings.append(self._make_finding("EDGE-011", file_path, idx, line))

            if _RE_WAF_DISABLED.search(line):
                findings.append(self._make_finding("EDGE-012", file_path, idx, line))

        # Multi-line / block-aware checks
        findings.extend(self._check_nginx_alias_traversal(lines, file_path))
        findings.extend(self._check_unauthenticated_status_endpoints(lines, file_path))
        findings.extend(self._check_cors_with_credentials(lines, file_path))
        findings.extend(self._check_traefik_yaml_blocks(lines, file_path))

        return self._deduplicate(findings)

    def _check_nginx_alias_traversal(
        self, lines: Sequence[str], file_path: str
    ) -> List[EdgeFinding]:
        """Detect Nginx off-by-slash alias traversal (location /foo + alias /bar/;)."""
        findings: List[EdgeFinding] = []
        loc_pattern = re.compile(r"^\s*location\s+(/[a-zA-Z0-9._/-]+)\s*\{")
        alias_pattern = re.compile(r"^\s*alias\s+([^;\s]+)\s*;")

        current_loc: str | None = None
        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue
            m_loc = loc_pattern.search(line)
            if m_loc:
                current_loc = m_loc.group(1)
                continue
            if "}" in line:
                current_loc = None
                continue
            if current_loc and not current_loc.endswith("/"):
                m_alias = alias_pattern.search(line)
                if m_alias and m_alias.group(1).endswith("/"):
                    findings.append(
                        self._make_finding(
                            "EDGE-002",
                            file_path,
                            idx,
                            f"location {current_loc} with {line.strip()}",
                        )
                    )
        return findings

    def _check_unauthenticated_status_endpoints(
        self, lines: Sequence[str], file_path: str
    ) -> List[EdgeFinding]:
        """Detect Nginx stub_status without allow/deny or HAProxy stats without auth."""
        findings: List[EdgeFinding] = []
        full_text = "\n".join(line for line in lines if not _is_comment_line(line))

        # Nginx stub_status without deny all
        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue
            if re.search(r"\bstub_status\b", line, re.IGNORECASE):
                window = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 6)])
                if not re.search(r"\bdeny\s+all\b", window, re.IGNORECASE):
                    findings.append(
                        self._make_finding("EDGE-008", file_path, idx, line)
                    )

        # HAProxy stats enable without stats auth
        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue
            if re.search(r"\bstats\s+enable\b", line, re.IGNORECASE):
                if not re.search(r"\bstats\s+auth\b", full_text, re.IGNORECASE):
                    findings.append(
                        self._make_finding(
                            "EDGE-008",
                            file_path,
                            idx,
                            f"{line.strip()} (missing stats auth)",
                        )
                    )
        return findings

    def _check_cors_with_credentials(
        self, lines: Sequence[str], file_path: str
    ) -> List[EdgeFinding]:
        """Detect wildcard or reflected CORS origin combined with credentials=true."""
        findings: List[EdgeFinding] = []
        wildcard_line: Tuple[int, str] | None = None
        has_creds = False

        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue
            if re.search(
                r"Access-Control-Allow-Origin[^\n#]*(?:\*|\$http_origin)",
                line,
                re.IGNORECASE,
            ):
                wildcard_line = (idx, line)
            if re.search(
                r"Access-Control-Allow-Credentials[^\n#]*true",
                line,
                re.IGNORECASE,
            ):
                has_creds = True

        if wildcard_line and has_creds:
            findings.append(
                self._make_finding(
                    "EDGE-009", file_path, wildcard_line[0], wildcard_line[1]
                )
            )
        return findings

    def _check_traefik_yaml_blocks(
        self, lines: Sequence[str], file_path: str
    ) -> List[EdgeFinding]:
        """Detect multi-line Traefik YAML api.insecure: true and forwardedHeaders.insecure: true."""
        findings: List[EdgeFinding] = []
        in_api = False
        in_forwarded = False

        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue
            stripped = line.strip()
            indent = len(line) - len(line.lstrip())
            if re.match(r"^api\s*:\s*$", stripped):
                in_api = True
                in_forwarded = False
                continue
            if re.match(r"^forwardedHeaders\s*:\s*$", stripped):
                in_forwarded = True
                in_api = False
                continue
            if indent == 0 and ":" in stripped:
                in_api = False
                in_forwarded = False
                continue

            if in_api and re.match(r"^insecure\s*:\s*true\b", stripped, re.IGNORECASE):
                findings.append(
                    self._make_finding(
                        "EDGE-008", file_path, idx, f"api.insecure: true ({stripped})"
                    )
                )
            if in_forwarded and re.match(
                r"^insecure\s*:\s*true\b", stripped, re.IGNORECASE
            ):
                findings.append(
                    self._make_finding(
                        "EDGE-004",
                        file_path,
                        idx,
                        f"forwardedHeaders.insecure: true ({stripped})",
                    )
                )
        return findings

    def _deduplicate(self, findings: List[EdgeFinding]) -> List[EdgeFinding]:
        seen = set()
        unique: List[EdgeFinding] = []
        for f in findings:
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                unique.append(f)
        return unique

    def audit_directory(self, target_dir: str | os.PathLike[str]) -> EdgeAuditReport:
        """Recursively scan a directory for reverse proxy, CDN, and WAF configs."""
        root = Path(target_dir)
        all_findings: List[EdgeFinding] = []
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
                    if not _is_edge_candidate(fpath):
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
        self, target: str, scanned_files: int, findings: List[EdgeFinding]
    ) -> EdgeAuditReport:
        unique = self._deduplicate(findings)
        raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in unique)
        risk_score = min(100, raw_score)
        grade = _compute_grade(risk_score)

        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in unique:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return EdgeAuditReport(
            target=target,
            scanned_files=scanned_files,
            findings=unique,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_reverse_proxy_cdn(target: str | os.PathLike[str]) -> EdgeAuditReport:
    """Convenience entrypoint to audit a file or directory."""
    return ReverseProxyCDNAuditor().audit_directory(target)
