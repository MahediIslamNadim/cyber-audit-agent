"""RT-69: Zero-Trust Service Mesh, mTLS & East-West Traffic Security Auditor.

Deterministic static Red Team auditor for Istio (PeerAuthentication,
AuthorizationPolicy, DestinationRule, Gateway, VirtualService, EnvoyFilter,
RequestAuthentication, MeshConfig), Linkerd, Consul Connect, Envoy Proxy, and
Cilium network policies. Detects disabled/permissive mTLS, wildcard east-west
authorization policies, disabled upstream TLS verification, dangerous EnvoyFilter
Lua/Wasm execution, exposed Envoy admin interfaces, weak TLS versions/ciphers,
plaintext ingress gateways, wildcard CORS with credentials, ALLOW_ANY egress
exfiltration paths, insecure JWT JWKS URIs, disabled mesh access logging, and
unbounded timeouts/circuit-breaker limits.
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
    r'((?:private_key|privateKey|tls\.key|token|secret|password)\s*[:=]\s*["\']?)([^\s"\';,#]{6,})(["\']?)',
    re.IGNORECASE,
)


@dataclass
class MeshRule:
    """Metadata for a single service mesh / mTLS security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class MeshFinding:
    """A single deduplicated service mesh / mTLS security finding."""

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
class MeshAuditReport:
    """Aggregated service mesh, mTLS & east-west security audit report."""

    target: str
    scanned_files: int
    findings: List[MeshFinding] = field(default_factory=list)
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
            "# Zero-Trust Service Mesh, mTLS & East-West Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No service mesh or mTLS security issues detected.")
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
                            "name": "cyber-audit-agent/service-mesh-mtls-auditor",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/MahediIslamNadim/cyber-audit-agent",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, MeshRule] = {
    "MESH-001": MeshRule(
        rule_id="MESH-001",
        title="Permissive or Disabled Service Mesh mTLS",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="mTLS & Transport Encryption",
        description=(
            "Configuring Istio PeerAuthentication/DestinationRule or Consul Connect "
            "mTLS in `DISABLE` or `PERMISSIVE` mode allows plaintext east-west traffic "
            "and downgrade attacks from compromised workloads."
        ),
        remediation=(
            "Enforce `mtls.mode: STRICT` (and `ISTIO_MUTUAL` in DestinationRules) "
            "mesh-wide so all east-west connections require mutually authenticated TLS."
        ),
    ),
    "MESH-002": MeshRule(
        rule_id="MESH-002",
        title="Wildcard East-West Service Authorization Policy",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre_attack="T1021",
        category="Zero-Trust Authorization",
        description=(
            "Allowing wildcard principals (`principals: [\"*\"]`), wildcard namespaces "
            "(`namespaces: [\"*\"]`), or Consul `ServiceIntentions` with `Name: \"*\"` "
            "grants unrestricted lateral movement across mesh workloads."
        ),
        remediation=(
            "Adopt default-deny `AuthorizationPolicy` and explicitly allowlist only "
            "required SPIFFE service identities, methods, and paths."
        ),
    ),
    "MESH-003": MeshRule(
        rule_id="MESH-003",
        title="Disabled Upstream TLS Verification or Expired Cert Acceptance",
        severity="CRITICAL",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="mTLS & Transport Encryption",
        description=(
            "Enabling `insecureSkipVerify: true` or Envoy `allow_expired_certificate: true` "
            "disables certificate validation and exposes mesh traffic to MitM spoofing."
        ),
        remediation=(
            "Set `insecureSkipVerify: false`, remove `allow_expired_certificate: true`, "
            "and configure trusted CA bundles with SAN verification."
        ),
    ),
    "MESH-004": MeshRule(
        rule_id="MESH-004",
        title="Unsafe Lua OS Execution or Unverified Remote Wasm in EnvoyFilter",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_attack="T1059",
        category="Proxy Extension Security",
        description=(
            "EnvoyFilter Lua scripts invoking `os.execute`/`io.popen`/`loadstring` or "
            "remote Wasm filters loaded over plaintext `http://` without digest pinning "
            "allow arbitrary code execution inside sidecar proxies."
        ),
        remediation=(
            "Eliminate OS execution primitives from Lua filters, serve Wasm modules "
            "exclusively over HTTPS/OCI with pinned `sha256` digests, and restrict RBAC "
            "for `EnvoyFilter` CRDs."
        ),
    ),
    "MESH-005": MeshRule(
        rule_id="MESH-005",
        title="Envoy Admin Interface Bound to Public/All Interfaces",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1190",
        category="Network Exposure",
        description=(
            "Binding the Envoy admin listener (`:15000` / `:9901`) to `0.0.0.0` or `::` "
            "exposes `/config_dump`, `/certs`, `/quitquitquit`, and `/logging` without "
            "authentication to anyone who can reach the pod IP."
        ),
        remediation=(
            "Bind the Envoy admin interface strictly to `127.0.0.1` and block external "
            "access via NetworkPolicies."
        ),
    ),
    "MESH-006": MeshRule(
        rule_id="MESH-006",
        title="Deprecated TLS 1.0/1.1 or Weak Cipher Suites in Mesh Gateway/Envoy",
        severity="HIGH",
        cwe="CWE-327",
        mitre_attack="T1557",
        category="Cryptography & TLS Hardening",
        description=(
            "Allowing `TLSV1_0` / `TLSV1_1` or legacy ciphers (`RC4`, `3DES`, `NULL`, "
            "`EXPORT`, `DES`) in Istio Gateways or Envoy TLS contexts weakens transport "
            "confidentiality."
        ),
        remediation=(
            "Require `minProtocolVersion: TLSV1_2` (prefer `TLSV1_3`) and modern AEAD "
            "cipher suites (ECDHE + AES-GCM / ChaCha20-Poly1305)."
        ),
    ),
    "MESH-007": MeshRule(
        rule_id="MESH-007",
        title="Mesh Ingress Gateway Serving Plaintext HTTP Without HTTPS Redirect",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Ingress Security",
        description=(
            "Exposing an Istio Gateway HTTP server with `httpsRedirect: false` allows "
            "clients to transmit credentials and session cookies in cleartext."
        ),
        remediation=(
            "Configure `tls.httpsRedirect: true` on port 80 Gateway listeners or "
            "terminate exclusively on HTTPS (port 443)."
        ),
    ),
    "MESH-008": MeshRule(
        rule_id="MESH-008",
        title="Overly Permissive Wildcard CORS in Mesh VirtualService/Envoy",
        severity="HIGH",
        cwe="CWE-942",
        mitre_attack="T1190",
        category="Ingress Security",
        description=(
            "Configuring wildcard CORS (`exact: \"*\"` or `regex: \".*\"`) in Istio "
            "`corsPolicy` allows untrusted web origins to invoke mesh APIs from victim "
            "browsers, especially dangerous when combined with `allowCredentials: true`."
        ),
        remediation=(
            "Replace wildcard CORS patterns with an explicit allowlist of trusted "
            "origins and disable `allowCredentials` unless strictly required."
        ),
    ),
    "MESH-009": MeshRule(
        rule_id="MESH-009",
        title="Unrestricted Outbound Egress (ALLOW_ANY) in MeshConfig",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1071",
        category="Egress Control",
        description=(
            "Setting `outboundTrafficPolicy.mode: ALLOW_ANY` allows compromised pods to "
            "make arbitrary outbound connections for C2 beacons or data exfiltration "
            "without ServiceEntry approval."
        ),
        remediation=(
            "Set `outboundTrafficPolicy.mode: REGISTRY_ONLY` and explicitly register "
            "approved external destinations via `ServiceEntry` resources."
        ),
    ),
    "MESH-010": MeshRule(
        rule_id="MESH-010",
        title="Insecure Plaintext JWKS URI in Mesh JWT RequestAuthentication",
        severity="HIGH",
        cwe="CWE-345",
        mitre_attack="T1078",
        category="Identity & Token Validation",
        description=(
            "Fetching JWT public keys over plaintext `http://` (`jwksUri: http://...`) "
            "allows network attackers to inject forged JWKS keys and bypass mesh "
            "authentication."
        ),
        remediation=(
            "Always configure `jwksUri` with `https://` and verify the issuer certificate "
            "against a trusted CA."
        ),
    ),
    "MESH-011": MeshRule(
        rule_id="MESH-011",
        title="Service Mesh Access Logging Disabled",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.001",
        category="Auditability & Telemetry",
        description=(
            "Disabling mesh access logging (`accessLogFile: \"\"` or `disabled: true` "
            "in Telemetry accessLogging) removes forensic visibility into east-west "
            "lateral movement."
        ),
        remediation=(
            "Enable structured JSON access logging (`accessLogFile: /dev/stdout`) and "
            "forward sidecar logs to your SIEM."
        ),
    ),
    "MESH-012": MeshRule(
        rule_id="MESH-012",
        title="Unbounded Request Timeout or Disabled Circuit Breaker Limits",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T1499",
        category="Resilience & Availability",
        description=(
            "Setting `timeout: 0s`, `maxConnections: 0`, or `consecutive5xxErrors: 0` "
            "disables sidecar timeouts and circuit breaking, exposing services to "
            "slowloris and cascading resource exhaustion."
        ),
        remediation=(
            "Configure finite request timeouts (e.g., `15s`), connection pool caps, "
            "and outlier detection thresholds in `DestinationRule` and `VirtualService`."
        ),
    ),
}


MESH_FILE_KEYWORDS = (
    "istio",
    "linkerd",
    "consul",
    "envoy",
    "mesh",
    "peer-auth",
    "peerauth",
    "authz",
    "authorization",
    "destination",
    "virtualservice",
    "gateway",
    "cilium",
    "mtls",
    "telemetry",
    "intention",
)

MESH_EXTENSIONS = {".yml", ".yaml", ".json", ".hcl", ".toml"}

CONTENT_MARKERS = re.compile(
    r"(?i)(?:security\.istio\.io|networking\.istio\.io|telemetry\.istio\.io|"
    r"PeerAuthentication|AuthorizationPolicy|DestinationRule|VirtualService|"
    r"EnvoyFilter|RequestAuthentication|outboundTrafficPolicy|linkerd\.io|"
    r"ServiceIntentions|ProxyDefaults|envoy\.filters|static_resources|admin:|"
    r"CiliumNetworkPolicy|ISTIO_MUTUAL)"
)


# Compiled rule regexes
_RE_MESH_001 = re.compile(
    r"(?i)(?:\bmode\s*:\s*[\"']?(?:DISABLE|PERMISSIVE)[\"']?\b|"
    r"mtls\.mode\s*[:=]\s*[\"']?(?:DISABLE|PERMISSIVE)[\"']?\b)"
)

_RE_MESH_002 = re.compile(
    r"(?i)(?:(?:principals|namespaces|source_principals)\s*:\s*\[\s*[\"']\*[\"']\s*\]|"
    r"^\s*-\s*[\"']\*[\"']\s*(?:#.*)?$|"
    r"Name\s*:\s*[\"']\*[\"'])"
)
_RE_MESH_002_CTX = re.compile(
    r"(?i)(?:principals|namespaces|ServiceIntentions|sources|source_principals)"
)

_RE_MESH_003 = re.compile(
    r"(?i)(?:insecureSkipVerify\s*:\s*[\"']?true[\"']?|"
    r"allow_expired_certificate\s*:\s*[\"']?true[\"']?)"
)

_RE_MESH_004 = re.compile(
    r"(?i)(?:os\.execute\s*\(|io\.popen\s*\(|loadstring\s*\(|"
    r"uri\s*:\s*[\"']?http://[^\s\"']+\.wasm[\"']?)"
)

_RE_MESH_005_ADMIN = re.compile(r"(?i)^\s*admin\s*:")
_RE_MESH_005_BIND = re.compile(
    r"(?i)(?:address\s*:\s*[\"']?(?:0\.0\.0\.0|::)[\"']?|"
    r"admin_address\s*[:=]\s*[\"']?(?:0\.0\.0\.0|::))"
)

_RE_MESH_006 = re.compile(
    r"(?i)(?:(?:minProtocolVersion|tls_minimum_protocol_version)\s*:\s*[\"']?(?:TLSV1_0|TLSV1_1|TLSv1_0|TLSv1_1)[\"']?|"
    r"(?:cipherSuites|cipher_suites)\s*:\s*[^\n]*(?:RC4|3DES|NULL|EXPORT|DES-CBC))"
)

_RE_MESH_007 = re.compile(r"(?i)\bhttpsRedirect\s*:\s*[\"']?false[\"']?")

_RE_MESH_008 = re.compile(
    r"(?i)(?:allowOrigins?\s*:\s*\[\s*[\"']\*[\"']\s*\]|"
    r"(?:exact|regex)\s*:\s*[\"'](?:\*|\.\*)[\"'])"
)
_RE_MESH_008_CORS_CTX = re.compile(r"(?i)(?:corsPolicy|allowOrigins?|cors)")

_RE_MESH_009 = re.compile(
    r"(?i)\bmode\s*:\s*[\"']?ALLOW_ANY[\"']?"
)

_RE_MESH_010 = re.compile(
    r"(?i)\bjwksUri\s*:\s*[\"']?http://(?!(?:localhost|127\.0\.0\.1|\[::1\]))[^\s\"']+"
)

_RE_MESH_011 = re.compile(
    r"(?i)(?:\baccessLogFile\s*:\s*(?:\"{2}|'{2})(?:\s|$|#)|"
    r"\bdisabled\s*:\s*[\"']?true[\"']?)"
)
_RE_MESH_011_LOG_CTX = re.compile(r"(?i)(?:accessLog|accessLogging)")

_RE_MESH_012 = re.compile(
    r"(?i)(?:\btimeout\s*:\s*[\"']?0s[\"']?\b|"
    r"\b(?:maxConnections|consecutive5xxErrors|consecutiveGatewayErrors)\s*:\s*0\b)"
)


def _redact_evidence(snippet: str) -> str:
    cleaned = snippet.strip()
    if len(cleaned) > 180:
        cleaned = cleaned[:177] + "..."
    return SECRET_REDACT_REGEX.sub(r"\1[REDACTED]\3", cleaned)


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("#", "//"))


def _compute_risk_and_grade(findings: List[MeshFinding]) -> Tuple[int, str]:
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


class ServiceMeshMTLSAuditor:
    """Static security auditor for service mesh, mTLS & east-west traffic configs."""

    def is_candidate_file(self, path: Path) -> bool:
        name_lower = path.name.lower()
        if any(kw in name_lower for kw in MESH_FILE_KEYWORDS):
            return True
        if path.suffix.lower() in MESH_EXTENSIONS:
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    return False
                head = path.read_text(encoding="utf-8", errors="ignore")[:8192]
                return bool(CONTENT_MARKERS.search(head))
            except OSError:
                return False
        return False

    def audit_content(self, content: str, file_path: str) -> List[MeshFinding]:
        findings: List[MeshFinding] = []
        seen: set[str] = set()
        lines = content.splitlines()

        def add_finding(rule_id: str, line_no: int, raw_line: str) -> None:
            rule = RULES[rule_id]
            evidence = _redact_evidence(raw_line)
            finding = MeshFinding(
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

        def recent_context(idx_zero: int, window: int = 6) -> str:
            start = max(0, idx_zero - window)
            return "\n".join(lines[start : idx_zero + 1])

        for idx, line in enumerate(lines, start=1):
            if not line.strip() or _is_comment_line(line):
                continue

            ctx = recent_context(idx - 1)

            # MESH-001: Permissive or disabled mTLS
            if _RE_MESH_001.search(line):
                add_finding("MESH-001", idx, line)

            # MESH-002: Wildcard east-west authorization
            if _RE_MESH_002.search(line) and _RE_MESH_002_CTX.search(ctx):
                add_finding("MESH-002", idx, line)

            # MESH-003: Disabled upstream TLS verification
            if _RE_MESH_003.search(line):
                add_finding("MESH-003", idx, line)

            # MESH-004: Unsafe EnvoyFilter Lua OS execution or plaintext Wasm
            if _RE_MESH_004.search(line):
                add_finding("MESH-004", idx, line)

            # MESH-005: Exposed Envoy admin interface
            if _RE_MESH_005_BIND.search(line) and (
                "admin" in line.lower() or _RE_MESH_005_ADMIN.search(ctx)
            ):
                add_finding("MESH-005", idx, line)

            # MESH-006: Deprecated TLS 1.0/1.1 or weak cipher suites
            if _RE_MESH_006.search(line):
                add_finding("MESH-006", idx, line)

            # MESH-007: Plaintext Gateway HTTP without HTTPS redirect
            if _RE_MESH_007.search(line):
                add_finding("MESH-007", idx, line)

            # MESH-008: Wildcard CORS in mesh VirtualService/Envoy
            if _RE_MESH_008.search(line) and _RE_MESH_008_CORS_CTX.search(ctx):
                add_finding("MESH-008", idx, line)

            # MESH-009: Unrestricted outbound egress (ALLOW_ANY)
            if _RE_MESH_009.search(line):
                add_finding("MESH-009", idx, line)

            # MESH-010: Plaintext JWKS URI
            if _RE_MESH_010.search(line):
                add_finding("MESH-010", idx, line)

            # MESH-011: Disabled mesh access logging
            if _RE_MESH_011.search(line) and _RE_MESH_011_LOG_CTX.search(ctx):
                add_finding("MESH-011", idx, line)

            # MESH-012: Unbounded timeout or disabled circuit breaker
            if _RE_MESH_012.search(line):
                add_finding("MESH-012", idx, line)

        return findings

    def audit_file(self, path: Path, base_dir: Path | None = None) -> List[MeshFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> MeshAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[MeshFinding] = []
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

        return MeshAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_service_mesh(target_path: str | Path) -> MeshAuditReport:
    """Convenience entrypoint for auditing a service mesh / mTLS directory or file."""
    return ServiceMeshMTLSAuditor().audit_directory(target_path)
