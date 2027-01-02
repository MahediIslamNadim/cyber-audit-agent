"""BGP, RPKI Routing, DNSSEC, Authoritative DNS & Anycast Infrastructure Security Auditor (RT-113).

Pure Python 3 stdlib static security auditor detecting disabled RPKI ROV / route-leak
protections, open recursive DNS resolvers & unrestricted AXFR zone transfers, disabled
or weak DNSSEC signing, hardcoded BGP TCP-AO/TSIG/RNDC keys, unauthenticated BGP
peering/missing GTSM, cleartext RTR/DNS forwarding, exposed router management planes,
and missing DNS Response Rate Limiting (RRL) / cache-poisoning defenses.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".go",
    ".java",
    ".rs",
    ".c",
    ".cpp",
    ".h",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".xml",
    ".properties",
    ".sh",
    ".tf",
    ".hcl",
}

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
}

_CRED_REDACT_RE = re.compile(
    r"""(?i)\b(bgp_neighbor_password|bgp_tcp_ao_key|dns_tsig_secret|rpki_rtr_key|registrar_api_token|dns_control_rndc_key|netconf_password)['"]?\s*[:=]\s*['"]?([^\s'",;}{]+)['"]?"""
)


@dataclass(frozen=True)
class AuditRule:
    """Declarative static security rule for BGP, RPKI, DNSSEC, and Anycast routing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    description: str
    remediation: str
    patterns: Tuple[re.Pattern[str], ...]
    safe_patterns: Tuple[re.Pattern[str], ...] = ()


@dataclass
class AuditFinding:
    """Single deduplicated BGP / RPKI / DNSSEC security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    file_path: str
    line_number: int
    evidence: str
    description: str
    remediation: str
    fingerprint: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "mitre": self.mitre,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "description": self.description,
            "remediation": self.remediation,
            "fingerprint": self.fingerprint,
        }


@dataclass
class AuditReport:
    """Aggregated BGP, RPKI, DNSSEC & Anycast routing security audit report."""

    target: str
    files_scanned: int
    findings: List[AuditFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "auditor": "bgp_rpki_dnssec_routing_auditor",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# BGP, RPKI, DNSSEC & Anycast Routing Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Severity Breakdown:** CRITICAL={counts['CRITICAL']}, "
                f"HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No BGP, RPKI, DNSSEC, or authoritative DNS security findings detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Evidence |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in self.findings:
            safe_ev = f.evidence.replace("|", "\\|")
            lines.append(
                f"| {f.rule_id} | {f.severity} | {f.cwe} | {f.mitre} | "
                f"`{f.file_path}:{f.line_number}` | `{safe_ev}` |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        severity_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        rules_index: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for f in self.findings:
            if f.rule_id not in rules_index:
                rules_index[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "severity": f.severity,
                        "cwe": f.cwe,
                        "mitre": f.mitre,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": severity_map.get(f.severity, "warning"),
                    "message": {"text": f"{f.title}: {f.evidence}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "BGPRPKIDNSSECRoutingAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_index.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Tuple[AuditRule, ...] = (
    AuditRule(
        rule_id="BGPDNS-001",
        title="Disabled RPKI Route Origin Validation (ROV) or Invalid Prefix Acceptance",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1584.004",
        description=(
            "RPKI Route Origin Validation (ROV) or IRR prefix filtering is disabled, "
            "or RPKI-invalid BGP announcements are accepted, exposing traffic to BGP hijacks."
        ),
        remediation=(
            "Enable RPKI ROV on all edge routers, strictly drop RPKI-invalid prefixes, "
            "and enforce IRR-generated prefix filters per MANRS best practices."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:rpki_rov_enabled|rpki_strict_drop_invalid|irr_prefix_filter_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:bgp_accept_rpki_invalid)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-002",
        title="Open Recursive DNS Resolver or Unrestricted AXFR/IXFR Zone Transfer",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre="T1498.002",
        description=(
            "DNS server permits open recursion from any source (enabling DNS amplification "
            "DDoS) or allows unrestricted AXFR/IXFR zone transfers exposing internal records."
        ),
        remediation=(
            "Restrict recursive resolution to trusted internal subnets and limit AXFR/IXFR "
            "zone transfers strictly to authenticated secondary nameservers via TSIG + IP ACLs."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:dns_open_recursion|allow_recursion_any|allow_transfer_any)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:axfr_restrict_acl)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-003",
        title="Disabled DNSSEC Validation/Signing or Weak Legacy DNSSEC Algorithm",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1557",
        description=(
            "DNSSEC validation or authoritative zone signing is disabled, uses deprecated "
            "RSA-SHA1/DSA algorithms, or exposes walkable NSEC zones."
        ),
        remediation=(
            "Enable DNSSEC validation and sign authoritative zones with ECDSA P-256 "
            "(Algorithm 13) or Ed25519 (Algorithm 15) using NSEC3 opt-out/minimized hashing."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:dnssec_validation|dnssec_signing_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:dnssec_algo)['"]?\s*[:=]\s*['"]?(?:rsasha1|dsa|rsa_sha1)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:dnssec_nsec_walkable)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-004",
        title="Hardcoded BGP TCP-AO/MD5 Peer Secret, DNS TSIG Key, or Registrar Token",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Static BGP neighbor passwords, TCP-AO keys, DNS TSIG/RNDC secrets, RPKI "
            "RTR keys, or domain registrar API tokens are hardcoded in configuration."
        ),
        remediation=(
            "Store BGP, TSIG, RNDC, and registrar credentials in a secrets manager or "
            "router encrypted keychain referenced via environment variables and rotate exposed keys."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bgp_neighbor_password|bgp_tcp_ao_key|dns_tsig_secret|rpki_rtr_key|registrar_api_token|dns_control_rndc_key|netconf_password)['"]?\s*[:=]\s*['"]?[A-Za-z0-9_\-!@#$%^&*]{6,}['"]?"""
            ),
        ),
        safe_patterns=(
            re.compile(r"""(?i)(?:\$\{|os\.environ|getenv|vault:|secret_ref|hsm:|kms:|<redacted>|changeme|placeholder|example)"""),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-005",
        title="Unauthenticated BGP Peering or Missing GTSM (TTL Security RFC 5082)",
        severity="HIGH",
        cwe="CWE-306",
        mitre="T1557",
        description=(
            "BGP sessions omit TCP-AO/MD5 authentication or Generalized TTL Security "
            "Mechanism (GTSM), enabling off-path TCP reset and session hijacking."
        ),
        remediation=(
            "Enable BGP TCP-AO (RFC 5925) or MD5 authentication alongside GTSM "
            "(ttl-security hops 1) on all direct eBGP peering sessions."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bgp_tcp_ao_enabled|bgp_md5_auth_enabled|bgp_gtsm_ttl_security)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:bgp_ebgp_multihop_unrestricted)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-006",
        title="Missing BGP Max-Prefix Limits, Route-Leak Guard (RFC 9234 OTC), or Bogon Filtering",
        severity="HIGH",
        cwe="CWE-770",
        mitre="T1498",
        description=(
            "BGP peering lacks maximum-prefix session caps, RFC 9234 Only-to-Customer "
            "(OTC) route-leak prevention, flap damping, or bogon/martian prefix filters."
        ),
        remediation=(
            "Configure strict per-peer max-prefix limits, enable RFC 9234 BGP Roles/OTC "
            "route-leak protection, and filter bogon/martian IPv4/IPv6 prefixes."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bgp_max_prefix_limit_enabled|bgp_otc_route_leak_guard|bgp_route_flap_damping|bgp_bogons_filter_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-007",
        title="Cleartext DNS Forwarding (Missing DoT/DoH) or Unencrypted RPKI-RTR Transport",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Upstream DNS forwarding, zone transfers, or RPKI-to-Router (RTR) cache "
            "sessions run in plaintext without TLS (DoT/DoH/XFR-over-TLS) or SSH."
        ),
        remediation=(
            "Encrypt upstream DNS with DoT/DoH, use XFR-over-TLS (RFC 9103) for zone "
            "syncs, and secure RPKI-RTR sessions over TLS or SSH."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:dns_upstream_dot_doh_enabled|rpki_rtr_tls_ssh_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:dns_zone_sync_plaintext)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:rpki_rtr_transport)['"]?\s*[:=]\s*['"]?(?:tcp://|plaintext)"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-008",
        title="Exposed Router/DNS Control Plane (RNDC, NETCONF) on Untrusted Interfaces",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "DNS RNDC control channels, router NETCONF interfaces, or management planes "
            "are exposed on WAN or bound to all interfaces (0.0.0.0) without ACLs."
        ),
        remediation=(
            "Bind RNDC (953) and NETCONF (830) exclusively to loopback or out-of-band "
            "management VRFs protected by strict control-plane ACLs."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:rndc_listen_all|netconf_exposed_wan)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:router_mgmt_acl_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(r"""0\.0\.0\.0:(?:953|830)\b"""),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-009",
        title="Disabled BMP Routing Telemetry, RPKI Audit Logging, or DNS RPZ Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.001",
        description=(
            "BGP Monitoring Protocol (BMP) telemetry, RPKI validation audit logs, "
            "peer state-change logs, or DNS RPZ threat logs are disabled."
        ),
        remediation=(
            "Enable BMP (RFC 7854) route monitoring, RPKI validation logging, and DNS "
            "RPZ/anomaly logging forwarded to an immutable SIEM."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bmp_telemetry_enabled|rpki_audit_logging|dns_rpz_logging|bgp_peer_state_audit_log)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-010",
        title="Disabled DNS Cache-Poisoning Defenses or QNAME Minimization",
        severity="MEDIUM",
        cwe="CWE-345",
        mitre="T1565.002",
        description=(
            "DNS resolver disables source-port randomization, 0x20 case randomization, "
            "bailiwick checks, or RFC 9156 QNAME minimization."
        ),
        remediation=(
            "Keep full 16-bit UDP source-port randomization, bailiwick validation, "
            "0x20 encoding, and QNAME minimization enabled on recursive resolvers."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:dns_source_port_randomization|dns_qname_minimization|dns_0x20_case_randomization|dns_bailiwick_check)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-011",
        title="Missing DNS Response Rate Limiting (RRL) or Anycast DDoS Scrubbing Guardrails",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre="T1498.002",
        description=(
            "Authoritative DNS Response Rate Limiting (RRL), TCP connection limits, "
            "BGP Flowspec, or Anycast DDoS scrubbing protections are disabled."
        ),
        remediation=(
            "Enable DNS RRL on authoritative servers, enforce TCP connection quotas, "
            "and deploy Anycast scrubbing with authenticated BGP Flowspec mitigation."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:dns_rrl_enabled|anycast_ddos_scrubbing|dns_tcp_connection_limit|bgp_flowspec_protection)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BGPDNS-012",
        title="Exposed DNS Version Banner (CHAOS version.bind) or Verbose BGP Packet Dumps",
        severity="LOW",
        cwe="CWE-200",
        mitre="T1082",
        description=(
            "Authoritative DNS exposes software version/hostname via CHAOS queries, "
            "leaks internal split-horizon views, or runs verbose BGP packet debug dumps."
        ),
        remediation=(
            "Suppress version.bind and hostname.bind CHAOS responses, isolate internal "
            "DNS views, and disable verbose BGP packet debugging in production."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:dns_expose_version_bind|dns_chaos_hostname_leak|bgp_debug_dump_packets|dns_expose_internal_views)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Redact secret values in matched evidence lines before reporting."""
    redacted = _CRED_REDACT_RE.sub(r"\1=[REDACTED]", line.strip())
    if len(redacted) > 180:
        return redacted[:177] + "..."
    return redacted


def _compute_fingerprint(rule_id: str, file_path: str, line_number: int, evidence: str) -> str:
    raw = f"{rule_id}|{file_path}|{line_number}|{evidence}".encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:16]


def _compute_grade(risk_score: int) -> str:
    if risk_score == 0:
        return "A"
    if risk_score <= 15:
        return "B"
    if risk_score <= 35:
        return "C"
    if risk_score <= 60:
        return "D"
    return "F"


class BGPRPKIDNSSECRoutingAuditor:
    """Static security auditor for BGP, RPKI, DNSSEC, and authoritative DNS infrastructure."""

    def __init__(self, rules: Sequence[AuditRule] = RULES) -> None:
        self.rules: Tuple[AuditRule, ...] = tuple(rules)

    def _iter_files(self, target_path: Path) -> Iterable[Path]:
        if target_path.is_file():
            yield target_path
            return
        for root, dirs, files in os.walk(target_path):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
            for fname in sorted(files):
                fpath = Path(root) / fname
                if fpath.suffix.lower() in SUPPORTED_EXTENSIONS or fname.lower().startswith(".env"):
                    yield fpath

    def audit_file(self, file_path: str | Path) -> List[AuditFinding]:
        path = Path(file_path)
        findings: List[AuditFinding] = []
        seen: set[str] = set()
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return findings

        rel_path = str(path)
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            for rule in self.rules:
                if any(sp.search(raw_line) for sp in rule.safe_patterns):
                    continue
                if any(pat.search(raw_line) for pat in rule.patterns):
                    evidence = _redact_evidence(raw_line)
                    fp = _compute_fingerprint(rule.rule_id, rel_path, line_no, evidence)
                    if fp in seen:
                        continue
                    seen.add(fp)
                    findings.append(
                        AuditFinding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            cwe=rule.cwe,
                            mitre=rule.mitre,
                            file_path=rel_path,
                            line_number=line_no,
                            evidence=evidence,
                            description=rule.description,
                            remediation=rule.remediation,
                            fingerprint=fp,
                        )
                    )
        return findings

    def audit_path(self, target: str | Path) -> AuditReport:
        target_path = Path(target)
        files_scanned = 0
        all_findings: List[AuditFinding] = []
        seen_fps: set[str] = set()

        for fpath in self._iter_files(target_path):
            files_scanned += 1
            for finding in self.audit_file(fpath):
                if finding.fingerprint not in seen_fps:
                    seen_fps.add(finding.fingerprint)
                    all_findings.append(finding)

        raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in all_findings)
        risk_score = min(100, raw_score)
        grade = _compute_grade(risk_score)
        return AuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
        )


def audit_bgp_rpki_dnssec_routing(target: str | Path) -> AuditReport:
    """Convenience entry point to audit a file or directory for BGPDNS-001..BGPDNS-012."""
    return BGPRPKIDNSSECRoutingAuditor().audit_path(target)


__all__ = [
    "AuditFinding",
    "AuditReport",
    "AuditRule",
    "BGPRPKIDNSSECRoutingAuditor",
    "RULES",
    "audit_bgp_rpki_dnssec_routing",
]
