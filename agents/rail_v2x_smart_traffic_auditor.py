"""Smart-City Traffic Control, V2X (C-V2X/IEEE 1609.2) & Rail Signaling (CBTC/ERTMS/PTC) Security Auditor (RT-110).

Pure Python 3 stdlib static security auditor detecting cleartext CBTC/ERTMS/NTCIP
telemetry, missing IEEE 1609.2/SCMS or EURORADIO MAC verification, unauthenticated
traffic/wayside controllers, hardcoded signaling/SCMS keys, missing IT/OT
segmentation, unsigned OTA/balise updates, disabled fail-safe conflict monitors,
and V2X pseudonym tracking risks.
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
    r"""(?i)\b(euroradio_kmac_key|scms_enrollment_secret|ntcip_admin_password|rsu_mgmt_token|ptc_dispatch_key|cbtc_ap_psk|tmc_api_secret)['"]?\s*[:=]\s*['"]?([^\s'",;}{]+)['"]?"""
)


@dataclass(frozen=True)
class AuditRule:
    """Declarative static security rule for rail signaling, V2X, and smart-traffic systems."""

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
    """Single deduplicated rail / V2X / smart-traffic security finding."""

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
    """Aggregated rail signaling, V2X & smart-traffic security audit report."""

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
            "auditor": "rail_v2x_smart_traffic_auditor",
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
            "# Rail Signaling, V2X & Smart-City Traffic Security Audit Report",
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
            lines.append("No rail signaling, V2X, or smart-traffic security findings detected.")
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
                            "name": "RailV2XSmartTrafficAuditor",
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
        rule_id="RAILV2X-001",
        title="Cleartext CBTC, ERTMS/EURORADIO, PTC, or NTCIP Traffic Controller Transport",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Rail signaling (CBTC, ERTMS, PTC) or NTCIP traffic controller telemetry "
            "is transmitted in plaintext or over legacy SNMPv1/v2c without encryption."
        ),
        remediation=(
            "Enforce AES-GCM / IPsec / TLS 1.3 encryption for CBTC/PTC/EURORADIO links "
            "and migrate NTCIP controllers from SNMPv1/v2c to SNMPv3 authPriv."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:cbtc_radio_encryption|ertms_euroradio_encrypt)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:ptc_wayside_plaintext)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:ntcip_transport)['"]?\s*[:=]\s*['"]?(?:http://|udp://|snmpv1|snmpv2c|plaintext)"""
            ),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-002",
        title="Missing IEEE 1609.2 / SCMS Signature or Rail Movement Authority MAC Verification",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1565.002",
        description=(
            "Cryptographic signature or MAC validation is disabled for V2X BSM/SPaT "
            "messages (IEEE 1609.2) or ERTMS/PTC movement authorities, permitting forged commands."
        ),
        remediation=(
            "Require IEEE 1609.2 ECDSA verification via SCMS on all V2X messages and "
            "enforce CBC-MAC/AES-CMAC validation on ERTMS/PTC signaling frames."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:v2x_ieee1609_sig_verify|scms_misbehavior_check|ertms_mac_verify|ptc_hmac_validation)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-003",
        title="Unauthenticated NTCIP Traffic Controller, Wayside Interlocking, or RSU Admin Access",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre="T1078",
        description=(
            "Traffic signal controllers, Roadside Units (RSUs), wayside interlockings, "
            "or Traffic Management Center (TMC) consoles permit unauthenticated access."
        ),
        remediation=(
            "Enforce mutual-TLS or hardware-backed MFA role-based access control on "
            "all NTCIP controllers, RSUs, wayside cabinets, and TMC consoles."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:ntcip_auth_required|wayside_interlocking_auth)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:rsu_anonymous_admin|tmc_console_no_auth)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-004",
        title="Hardcoded EURORADIO KMAC, V2X SCMS, NTCIP, or Wayside Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Static EURORADIO KMAC keys, V2X SCMS enrollment secrets, NTCIP passwords, "
            "or CBTC/PTC keys are hardcoded in source or configuration files."
        ),
        remediation=(
            "Provision signaling and SCMS keys via an HSM or offline key-management "
            "ceremony referenced through runtime environment variables and rotate exposed keys."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:euroradio_kmac_key|scms_enrollment_secret|ntcip_admin_password|rsu_mgmt_token|ptc_dispatch_key|cbtc_ap_psk|tmc_api_secret)['"]?\s*[:=]\s*['"]?[A-Za-z0-9_\-!@#$%^&*]{6,}['"]?"""
            ),
        ),
        safe_patterns=(
            re.compile(r"""(?i)(?:\$\{|os\.environ|getenv|vault:|secret_ref|hsm:|kms:|<redacted>|changeme|placeholder|example)"""),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-005",
        title="Missing Segmentation Between Passenger Wi-Fi/Fare Systems and Signaling/Traffic Bus",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1599",
        description=(
            "Onboard passenger Wi-Fi, fare-collection networks, or RSU backhauls lack "
            "strict IEC 62443 / TS 50701 zone isolation from safety-critical signaling networks."
        ),
        remediation=(
            "Enforce physical air-gapping or IEC 62443 conduit firewalls with unidirectional "
            "gateways between passenger/IT networks and CBTC/TMC operational buses."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:passenger_wifi_signaling_isolated|fare_network_cbtc_segregated|rsu_backhaul_vlan_isolated|tmc_ot_it_firewall)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-006",
        title="Unverified Onboard ATP/RSU Firmware or Balise Telegram Updates",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565.001",
        description=(
            "RSU over-the-air updates, onboard ATP firmware, balise telegrams, or "
            "traffic controller updates skip cryptographic signature verification."
        ),
        remediation=(
            "Verify hardware-rooted code signatures on all ATP, RSU, and traffic-controller "
            "firmware packages before installation and validate balise telegram integrity."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:rsu_ota_signature_verify|onboard_atp_firmware_verify|balise_telegram_integrity_check)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:traffic_controller_unsigned_update)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-007",
        title="Disabled V2X Misbehavior Plausibility Checks or Signal Conflict Monitor Bypass",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565.002",
        description=(
            "V2X kinematic plausibility checks, ghost-vehicle filtering, axle-counter "
            "cross-checks, or hardware traffic-signal conflict monitors are disabled/bypassed."
        ),
        remediation=(
            "Enable V2X misbehavior detection and ghost-vehicle filtering, keep hardware "
            "conflict monitors active at all times, and cross-check axle counters against ATP."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:v2x_plausibility_check|axle_counter_cross_check|ghost_vehicle_filter_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:signal_conflict_monitor_bypass)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-008",
        title="Exposed Wayside, RSU, or NTCIP Maintenance Ports on Untrusted Interfaces",
        severity="HIGH",
        cwe="CWE-306",
        mitre="T1190",
        description=(
            "RSU SSH management, NTCIP SNMP endpoints, or wayside diagnostic ports are "
            "exposed on WAN or bound to all interfaces (0.0.0.0)."
        ),
        remediation=(
            "Bind RSU, NTCIP, and wayside diagnostic interfaces exclusively to isolated "
            "management VPNs or local physical maintenance ports."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:rsu_ssh_exposed_wan|ntcip_snmp_bind_all|wayside_diag_port_exposed)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(r"""0\.0\.0\.0:(?:161|5020)\b"""),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-009",
        title="Disabled Juridical Recorder (JRU), Wayside Audit Trail, or RSU Tamper Alerting",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.001",
        description=(
            "Juridical Recording Unit (JRU), wayside event logging, TMC audit trails, "
            "or RSU physical cabinet tamper alerts are disabled."
        ),
        remediation=(
            "Enable tamper-evident JRU, wayside, and TMC audit logging with synchronized "
            "UTC timestamps and forward RSU enclosure tamper alerts to the SOC."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:jru_audit_logging|wayside_event_log_enabled|tmc_audit_trail|rsu_tamper_alerting)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-010",
        title="Disabled TLS or SCMS Certificate Revocation (CRL) Checks on Backhaul Links",
        severity="MEDIUM",
        cwe="CWE-295",
        mitre="T1557",
        description=(
            "SCMS Certificate Revocation List (CRL) checks or TLS certificate validation "
            "on TMC/RSU/PTC back-office links are disabled."
        ),
        remediation=(
            "Enforce strict TLS 1.3 verification and timely SCMS CRL/OCSP checks to "
            "block revoked OBUs/RSUs and prevent backhaul interception."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:scms_crl_check|tmc_tls_verify|ptc_backoffice_ssl_verify)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:rsu_backhaul_insecure_tls)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-011",
        title="Missing V2X BSM, Signal Preemption (EVP), or CBTC Radio Flood Protection",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre="T1499",
        description=(
            "Rate limiting or storm control is disabled for V2X Basic Safety Messages "
            "(BSM), Emergency Vehicle Preemption (EVP), CBTC radios, or NTCIP requests."
        ),
        remediation=(
            "Configure per-sender BSM rate limits, authenticated EVP preemption quotas, "
            "and CBTC/NTCIP traffic policing to prevent denial-of-service flooding."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:v2x_bsm_rate_limit|evp_preemption_flood_guard|cbtc_radio_storm_control|ntcip_request_throttling)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="RAILV2X-012",
        title="Unrotated V2X Pseudonym Certificates or Verbose Signaling Diagnostics Exposure",
        severity="LOW",
        cwe="CWE-200",
        mitre="T1082",
        description=(
            "V2X pseudonym certificate rotation is disabled (enabling long-term vehicle "
            "tracking), or verbose signaling/RSU diagnostics are exposed in production."
        ),
        remediation=(
            "Enable periodic SCMS pseudonym certificate rotation and disable debug "
            "telemetry or credential-bearing logs on production signaling and RSU nodes."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:v2x_pseudonym_rotation)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:signaling_debug_mode|rsu_verbose_telemetry_public|tmc_expose_camera_creds_in_logs)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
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


class RailV2XSmartTrafficAuditor:
    """Static security auditor for rail signaling, V2X, and smart-city traffic systems."""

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


def audit_rail_v2x_smart_traffic(target: str | Path) -> AuditReport:
    """Convenience entry point to audit a file or directory for RAILV2X-001..RAILV2X-012."""
    return RailV2XSmartTrafficAuditor().audit_path(target)


__all__ = [
    "AuditFinding",
    "AuditReport",
    "AuditRule",
    "RailV2XSmartTrafficAuditor",
    "RULES",
    "audit_rail_v2x_smart_traffic",
]
