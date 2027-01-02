"""Data Center BMC, IPMI, Redfish, iDRAC/iLO Out-of-Band Management Security Auditor (RT-115).

Pure Python 3 stdlib static security auditor detecting IPMI Cipher Suite 0 / v1.5
bypasses, unauthenticated Redfish/OpenBMC access, cleartext KVM/SOL/Virtual-Media,
hardcoded BMC/iDRAC/iLO credentials, missing OOB VLAN isolation, unsigned BMC/BIOS
firmware updates, legacy Telnet/SNMPv1 services, unrestricted in-band KCS channels,
and missing SEL/chassis-intrusion audit logging.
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
    r"""(?i)\b(bmc_admin_password|ipmi_kg_key|redfish_api_token|idrac_root_password|ilo_admin_pass|openbmc_service_password|ipmi_cipher_key)['"]?\s*[:=]\s*['"]?([^\s'",;}{]+)['"]?"""
)


@dataclass(frozen=True)
class AuditRule:
    """Declarative static security rule for BMC, IPMI, Redfish & OOB management."""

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
    """Single deduplicated BMC / IPMI / Redfish security finding."""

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
    """Aggregated BMC, IPMI, Redfish & OOB management security audit report."""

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
            "auditor": "bmc_ipmi_redfish_oob_auditor",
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
            "# Data Center BMC, IPMI, Redfish & OOB Management Security Audit Report",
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
            lines.append("No BMC, IPMI, Redfish, or out-of-band management security findings detected.")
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
                            "name": "BMCIPMIRedfishOOBAuditor",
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
        rule_id="BMCOOB-001",
        title="IPMI Cipher Suite 0 Bypass, Legacy IPMI v1.5, or Anonymous RAKP Login",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre="T1078",
        description=(
            "IPMI Cipher Suite 0 (null authentication), legacy IPMI v1.5, or anonymous "
            "RAKP login is enabled, allowing trivial passwordless BMC root takeover."
        ),
        remediation=(
            "Disable IPMI Cipher Suite 0 and IPMI v1.5; enforce IPMI v2.0 Cipher Suite 17 "
            "(HMAC-SHA256 + AES-CBC-128) or migrate exclusively to Redfish over HTTPS."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:ipmi_cipher_zero_enabled|ipmi_v15_enabled|ipmi_allow_anonymous_login|rakp_null_auth_allowed)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-002",
        title="Unauthenticated Redfish API, OpenBMC, or iDRAC/iLO Management Access",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "Redfish REST API, OpenBMC web/console, or iDRAC/iLO management interface "
            "disables authentication, permitting unauthorized power, BIOS, and OS control."
        ),
        remediation=(
            "Require strong RBAC authentication with MFA or client-certificate mTLS on "
            "all Redfish, OpenBMC, iDRAC, and iLO management endpoints."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:redfish_auth_required|ilo_require_auth)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:bmc_anonymous_access|idrac_allow_unauth_redfish)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-003",
        title="Cleartext Redfish API, Unencrypted KVM/SOL Console, or Plaintext Virtual Media",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Redfish endpoints use http://, KVM/Serial-over-LAN (SOL) sessions lack "
            "encryption, or virtual-media ISO mounting omits TLS verification."
        ),
        remediation=(
            "Enforce TLS 1.3 for all Redfish APIs, KVM consoles, SOL sessions, and "
            "remote Virtual-Media ISO/image mounts."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:redfish_url)['"]?\s*[:=]\s*['"]?http://"""
            ),
            re.compile(
                r"""(?i)\b(?:bmc_kvm_encryption|virtual_media_tls_required)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:ipmi_sol_plaintext)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-004",
        title="Hardcoded BMC, IPMI Kg, Redfish, iDRAC, or iLO Administrative Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Static BMC/iDRAC/iLO admin passwords, IPMI Kg keys, or Redfish API tokens "
            "are hardcoded in automation scripts or infrastructure configuration."
        ),
        remediation=(
            "Retrieve BMC/Redfish credentials dynamically from a secrets vault or PAM "
            "broker via environment references and rotate any exposed factory/admin passwords."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bmc_admin_password|ipmi_kg_key|redfish_api_token|idrac_root_password|ilo_admin_pass|openbmc_service_password|ipmi_cipher_key)['"]?\s*[:=]\s*['"]?[A-Za-z0-9_\-!@#$%^&*]{6,}['"]?"""
            ),
        ),
        safe_patterns=(
            re.compile(r"""(?i)(?:\$\{|os\.environ|getenv|vault:|secret_ref|hsm:|kms:|<redacted>|changeme|placeholder|example)"""),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-005",
        title="BMC Exposed on Public/Production Network Instead of Isolated OOB VLAN",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1599",
        description=(
            "BMC management interface lacks dedicated Out-of-Band (OOB) VLAN isolation, "
            "is exposed on a public IP, binds all interfaces, or exposes host USB-NIC bridge."
        ),
        remediation=(
            "Place all BMC/iDRAC/iLO ports on an air-gapped OOB management VLAN behind "
            "bastion jump hosts and disable host-to-BMC USB-NIC passthrough."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bmc_oob_vlan_isolated)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:bmc_public_ip_exposed|bmc_host_usb_nic_enabled|redfish_bind_all_interfaces)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-006",
        title="Unsigned BMC/BIOS Firmware Updates or Disabled Anti-Rollback Protection",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1542.001",
        description=(
            "BMC or BIOS capsule firmware signature verification or hardware anti-rollback "
            "protection is disabled, enabling persistent rootkit/bootkit flashing."
        ),
        remediation=(
            "Enforce cryptographic vendor signature verification and hardware anti-rollback "
            "fuse checks on all BMC/OpenBMC and BIOS/UEFI firmware updates."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bmc_firmware_sig_verify|bios_capsule_sig_verify|firmware_anti_rollback_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:bmc_allow_unsigned_flash)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-007",
        title="Legacy Insecure BMC Services Enabled (Telnet, HTTP, SNMPv1/v2c, Unrestricted IPMI-LAN)",
        severity="HIGH",
        cwe="CWE-306",
        mitre="T1021",
        description=(
            "Legacy plaintext BMC management services (Telnet, non-redirected HTTP, "
            "SNMPv1/v2c, or unrestricted IPMI-over-LAN) are enabled."
        ),
        remediation=(
            "Disable Telnet, HTTP, and SNMPv1/v2c on BMCs; migrate monitoring to SNMPv3 "
            "authPriv or Redfish telemetry over HTTPS."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bmc_telnet_enabled|bmc_http_redirect_disabled|bmc_snmp_v1_v2_enabled|ipmi_over_lan_unrestricted)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-008",
        title="Unrestricted Host-to-BMC In-Band KCS/BT or Redfish Host Interface",
        severity="HIGH",
        cwe="CWE-250",
        mitre="T1068",
        description=(
            "Compromised host OS can issue unrestricted IPMI KCS/BT commands or unauthenticated "
            "Redfish host-interface calls to pivot into the BMC firmware."
        ),
        remediation=(
            "Set IPMI in-band KCS/BT to restricted or allowlist mode during OS runtime "
            "and require authentication on the Redfish Host Interface."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bmc_kcs_allow_all|bmc_redfish_host_interface_unauth)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:ipmi_inband_kcs_restricted|host_bmc_firewall_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-009",
        title="Disabled System Event Log (SEL) Forwarding, Redfish Audit, or Chassis Intrusion Alerts",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.001",
        description=(
            "BMC System Event Log (SEL) remote syslog forwarding, Redfish audit logging, "
            "firmware-flash logs, or physical chassis intrusion alerts are disabled."
        ),
        remediation=(
            "Forward BMC SEL and Redfish audit logs over TLS syslog to an external SIEM "
            "and enable physical chassis-intrusion alerting."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bmc_sel_syslog_forwarding|redfish_audit_logging|chassis_intrusion_alert_enabled|bmc_firmware_audit_log)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-010",
        title="Disabled TLS Certificate Validation or Missing mTLS on Redfish/BMC Automation",
        severity="MEDIUM",
        cwe="CWE-295",
        mitre="T1557",
        description=(
            "OOB provisioning or monitoring skips TLS certificate verification for Redfish "
            "or iDRAC/OpenBMC APIs, exposing bare-metal control to MitM interception."
        ),
        remediation=(
            "Provision internal PKI certificates onto BMCs and enforce strict TLS "
            "validation (and mTLS where supported) in all Redfish automation clients."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:redfish_tls_verify|bmc_ssl_verify|openbmc_mtls_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:idrac_insecure_tls)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-011",
        title="Missing BMC Account Lockout, Redfish Rate Limiting, or Idle Session Timeout",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre="T1110",
        description=(
            "BMC account lockout, Redfish API rate limiting, RAKP brute-force throttling, "
            "or idle session timeouts are disabled."
        ),
        remediation=(
            "Enable failed-login account lockout, enforce Redfish/RAKP rate limiting, "
            "and configure short idle session timeouts on all BMC accounts."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bmc_account_lockout_enabled|redfish_rate_limit_enabled|bmc_session_timeout_enforced|ipmi_rakp_rate_limit)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="BMCOOB-012",
        title="Verbose BMC Debug Shell, Redfish OEM Error Traces, or Public FRU Banner Leakage",
        severity="LOW",
        cwe="CWE-200",
        mitre="T1082",
        description=(
            "BMC debug shell is enabled in production, Redfish returns verbose OEM error "
            "traces, or serial console banners / FRU hardware inventory leak publicly."
        ),
        remediation=(
            "Disable BMC debug shells in production images, suppress verbose OEM error "
            "details, and restrict FRU hardware inventory queries to authenticated admins."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bmc_debug_shell_enabled|redfish_verbose_oem_errors|bmc_expose_serial_console_banner|ipmi_dump_fru_public)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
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


class BMCIPMIRedfishOOBAuditor:
    """Static security auditor for data center BMC, IPMI, Redfish & OOB management."""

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


def audit_bmc_ipmi_redfish_oob(target: str | Path) -> AuditReport:
    """Convenience entry point to audit a file or directory for BMCOOB-001..BMCOOB-012."""
    return BMCIPMIRedfishOOBAuditor().audit_path(target)


__all__ = [
    "AuditFinding",
    "AuditReport",
    "AuditRule",
    "BMCIPMIRedfishOOBAuditor",
    "RULES",
    "audit_bmc_ipmi_redfish_oob",
]
