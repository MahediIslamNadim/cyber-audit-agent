"""Maritime & Aviation Operational Systems (AIS/NMEA/ECDIS/ADS-B/ACARS/ARINC) Security Auditor (RT-108).

Pure Python 3 stdlib static security auditor detecting misconfigurations,
cleartext telemetry, missing cryptographic authentication, unsegmented IFE/bridge
buses, unverified ENC/ARINC 424 navigation updates, and hardcoded Satcom/VSAT
credentials across maritime and aviation operational code and configuration files.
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
    r"""(?i)\b(vsat_password|inmarsat_api_key|acars_secret|avionics_maint_pin|ecdis_admin_pass|satcom_api_token|cpdlc_psk)['"]?\s*[:=]\s*['"]?([^\s'",;}{]+)['"]?"""
)


@dataclass(frozen=True)
class AuditRule:
    """Declarative static security rule for maritime & aviation operational systems."""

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
    """Single deduplicated maritime/aviation security finding."""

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
    """Aggregated maritime & aviation security audit report."""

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
            "auditor": "maritime_aviation_avionics_auditor",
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
            "# Maritime & Aviation Avionics Security Audit Report",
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
            lines.append("No maritime or aviation operational security findings detected.")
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
                            "name": "MaritimeAviationAvionicsAuditor",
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
        rule_id="MARAV-001",
        title="Cleartext NMEA 0183 / AIS / ADS-B / ACARS Telemetry Transport",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Navigation or avionics telemetry (NMEA 0183, AIS, ADS-B, ACARS, or VDL2) "
            "is transmitted over unencrypted TCP/UDP/HTTP channels without TLS/IPsec."
        ),
        remediation=(
            "Wrap NMEA/AIS/ADS-B/ACARS feeds inside mutual-TLS (mTLS) or IPsec VPN "
            "tunnels and disable plaintext telemetry endpoints."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:nmea_transport|ais_feed_url|adsb_stream_url|acars_endpoint)['"]?\s*[:=]\s*['"]?(?:http://|tcp://|udp://|plaintext)"""
            ),
            re.compile(
                r"""(?i)\b(?:vdl2_plaintext|acars_plaintext|nmea_cleartext)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="MARAV-002",
        title="Missing Cryptographic Message Authentication on AIS/VDES, ACARS, or CPDLC",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1565.002",
        description=(
            "Message authentication or digital signature verification is disabled for "
            "AIS/VDES, ACARS, or CPDLC uplinks, permitting forged ATC clearances or ghost targets."
        ),
        remediation=(
            "Enforce cryptographic MAC/digital signatures (e.g., ACARS Message Security "
            "ARINC 823, VDES PKI) and reject unauthenticated uplinks."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:ais_signature_verify|acars_mac_check|cpdlc_auth_required|vdes_integrity_check)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="MARAV-003",
        title="Unauthenticated ECDIS, Bridge Gateway, or EFB Access",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre="T1078",
        description=(
            "Electronic Chart Display and Information System (ECDIS), bridge network "
            "gateway, Electronic Flight Bag (EFB), or FMS upload endpoint permits anonymous access."
        ),
        remediation=(
            "Require strong role-based authentication and hardware-backed MFA/smartcards "
            "on ECDIS consoles, bridge gateways, and EFB/FMS data-loading interfaces."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:ecdis_auth_required|efb_require_auth|fms_upload_auth)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:bridge_gateway_anonymous|ecdis_anonymous_access)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="MARAV-004",
        title="Hardcoded Satcom, VSAT, ACARS, or Avionics Maintenance Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Static credentials, API keys, or maintenance PINs for VSAT, Inmarsat, "
            "ACARS, CPDLC, or ECDIS administration are hardcoded in source or config."
        ),
        remediation=(
            "Move Satcom/VSAT and avionics credentials into an HSM or secrets manager "
            "referenced via environment variables and rotate exposed secrets."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:vsat_password|inmarsat_api_key|acars_secret|avionics_maint_pin|ecdis_admin_pass|satcom_api_token|cpdlc_psk)['"]?\s*[:=]\s*['"]?[A-Za-z0-9_\-!@#$%^&*]{6,}['"]?"""
            ),
        ),
        safe_patterns=(
            re.compile(r"""(?i)(?:\$\{|os\.environ|getenv|vault:|secret_ref|kms:|<redacted>|changeme|placeholder|example)"""),
        ),
    ),
    AuditRule(
        rule_id="MARAV-005",
        title="Missing Segmentation Between Passenger/Crew Wi-Fi (IFE) and Avionics/Bridge Bus",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1599",
        description=(
            "In-Flight Entertainment (IFE) or crew/passenger Wi-Fi lacks strict VLAN/firewall "
            "isolation from ARINC 429/664 avionics buses or NMEA 2000 bridge networks."
        ),
        remediation=(
            "Enforce physical air-gapping or unidirectional data diodes between IFE/crew "
            "networks and safety-critical ARINC 664 / NMEA 2000 control domains."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:ife_avionics_isolation|crew_wifi_bridge_vlan_isolated|arinc664_vlan_segregation|nmea2000_gateway_firewall)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="MARAV-006",
        title="Unverified Electronic Navigational Chart (ENC S-63) or ARINC 424 Database Updates",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565.001",
        description=(
            "Chart or navigation database updates (IHO S-63 ENC, ARINC 424) skip signature "
            "or checksum verification, or ECDIS USB autorun is enabled."
        ),
        remediation=(
            "Verify IHO S-63 and ARINC 424 cryptographic signatures before loading onto "
            "ECDIS/FMS systems and disable USB autorun on bridge workstations."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:enc_s63_signature_verify|arinc424_navdb_verify|efb_chart_checksum_verify)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:ecdis_usb_autorun)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="MARAV-007",
        title="Disabled Multi-Sensor Cross-Check Against AIS / ADS-B / GNSS Spoofing",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565.002",
        description=(
            "Cross-validation between ADS-B and multilateration (MLAT), AIS and marine radar, "
            "or GNSS and inertial navigation (INS) is disabled, leaving navigation blind to spoofing."
        ),
        remediation=(
            "Enable multi-sensor fusion cross-checks (ADS-B/MLAT, AIS/radar, GNSS/INS) "
            "with kinematic plausibility alerts."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:adsb_mlat_cross_check|ais_radar_correlation|gnss_ins_cross_check|transponder_spoof_detection)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="MARAV-008",
        title="Exposed Avionics/Bridge Maintenance Ports (ARINC 615A, VDR, NMEA Bridge)",
        severity="HIGH",
        cwe="CWE-306",
        mitre="T1190",
        description=(
            "ARINC 615A airborne data loader, Voyage Data Recorder (VDR), or NMEA/ADS-B "
            "TCP bridge is bound to all interfaces (0.0.0.0) or exposed remotely."
        ),
        remediation=(
            "Restrict ARINC 615A data loaders, VDR interfaces, and NMEA/ADS-B bridges to "
            "isolated local management interfaces and disable remote access while underway/in-flight."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:arinc615a_loader_exposed|vdr_remote_access|nmea_tcp_bind_all)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(r"""0\.0\.0\.0:(?:10110|30003|30005)\b"""),
        ),
    ),
    AuditRule(
        rule_id="MARAV-009",
        title="Disabled VDR, FDM, or ECDIS Tamper-Evident Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.001",
        description=(
            "Voyage Data Recorder (VDR), Flight Data Monitoring (FDM), ACARS, or ECDIS "
            "audit logging is disabled, obstructing incident forensics and regulatory compliance."
        ),
        remediation=(
            "Enable tamper-evident, append-only audit logging on VDR, FDM, ACARS, and "
            "ECDIS systems with synchronized UTC timestamps."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:vdr_audit_logging|fdm_integrity_log|acars_audit_trail|ecdis_event_log_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="MARAV-010",
        title="Disabled TLS Certificate Verification on Satcom, VSAT, or Aviation Ground Links",
        severity="MEDIUM",
        cwe="CWE-295",
        mitre="T1557",
        description=(
            "TLS certificate validation is disabled for Satcom, VSAT, SWIM, or ground-link "
            "APIs, exposing operational data links to man-in-the-middle interception."
        ),
        remediation=(
            "Enforce strict TLS 1.3 certificate validation and pin trusted aviation/maritime "
            "PKI root CAs on all Satcom and ground-link connections."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:satcom_tls_verify|vsat_ssl_verify|swims_tls_verify)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:ground_link_insecure_tls)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="MARAV-011",
        title="Missing Rate Limiting or Flood Protection on NMEA 2000 / ARINC 664 / AIS Ingest",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre="T1499",
        description=(
            "Bus traffic policing or receiver rate limiting is disabled for NMEA 2000, "
            "ARINC 664 AFDX, AIS, or ADS-B ingestion, enabling bus saturation or DoS."
        ),
        remediation=(
            "Configure ARINC 664 BAG traffic policing, NMEA 2000 frame rate limiters, and "
            "AIS/ADS-B receiver flood thresholds."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:nmea2000_rate_limit|arinc664_traffic_policing|ais_flood_protection|adsb_ingest_rate_limit)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="MARAV-012",
        title="Verbose Avionics/Bridge Diagnostics or Sensitive Vessel/Tail Identifier Leakage",
        severity="LOW",
        cwe="CWE-200",
        mitre="T1082",
        description=(
            "Avionics or ECDIS debug diagnostics are enabled in production, or sensitive "
            "crew manifests / private aircraft tail identifiers are broadcast unmasked."
        ),
        remediation=(
            "Disable verbose diagnostics in operational builds, enable ICAO PIA tail-number "
            "masking where applicable, and strip crew PII from AIS broadcasts."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:avionics_debug_mode|ecdis_verbose_diagnostics|ais_broadcast_crew_manifest)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:adsb_private_tail_masking)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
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


class MaritimeAviationAvionicsAuditor:
    """Static security auditor for maritime and aviation operational configurations."""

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


def audit_maritime_aviation_avionics(target: str | Path) -> AuditReport:
    """Convenience entry point to audit a file or directory for MARAV-001..MARAV-012."""
    return MaritimeAviationAvionicsAuditor().audit_path(target)


__all__ = [
    "AuditFinding",
    "AuditReport",
    "AuditRule",
    "MaritimeAviationAvionicsAuditor",
    "RULES",
    "audit_maritime_aviation_avionics",
]
