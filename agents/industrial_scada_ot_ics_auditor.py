"""RT-103: Industrial SCADA, OT/ICS (Modbus / DNP3 / OPC-UA / BACnet) & PLC Network Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for OT/ICS and SCADA deployments:
OPC-UA security policies, Modbus TCP / S7comm encryption & write protections,
DNP3 Secure Authentication, BACnet/SC, Purdue Model IT/OT segmentation,
Safety Instrumented System (SIS) isolation, PLC firmware signing, and OT audit logging.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".c",
        ".h",
        ".cpp",
        ".rs",
        ".go",
        ".js",
        ".ts",
        ".sh",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".tf",
        ".hcl",
        ".env",
        ".xml",
    }
)

SUPPORTED_FILENAMES: frozenset[str] = frozenset(
    {
        "scada.conf",
        "modbus.conf",
        "opcua_server.yaml",
        "plc_config.json",
    }
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
        "target",
    }
)

_CRED_REDACT_RE = re.compile(
    r"(?i)(\b(?:plc_?engineering_?password|scada_?admin_?password|opcua_?private_?key_?pass|"
    r"historian_?api_?key|rtu_?auth_?secret)['\"]?\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class IndustrialIcsRule:
    """Declarative rule definition for Industrial SCADA & OT/ICS security auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    description: str
    remediation: str
    patterns: tuple[re.Pattern[str], ...]
    safe_patterns: tuple[re.Pattern[str], ...] = ()


@dataclass
class IndustrialIcsFinding:
    """Single deduplicated security finding emitted by IndustrialScadaOtIcsAuditor."""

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
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file_path}|{self.line_number}|{self.evidence}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class IndustrialIcsAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[IndustrialIcsFinding] = field(default_factory=list)
    risk_score: int = 0
    risk_grade: str = "A"
    summary_by_severity: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "risk_score": self.risk_score,
            "risk_grade": self.risk_grade,
            "summary_by_severity": dict(self.summary_by_severity),
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_markdown(self) -> str:
        lines: list[str] = [
            "# Industrial SCADA, OT/ICS & PLC Network Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No Industrial SCADA or OT/ICS security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Title |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | {f.mitre} | {loc} | {f.title} |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> dict[str, Any]:
        """Export findings in SARIF 2.1.0 format for CI/CD code scanning."""
        severity_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        rules_meta: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for f in self.findings:
            if f.rule_id not in rules_meta:
                rules_meta[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "cwe": f.cwe,
                        "mitre": f.mitre,
                        "severity": f.severity,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": severity_map.get(f.severity, "warning"),
                    "message": {
                        "text": f"{f.title} ({f.cwe}, {f.mitre}): {f.evidence}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "fingerprints": {"primaryLocationLineHash": f.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/IndustrialScadaOtIcsAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


DEFAULT_RULES: tuple[IndustrialIcsRule, ...] = (
    IndustrialIcsRule(
        rule_id="ICS-001",
        title="Unauthenticated OPC-UA Anonymous Login or SecurityPolicy None",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre="T0800",
        description=(
            "OPC-UA server permits anonymous client sessions or sets SecurityPolicy "
            "to None, allowing unauthenticated reading and manipulation of PLC nodes."
        ),
        remediation=(
            "Disable anonymous OPC-UA logins and enforce Basic256Sha256 or "
            "Aes128_Sha256_RsaOaep with SignAndEncrypt and mutual X.509 certificates."
        ),
        patterns=(
            _compile(r"\b(?:opcua_security_policy|opcua_security_mode)['\"]?\s*[:=]\s*['\"]?none['\"]?"),
            _compile(r"\bopcua_allow_anonymous['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-002",
        title="Cleartext Modbus TCP or S7comm Exposed Without TLS / Secure Gateway",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre="T0842",
        description=(
            "Modbus TCP or S7comm disables TLS/mTLS encapsulation or binds directly "
            "to 0.0.0.0, exposing industrial telemetry and commands to tampering."
        ),
        remediation=(
            "Wrap Modbus traffic in Modbus/TCP Security (RFC/TLS on port 802) or "
            "an IPsec/WireGuard OT gateway and bind strictly to the OT VLAN interface."
        ),
        patterns=(
            _compile(r"\b(?:modbus_tls_enabled|s7comm_encryption)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bmodbus_tcp_bind['\"]?\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-003",
        title="DNP3 Secure Authentication (SAv5/SAv6) Disabled for Outstation Control",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre="T0855",
        description=(
            "DNP3 master/outstation link disables Secure Authentication or allows "
            "unauthenticated control commands, risking spoofed breaker/valve trips."
        ),
        remediation=(
            "Enable DNP3 Secure Authentication (IEEE 1815 SAv5/SAv6) with TLS "
            "transport and reject unauthenticated control/write requests."
        ),
        patterns=(
            _compile(r"\bdnp3_secure_auth['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bdnp3_allow_unauthenticated_write['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-004",
        title="Direct IT-to-OT Flat Network Bridge or Missing Purdue Model DMZ",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre="T0886",
        description=(
            "Architecture permits direct IT-to-OT routing, disables the Level 3.5 "
            "OT DMZ, or exposes PLCs directly to the internet."
        ),
        remediation=(
            "Enforce IEC 62443 / Purdue Model segmentation with a dedicated Level 3.5 "
            "DMZ, unidirectional gateways/data diodes, and zero direct internet exposure."
        ),
        patterns=(
            _compile(r"\b(?:allow_direct_it_to_ot|plc_internet_exposed)['\"]?\s*[:=]\s*true\b"),
            _compile(r"\bot_dmz_enforced['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-005",
        title="Hardcoded PLC Engineering Password, SCADA Admin Secret, or Historian Key",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T0859",
        description=(
            "Plaintext PLC engineering password, SCADA HMI admin password, OPC-UA "
            "key passphrase, or historian API key is hardcoded in config or source."
        ),
        remediation=(
            "Store OT/ICS credentials in an air-gapped PAM/vault with short-lived "
            "checkout and rotate all exposed engineering/HMI passwords."
        ),
        patterns=(
            _compile(
                r"\b(?:plc_?engineering_?password|scada_?admin_?password|opcua_?private_?key_?pass|"
                r"historian_?api_?key|rtu_?auth_?secret)['\"]?\s*[:=]\s*"
                r"['\"]?[^\s'\",;}{]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-006",
        title="Unrestricted Modbus Write Access or Disabled PLC Write Protection",
        severity="HIGH",
        cwe="CWE-862",
        mitre="T0855",
        description=(
            "SCADA/gateway enables unrestricted coil/holding-register writes or "
            "disables PLC write protection for monitoring-only clients."
        ),
        remediation=(
            "Enforce read-only Modbus function code allowlists (FC 01–04) for "
            "monitoring paths and restrict write function codes to authorized masters."
        ),
        patterns=(
            _compile(r"\bmodbus_allow_write_coils['\"]?\s*[:=]\s*true\b"),
            _compile(r"\b(?:modbus_read_only_mode|plc_write_protection)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-007",
        title="Unencrypted BACnet/IP Without BACnet/SC (Secure Connect TLS)",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T0842",
        description=(
            "Building automation / HVAC network runs cleartext BACnet/IP with "
            "BACnet/SC disabled or open UDP broadcast forwarding enabled."
        ),
        remediation=(
            "Migrate building management controllers to BACnet/SC (TLS 1.3 over "
            "WebSockets) and restrict BACnet broadcast domains via segmented VLANs."
        ),
        patterns=(
            _compile(r"\bbacnet_sc_enabled['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bbacnet_broadcast_open['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-008",
        title="Unsigned PLC Firmware / Ladder Logic Upload or Remote Program Mode",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T0839",
        description=(
            "PLC configuration skips cryptographic firmware signature verification, "
            "allows unsigned ladder logic uploads, or leaves keyswitch in remote program."
        ),
        remediation=(
            "Require signed PLC firmware/logic packages and keep physical PLC "
            "keyswitches in RUN mode outside authorized maintenance windows."
        ),
        patterns=(
            _compile(r"\bverify_plc_firmware_signature['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_unsigned_ladder_upload['\"]?\s*[:=]\s*true\b"),
            _compile(r"\bplc_keyswitch_mode['\"]?\s*[:=]\s*['\"]?remote_program['\"]?"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-009",
        title="Exposed Unauthenticated VNC, Telnet, or Open RDP on HMI / PLC",
        severity="HIGH",
        cwe="CWE-287",
        mitre="T0886",
        description=(
            "HMI panel or engineering workstation exposes unauthenticated VNC, "
            "legacy Telnet, or unrestricted remote RDP access."
        ),
        remediation=(
            "Disable Telnet and unauthenticated VNC; broker all HMI/EWS remote "
            "maintenance through an MFA-protected OT jump host."
        ),
        patterns=(
            _compile(r"\b(?:hmi_vnc_no_auth|plc_telnet_enabled|ew_remote_rdp_open)['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-010",
        title="Safety Instrumented System (SIS) Not Isolated from BPCS Control Network",
        severity="HIGH",
        cwe="CWE-693",
        mitre="T0879",
        description=(
            "Safety Instrumented System (SIS) shares a network with Basic Process "
            "Control (BPCS) or permits remote SIS override commands."
        ),
        remediation=(
            "Physically and logically separate SIS from BPCS per IEC 61511 and "
            "block remote software overrides of hardware safety interlocks."
        ),
        patterns=(
            _compile(r"\bsis_bpcs_isolated['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_remote_sis_override['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-011",
        title="Missing OT Protocol Rate Limiting or PLC Watchdog Fail-Safe Timeout",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre="T0814",
        description=(
            "Industrial gateway disables protocol rate limiting or sets PLC "
            "watchdog/connection bounds to zero, risking control-plane DoS."
        ),
        remediation=(
            "Enable per-peer OT request rate limits, bounded SCADA connection pools, "
            "and deterministic PLC watchdog fail-safe timeouts."
        ),
        patterns=(
            _compile(r"\bmodbus_rate_limit_enabled['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:plc_watchdog_timeout_ms|scada_max_connections)['\"]?\s*[:=]\s*(?:0|-1)\b"),
        ),
    ),
    IndustrialIcsRule(
        rule_id="ICS-012",
        title="Disabled OT/ICS Command Audit Trail, Passive IDS, or Historian Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T0872",
        description=(
            "PLC command auditing, passive OT IDS monitoring, or historian "
            "integrity logging is explicitly disabled."
        ),
        remediation=(
            "Enable passive OT protocol IDS monitoring, immutable PLC command "
            "auditing, and signed historian event logs."
        ),
        patterns=(
            _compile(r"\b(?:ics_command_audit_log|ot_ids_monitoring|historian_integrity_log)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive PLC, SCADA, or historian credentials in evidence snippets."""
    redacted = _CRED_REDACT_RE.sub(r"\1[REDACTED]", line.strip())
    if len(redacted) > 220:
        return redacted[:217] + "..."
    return redacted


def _score_to_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 20:
        return "B"
    if score <= 45:
        return "C"
    if score <= 75:
        return "D"
    return "F"


class IndustrialScadaOtIcsAuditor:
    """Static Red Team auditor for Industrial SCADA, OT/ICS & PLC networks."""

    def __init__(
        self,
        rules: Iterable[IndustrialIcsRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[IndustrialIcsRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        return path.name.lower() in SUPPORTED_FILENAMES

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[IndustrialIcsFinding]:
        """Audit a single source or configuration file and return deduplicated findings."""
        path = Path(file_path)
        if not path.is_file():
            return []
        try:
            if path.stat().st_size > self.max_file_bytes:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        display_path = str(path.relative_to(base_dir)) if base_dir else str(path)
        findings: list[IndustrialIcsFinding] = []
        seen: set[str] = set()

        for line_number, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            for rule in self.rules:
                if rule.safe_patterns and any(sp.search(line) for sp in rule.safe_patterns):
                    continue
                if any(pat.search(line) for pat in rule.patterns):
                    evidence = _redact_evidence(line)
                    finding = IndustrialIcsFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre=rule.mitre,
                        file_path=display_path,
                        line_number=line_number,
                        evidence=evidence,
                        description=rule.description,
                        remediation=rule.remediation,
                    )
                    if finding.fingerprint not in seen:
                        seen.add(finding.fingerprint)
                        findings.append(finding)

        return findings

    def audit_directory(self, target_dir: str | Path) -> IndustrialIcsAuditReport:
        """Recursively audit a directory and produce a scored IndustrialIcsAuditReport."""
        root = Path(target_dir)
        all_findings: list[IndustrialIcsFinding] = []
        seen_fingerprints: set[str] = set()
        files_scanned = 0

        if root.is_file():
            files_scanned = 1
            for f in self.audit_file(root):
                if f.fingerprint not in seen_fingerprints:
                    seen_fingerprints.add(f.fingerprint)
                    all_findings.append(f)
        elif root.is_dir():
            for current_root, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
                for filename in sorted(filenames):
                    candidate = Path(current_root) / filename
                    if not self._is_supported_file(candidate):
                        continue
                    files_scanned += 1
                    for f in self.audit_file(candidate, base_dir=root):
                        if f.fingerprint not in seen_fingerprints:
                            seen_fingerprints.add(f.fingerprint)
                            all_findings.append(f)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        all_findings.sort(
            key=lambda f: (
                severity_order.get(f.severity, 99),
                f.file_path,
                f.line_number,
                f.rule_id,
            )
        )

        summary: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        raw_score = 0
        for f in all_findings:
            summary[f.severity] = summary.get(f.severity, 0) + 1
            raw_score += SEVERITY_WEIGHTS.get(f.severity, 5)

        risk_score = min(100, raw_score)
        return IndustrialIcsAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
