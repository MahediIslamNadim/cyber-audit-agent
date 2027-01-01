"""RT-90: Smart Home, Automotive CAN-Bus, BLE & Consumer IoT Protocol Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for connected devices, BLE GATT
services, Zigbee/Matter/CoAP/UPnP/RTSP stacks, automotive CAN-Bus/UDS ECUs,
and embedded OTA firmware & Secure Boot configurations.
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
        ".hpp",
        ".rs",
        ".go",
        ".js",
        ".ts",
        ".java",
        ".kt",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".sh",
        ".cmake",
        ".kconfig",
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
    r"(?i)(\b(?:default_?wifi_?pass|device_?root_?password|zigbee_?network_?key|"
    r"ble_?static_?passkey|can_?unlock_?key|ota_?signing_?key)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)
_RTSP_CRED_REDACT_RE = re.compile(r"(rtsp://[^:/@\s]+:)([^@\s'\"]+)(@)")


@dataclass(frozen=True)
class IoTSecurityRule:
    """Declarative rule definition for IoT, BLE & Automotive CAN-Bus auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class IoTSecurityFinding:
    """Single deduplicated IoT/BLE/CAN-Bus security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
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


@dataclass
class IoTAuditReport:
    """Aggregated report returned by IoTBLECANBusAuditor."""

    target: str
    files_scanned: int
    findings: list[IoTSecurityFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "IoTBLECANBusAuditor",
            "rule_pack": "RT-90",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": dict(self.severity_counts),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Smart Home, Automotive CAN-Bus, BLE & IoT Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Findings:** {len(self.findings)} "
            f"(CRITICAL: {self.severity_counts['CRITICAL']}, "
            f"HIGH: {self.severity_counts['HIGH']}, "
            f"MEDIUM: {self.severity_counts['MEDIUM']}, "
            f"LOW: {self.severity_counts['LOW']})",
            "",
        ]
        if not self.findings:
            lines.append("No IoT, BLE, smart-home, or automotive CAN-Bus security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Summary |",
                "|---|---|---|---|---|---|",
            ]
        )
        for finding in self.findings:
            loc = f"`{finding.file_path}:{finding.line_number}`"
            lines.append(
                f"| `{finding.rule_id}` | **{finding.severity}** | {finding.cwe} | "
                f"{finding.mitre_attack} | {loc} | {finding.title} |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> dict[str, Any]:
        severity_to_level = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        rules_meta: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for finding in self.findings:
            if finding.rule_id not in rules_meta:
                rules_meta[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.title,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {"text": finding.description},
                    "help": {"text": finding.remediation},
                    "properties": {
                        "cwe": finding.cwe,
                        "mitre_attack": finding.mitre_attack,
                        "security-severity": str(SEVERITY_WEIGHTS.get(finding.severity, 5)),
                    },
                }
            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": severity_to_level.get(finding.severity, "warning"),
                    "message": {"text": f"{finding.title}: {finding.evidence}"},
                    "fingerprints": {"primaryLocationLineHash": finding.fingerprint},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.file_path},
                                "region": {"startLine": finding.line_number},
                            }
                        }
                    ],
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/IoTBLECANBusAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


DEFAULT_RULES: tuple[IoTSecurityRule, ...] = (
    IoTSecurityRule(
        rule_id="IOT-001",
        title="Unauthenticated BLE GATT Write or MITM-Weak Just-Works Pairing",
        severity="HIGH",
        cwe="CWE-306",
        mitre_attack="T1200",
        description=(
            "Exposing BLE GATT write characteristics without encryption/MITM protection "
            "or using Just-Works pairing allows nearby attackers to spoof or hijack devices."
        ),
        remediation="Enforce LE Secure Connections with Numeric Comparison/OOB pairing and encrypted GATT writes.",
        pattern=re.compile(
            r"(?i)(?:\bjust_?works_?pairing\s*[:=]\s*true\b|"
            r"\bble_?require_?mitm\s*[:=]\s*false\b|"
            r"\bBLE_GATT_PERM_WRITE\b(?!.*(?:ENC|MITM)))"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-002",
        title="Unencrypted CoAP, Zigbee, or Matter IoT Protocol Transport",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "Using cleartext `coap://` without DTLS (`coaps://`), disabling Zigbee AES-128 "
            "encryption, or bypassing Matter CASE sessions exposes IoT commands to sniffing and replay."
        ),
        remediation="Enforce `coaps://` (DTLS 1.2/1.3), Zigbee link-key encryption, and Matter CASE sessions.",
        pattern=re.compile(
            r"(?i)(?:\bcoap://(?!localhost\b|127\.0\.0\.1\b)|"
            r"\bcoap_?dtls_?enabled\s*[:=]\s*false\b|"
            r"\bzigbee_?encryption\s*[:=]\s*false\b|"
            r"\bmatter_?require_?case\s*[:=]\s*false\b)"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-003",
        title="Hardcoded Factory / Device Root, Wi-Fi, Zigbee, or CAN Unlock Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "Hardcoded factory passwords, Zigbee network keys, or CAN-Bus unlock keys in "
            "firmware allow universal compromise of every shipped device model."
        ),
        remediation="Provision unique per-device credentials at manufacturing time inside a hardware secure element.",
        pattern=re.compile(
            r"(?i)\b(?:DEFAULT_WIFI_PASS|DEVICE_ROOT_PASSWORD|ZIGBEE_NETWORK_KEY|"
            r"BLE_STATIC_PASSKEY|CAN_UNLOCK_KEY)\s*[:=]\s*['\"]?[A-Za-z0-9_.:/-]{8,}['\"]?"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-004",
        title="Unauthenticated RTSP Camera Stream or Automatic UPnP Port Forwarding",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1190",
        description=(
            "Exposing RTSP camera feeds without authentication/embedded credentials or enabling "
            "UPnP IGD port forwarding exposes local smart-home devices directly to the internet."
        ),
        remediation="Require strong per-device RTSP Digest/TLS auth and disable UPnP IGD port forwarding.",
        pattern=re.compile(
            r"(?i)(?:\brtsp://[^:/@\s]+:[^@\s'\"]+@|"
            r"\brtsp_?auth_?enabled\s*[:=]\s*false\b|"
            r"\bupnp_?igd_?enabled\s*[:=]\s*true\b|"
            r"\ballow_?upnp_?port_?forward\s*[:=]\s*true\b)"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-005",
        title="Unsigned or Cleartext HTTP OTA Firmware Update",
        severity="CRITICAL",
        cwe="CWE-494",
        mitre_attack="T1195.002",
        description=(
            "Downloading OTA firmware over cleartext HTTP or skipping cryptographic signature "
            "verification allows attackers to flash persistent malicious firmware."
        ),
        remediation="Deliver OTA images over HTTPS and verify ECDSA/Ed25519 signatures in the bootloader.",
        pattern=re.compile(
            r"(?i)(?:\bota_?verify_?signature\s*[:=]\s*false\b|"
            r"\ballow_?unsigned_?firmware\s*[:=]\s*true\b|"
            r"\bota_?url\s*[:=]\s*['\"]?http://(?!localhost\b|127\.0\.0\.1\b))"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-006",
        title="Production Hardware Debug Interface Exposed (JTAG / SWD / UART Root / ADB TCP)",
        severity="CRITICAL",
        cwe="CWE-489",
        mitre_attack="T1200",
        description=(
            "Leaving JTAG, SWD, UART root shells, or network ADB enabled in production firmware "
            "allows trivial physical or LAN extraction of flash memory and keys."
        ),
        remediation="Blow debug eFuses (JTAG/SWD disable), disable UART root shells, and turn off ADB over TCP.",
        pattern=re.compile(
            r"(?i)(?:\benable_?jtag\s*[:=]\s*true\b|"
            r"\buart_?root_?shell\s*[:=]\s*true\b|"
            r"\bswd_?debug_?enabled\s*[:=]\s*true\b|"
            r"\badb_?tcp_?enabled\s*[:=]\s*true\b)"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-007",
        title="Automotive CAN-Bus SecOC Disabled or Unauthenticated UDS Diagnostic Access",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre_attack="T1565",
        description=(
            "Disabling AUTOSAR SecOC message authentication or bypassing UDS SecurityAccess "
            "(0x27) allows spoofed CAN frames to manipulate safety-critical vehicle ECUs."
        ),
        remediation="Enable AUTOSAR SecOC MAC verification with freshness counters and enforce UDS seed-key auth.",
        pattern=re.compile(
            r"(?i)(?:\bcan_?secoc_?enabled\s*[:=]\s*false\b|"
            r"\buds_?security_?access_?bypass\s*[:=]\s*true\b|"
            r"\ballow_?arbitrary_?can_?tx\s*[:=]\s*true\b)"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-008",
        title="Firmware Anti-Rollback Protection Disabled",
        severity="HIGH",
        cwe="CWE-757",
        mitre_attack="T1542",
        description=(
            "Disabling monotonic firmware anti-rollback counters allows attackers to downgrade "
            "devices to older signed firmware containing known exploitable CVEs."
        ),
        remediation="Enforce hardware eFuse/monotonic counter anti-rollback checks during OTA and boot.",
        pattern=re.compile(
            r"(?i)(?:\banti_?rollback_?enabled\s*[:=]\s*false\b|"
            r"\ballow_?firmware_?downgrade\s*[:=]\s*true\b|"
            r"\brollback_?index_?check\s*[:=]\s*false\b)"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-009",
        title="Secure Boot or Flash Encryption Disabled on Embedded MCU/SoC",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre_attack="T1542.001",
        description=(
            "Disabling hardware Secure Boot or flash encryption lets attackers modify bootloader "
            "stages or dump plaintext secrets directly from external SPI flash chips."
        ),
        remediation="Enable Secure Boot v2 and hardware-backed flash encryption before production provisioning.",
        pattern=re.compile(
            r"(?i)(?:\bsecure_?boot_?enabled\s*[:=]\s*false\b|"
            r"\bflash_?encryption\s*[:=]\s*false\b|"
            r"\bCONFIG_SECURE_BOOT\s*=\s*n\b)"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-010",
        title="Static or Predictable IoT Pairing PIN / BLE Passkey",
        severity="HIGH",
        cwe="CWE-798",
        mitre_attack="T1110",
        description=(
            "Using trivial static pairing PINs (`0000`, `000000`, `1234`, `123456`) enables "
            "instant unauthorized Bluetooth/smart-home pairing within radio range."
        ),
        remediation="Generate a random per-session or unique factory-printed QR/OOB pairing code.",
        pattern=re.compile(
            r"(?i)\b(?:pairing_?pin|ble_?passkey|default_?pin)\s*[:=]\s*['\"]?(?:0000|000000|1234|123456)['\"]?\b"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-011",
        title="Cleartext Telnet Daemon or Unencrypted Local Admin Web Server Enabled",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1021",
        description=(
            "Enabling `telnetd` or an unencrypted local HTTP admin panel on embedded devices "
            "is the primary infection vector for IoT botnets (Mirai-class malware)."
        ),
        remediation="Remove `telnetd` from firmware images and serve local admin interfaces exclusively over HTTPS.",
        pattern=re.compile(
            r"(?i)(?:\btelnetd_?enabled\s*[:=]\s*true\b|"
            r"\bbusybox\s+telnetd\b|"
            r"\biot_?http_?admin\s*[:=]\s*true\b)"
        ),
    ),
    IoTSecurityRule(
        rule_id="IOT-012",
        title="Disabled IoT Tamper Detection, CAN IDS, or Security Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.008",
        description=(
            "Disabling physical tamper alerts, automotive CAN intrusion detection, or device "
            "security event logging prevents detection of field compromise."
        ),
        remediation="Enable signed security telemetry, tamper alerts, and CAN-Bus anomaly detection.",
        pattern=re.compile(
            r"(?i)(?:\btamper_?alert_?enabled\s*[:=]\s*false\b|"
            r"\biot_?audit_?log\s*[:=]\s*false\b|"
            r"\bcan_?ids_?enabled\s*[:=]\s*false\b)"
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    redacted = line.strip()
    redacted = _RTSP_CRED_REDACT_RE.sub(r"\1[REDACTED]\3", redacted)
    redacted = _CRED_REDACT_RE.sub(r"\1'[REDACTED]'", redacted)
    if len(redacted) > 160:
        return redacted[:157] + "..."
    return redacted


def _is_comment_line(line: str, ext: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if ext in {".c", ".h", ".cpp", ".hpp", ".rs", ".go", ".js", ".ts", ".java", ".kt"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    if ext in {".py", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".sh", ".cmake", ".kconfig"}:
        return stripped.startswith("#") or stripped.startswith("//")
    return False


def _score_and_grade(findings: Iterable[IoTSecurityFinding]) -> tuple[int, str, dict[str, int]]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    raw_score = 0
    for f in findings:
        sev = f.severity.upper()
        if sev in counts:
            counts[sev] += 1
        raw_score += SEVERITY_WEIGHTS.get(sev, 5)
    score = min(100, raw_score)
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
    return score, grade, counts


class IoTBLECANBusAuditor:
    """Static Red Team auditor for Smart Home, Automotive CAN-Bus, BLE & IoT protocols."""

    def __init__(self, rules: Iterable[IoTSecurityRule] = DEFAULT_RULES) -> None:
        self.rules: tuple[IoTSecurityRule, ...] = tuple(rules)

    def audit_file(self, file_path: str | Path, root: Path | None = None) -> list[IoTSecurityFinding]:
        path = Path(file_path)
        if not path.is_file():
            return []
        ext = path.suffix.lower()
        rel_path = str(path.relative_to(root)) if root else path.name
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        findings: list[IoTSecurityFinding] = []
        seen_fingerprints: set[str] = set()
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            if _is_comment_line(raw_line, ext):
                continue
            for rule in self.rules:
                if rule.pattern.search(raw_line):
                    finding = IoTSecurityFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre_attack=rule.mitre_attack,
                        file_path=rel_path,
                        line_number=line_no,
                        evidence=_redact_evidence(raw_line),
                        description=rule.description,
                        remediation=rule.remediation,
                    )
                    if finding.fingerprint not in seen_fingerprints:
                        seen_fingerprints.add(finding.fingerprint)
                        findings.append(finding)
        return findings

    def audit_path(self, target: str | Path) -> IoTAuditReport:
        target_path = Path(target)
        findings: list[IoTSecurityFinding] = []
        files_scanned = 0

        if target_path.is_file():
            files_scanned = 1
            findings.extend(self.audit_file(target_path))
        elif target_path.is_dir():
            for dirpath, dirnames, filenames in os.walk(target_path):
                dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
                for filename in sorted(filenames):
                    file_path = Path(dirpath) / filename
                    if file_path.suffix.lower() in SUPPORTED_EXTENSIONS:
                        files_scanned += 1
                        findings.extend(self.audit_file(file_path, root=target_path))

        score, grade, counts = _score_and_grade(findings)
        return IoTAuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=findings,
            risk_score=score,
            grade=grade,
            severity_counts=counts,
        )
