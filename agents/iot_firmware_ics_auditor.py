"""RT-71: IoT, Embedded Firmware, MQTT/CoAP & Industrial ICS/SCADA Security Auditor.

Deterministic static Red Team auditor for MQTT brokers (Mosquitto, EMQX, HiveMQ),
CoAP/LwM2M, OPC-UA & Modbus/ICS configs, and embedded firmware (ESP-IDF sdkconfig,
OpenWrt/Yocto/Buildroot, OTA manifests, C/C++ and MicroPython firmware code).
Detects anonymous MQTT brokers, hardcoded device/Wi-Fi/MQTT secrets, unsigned OTA
updates and disabled secure boot, OPC-UA SecurityPolicy None / unauthenticated
Modbus writes, exposed Telnet/UART root shells and JTAG debug interfaces,
plaintext MQTT/CoAP/OTA transport, disabled TLS cert verification, unsafe C
buffer-overflow functions, wildcard MQTT `#` readwrite ACLs, disabled flash/NVS
encryption, disabled broker/ICS audit logging, and unbounded connection/packet
limits.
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
    r'((?:WIFI_PASS|WIFI_PASSWORD|MQTT_PASSWORD|MQTT_PASS|OTA_SECRET|DEVICE_PSK|MODBUS_PASS|OPCUA_PASSWORD)\s*(?:[:=]\s*|\s+)["\']?)([^\s"\';,#]{4,})(["\']?)',
    re.IGNORECASE,
)


@dataclass
class IoTRule:
    """Metadata for a single IoT / Firmware / ICS security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class IoTFinding:
    """A single deduplicated IoT / Firmware / ICS security finding."""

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
class IoTAuditReport:
    """Aggregated IoT, Embedded Firmware & ICS/SCADA security audit report."""

    target: str
    scanned_files: int
    findings: List[IoTFinding] = field(default_factory=list)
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
            "# IoT, Embedded Firmware & ICS/SCADA Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No IoT, embedded firmware, or ICS/SCADA security issues detected.")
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
                            "name": "cyber-audit-agent/iot-firmware-ics-auditor",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/MahediIslamNadim/cyber-audit-agent",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, IoTRule] = {
    "IOT-001": IoTRule(
        rule_id="IOT-001",
        title="Unauthenticated MQTT Broker or Anonymous Telemetry Access",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T0859",
        category="Authentication & Access Control",
        description=(
            "Enabling `allow_anonymous true` in Mosquitto/EMQX or anonymous broker "
            "access lets any attacker on the network subscribe to sensitive telemetry "
            "and inject forged control commands to IoT devices."
        ),
        remediation=(
            "Set `allow_anonymous false` and enforce per-device mTLS client certificates "
            "or unique broker credentials."
        ),
    ),
    "IOT-002": IoTRule(
        rule_id="IOT-002",
        title="Hardcoded Embedded Wi-Fi, MQTT, OTA, or Device PSK Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T0859",
        category="Firmware Secrets Management",
        description=(
            "Hardcoding `WIFI_PASS`, `MQTT_PASSWORD`, `OTA_SECRET`, or `DEVICE_PSK` "
            "in firmware source or configs allows anyone who extracts a single flash "
            "image to compromise the entire device fleet."
        ),
        remediation=(
            "Provision unique per-device credentials at manufacturing into hardware "
            "secure elements / encrypted NVS partitions rather than firmware source."
        ),
    ),
    "IOT-003": IoTRule(
        rule_id="IOT-003",
        title="Unsigned OTA Firmware Updates or Disabled Secure Boot",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre_attack="T0839",
        category="Firmware Integrity & OTA",
        description=(
            "Disabling secure boot (`CONFIG_SECURE_BOOT=n`) or OTA signature checks "
            "(`verify_signature = false`, `allow_unsigned_firmware = true`) lets "
            "attackers flash persistent malicious firmware onto deployed devices."
        ),
        remediation=(
            "Enable hardware Secure Boot v2 and verify cryptographic signatures "
            "(Ed25519/ECDSA) on every OTA image before flashing."
        ),
    ),
    "IOT-004": IoTRule(
        rule_id="IOT-004",
        title="Unauthenticated OPC-UA SecurityPolicy None or Open Modbus Write",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T0821",
        category="Industrial ICS/SCADA Security",
        description=(
            "Allowing OPC-UA `SecurityPolicy: None` / `security_mode: None` or "
            "unauthenticated Modbus register writes enables attackers to manipulate "
            "PLCs, actuators, and physical industrial processes."
        ),
        remediation=(
            "Require OPC-UA `Basic256Sha256` with `SignAndEncrypt`, isolate Modbus "
            "behind authenticated OT gateways, and restrict writes by role/allowlist."
        ),
    ),
    "IOT-005": IoTRule(
        rule_id="IOT-005",
        title="Exposed Telnet, Unauthenticated UART Root Shell, or JTAG Debug",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre_attack="T0890",
        category="Hardware & Debug Exposure",
        description=(
            "Shipping production firmware with `telnetd`, `::respawn:/bin/sh`, or "
            "enabled JTAG/SWD debugging (`jtag_enabled = true`) provides immediate "
            "root shell or flash readout access."
        ),
        remediation=(
            "Remove `telnetd`, require authentication on serial consoles (or disable "
            "UART shell), and blow JTAG/SWD disable eFuses in production builds."
        ),
    ),
    "IOT-006": IoTRule(
        rule_id="IOT-006",
        title="Plaintext MQTT, CoAP, or HTTP OTA Firmware Transport",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T0830",
        category="Transport Security",
        description=(
            "Using plaintext `mqtt://`, `coap://`, or `http://` OTA update URLs "
            "exposes device telemetry, credentials, and firmware downloads to passive "
            "interception and on-path tampering."
        ),
        remediation=(
            "Enforce `mqtts://` (TLS 1.2+/1.3 on port 8883), `coaps://` (DTLS), and "
            "`https://` for all OTA endpoints."
        ),
    ),
    "IOT-007": IoTRule(
        rule_id="IOT-007",
        title="Disabled TLS Certificate Verification in IoT/MQTT Client",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="Transport Security",
        description=(
            "Calling `tls_insecure_set(True)`, setting `bridge_insecure true`, or "
            "enabling `CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY=y` allows MitM "
            "attackers to hijack device-to-cloud connections."
        ),
        remediation=(
            "Validate server certificates against a pinned root CA bundle and disable "
            "all TLS skip-verify flags in production firmware."
        ),
    ),
    "IOT-008": IoTRule(
        rule_id="IOT-008",
        title="Unsafe C Buffer-Overflow Primitives in Embedded Firmware",
        severity="HIGH",
        cwe="CWE-120",
        mitre_attack="T1203",
        category="Memory Safety",
        description=(
            "Using unbounded C functions (`strcpy`, `strcat`, `sprintf`, `gets`) in "
            "embedded firmware risks stack/heap buffer overflows and remote code "
            "execution on devices lacking ASLR/NX."
        ),
        remediation=(
            "Replace unbounded calls with length-checked alternatives (`strncpy`/strlcpy, "
            "`snprintf`, `fgets`) and enable compiler stack-protector flags."
        ),
    ),
    "IOT-009": IoTRule(
        rule_id="IOT-009",
        title="Wildcard MQTT Topic ACL (`readwrite #`)",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T0859",
        category="Authorization & Topic Isolation",
        description=(
            "Granting `topic readwrite #` or `pattern readwrite #` allows any "
            "compromised IoT sensor to read all fleet telemetry and publish forged "
            "commands to every other device."
        ),
        remediation=(
            "Scope MQTT ACLs per device identity using `%c`/`%u` topic templates "
            "(e.g., `pattern readwrite devices/%c/#`)."
        ),
    ),
    "IOT-010": IoTRule(
        rule_id="IOT-010",
        title="Flash or NVS Storage Encryption Disabled on Embedded Device",
        severity="HIGH",
        cwe="CWE-311",
        mitre_attack="T0891",
        category="Data-at-Rest Protection",
        description=(
            "Disabling flash encryption (`CONFIG_SECURE_FLASH_ENC_ENABLED=n`) or NVS "
            "encryption (`CONFIG_NVS_ENCRYPTION=n`) lets an attacker with physical "
            "access dump plaintext firmware, keys, and Wi-Fi credentials."
        ),
        remediation=(
            "Enable hardware flash encryption (`CONFIG_SECURE_FLASH_ENC_ENABLED=y`) "
            "and encrypted NVS partitions in release builds."
        ),
    ),
    "IOT-011": IoTRule(
        rule_id="IOT-011",
        title="IoT Broker or ICS Security Audit Logging Disabled",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T0872",
        category="Auditability & Forensics",
        description=(
            "Disabling MQTT broker logging (`log_type none`, `connection_messages false`) "
            "or ICS audit trails (`ics_audit_log: false`) blinds OT/IoT defenders to "
            "unauthorized device connections and command injection."
        ),
        remediation=(
            "Enable connection, warning, and error logging (`log_type error`, "
            "`connection_messages true`) and forward logs to an OT-aware SIEM."
        ),
    ),
    "IOT-012": IoTRule(
        rule_id="IOT-012",
        title="Unbounded MQTT/ICS Connection or Packet Limits",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T0814",
        category="Availability & DoS Resilience",
        description=(
            "Configuring unlimited connections (`max_connections -1`) or unlimited "
            "packet/inflight sizes (`max_packet_size 0`, `max_inflight_messages 0`) "
            "exposes constrained IoT brokers and OT gateways to resource-exhaustion DoS."
        ),
        remediation=(
            "Set explicit finite limits for `max_connections`, `max_packet_size`, and "
            "`max_inflight_messages` tuned to fleet capacity."
        ),
    ),
}


IOT_FILE_KEYWORDS = (
    "mosquitto",
    "emqx",
    "hivemq",
    "mqtt",
    "coap",
    "modbus",
    "opcua",
    "opc-ua",
    "scada",
    "plc",
    "ics",
    "sdkconfig",
    "firmware",
    "ota",
    "inittab",
    "openwrt",
    "esp32",
    "device",
    "iot",
)

IOT_EXTENSIONS = {
    ".conf",
    ".cfg",
    ".ini",
    ".yml",
    ".yaml",
    ".json",
    ".h",
    ".c",
    ".cpp",
    ".py",
    ".acl",
}

CONTENT_MARKERS = re.compile(
    r"(?i)(?:allow_anonymous|mosquitto|mqtt://|mqtts://|coap://|SecurityPolicy|"
    r"modbus|CONFIG_SECURE_BOOT|CONFIG_ESP_|CONFIG_NVS_ENCRYPTION|tls_insecure_set|"
    r"bridge_insecure|ota_url|verify_signature|::respawn:/bin/sh|telnetd|jtag_enabled)"
)

PLACEHOLDER_VALUES = re.compile(
    r"(?i)^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|env\(|<[^>]+>|YOUR_|REPLACE_|EXAMPLE|REDACTED|\*{3,}|none|null|true|false)$"
)


# Compiled rule regexes
_RE_IOT_001 = re.compile(
    r"(?i)(?:\ballow_anonymous\s*(?:[:=]\s*|\s+)true\b|"
    r"\banonymous_access\s*[:=]\s*[\"']?true[\"']?)"
)

_RE_IOT_002 = re.compile(
    r"(?i)(?:WIFI_PASS|WIFI_PASSWORD|MQTT_PASSWORD|MQTT_PASS|OTA_SECRET|DEVICE_PSK|MODBUS_PASS|OPCUA_PASSWORD)\s*(?:[:=]\s*|\s+)[\"']?([^\s\"';,#]+)[\"']?"
)

_RE_IOT_003 = re.compile(
    r"(?i)(?:\bCONFIG_SECURE_BOOT\s*=\s*n\b|"
    r"\b(?:verify_signature|ota_verify_signature)\s*[:=]\s*[\"']?false[\"']?|"
    r"\ballow_unsigned_firmware\s*[:=]\s*[\"']?true[\"']?)"
)

_RE_IOT_004 = re.compile(
    r"(?i)(?:\b(?:SecurityPolicy|security_policy|security_mode)\s*[:=]\s*[\"']?None[\"']?\b|"
    r"\b(?:modbus_allow_write_unauthenticated|allow_unauthenticated_write)\s*[:=]\s*[\"']?true[\"']?)"
)

_RE_IOT_005 = re.compile(
    r"(?i)(?:\btelnetd\b|"
    r"::respawn:/bin/(?:sh|ash|bash)\b|"
    r"\bjtag_enabled\s*[:=]\s*[\"']?true[\"']?)"
)

_RE_IOT_006 = re.compile(
    r"(?i)(?:\b(?:mqtt|coap)://(?!(?:localhost|127\.0\.0\.1|\[::1\]))[^\s\"']+|"
    r"\bota_url\s*[:=]\s*[\"']?http://(?!(?:localhost|127\.0\.0\.1|\[::1\]))[^\s\"']+)"
)

_RE_IOT_007 = re.compile(
    r"(?i)(?:tls_insecure_set\s*\(\s*True\s*\)|"
    r"\bbridge_insecure\s*(?:[:=]\s*|\s+)true\b|"
    r"\bCONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY\s*=\s*y\b)"
)

_RE_IOT_008 = re.compile(
    r"\b(?:strcpy|strcat|sprintf|gets)\s*\("
)

_RE_IOT_009 = re.compile(
    r"(?i)^\s*(?:topic|pattern)\s+readwrite\s+#(?:\s|$|#)"
)

_RE_IOT_010 = re.compile(
    r"(?i)(?:\bCONFIG_SECURE_FLASH_ENC_ENABLED\s*=\s*n\b|"
    r"\bCONFIG_NVS_ENCRYPTION\s*=\s*n\b|"
    r"\bflash_encryption\s*[:=]\s*[\"']?false[\"']?)"
)

_RE_IOT_011 = re.compile(
    r"(?i)(?:\blog_type\s+none\b|"
    r"\bconnection_messages\s+false\b|"
    r"\bics_audit_log\s*[:=]\s*[\"']?false[\"']?)"
)

_RE_IOT_012 = re.compile(
    r"(?i)(?:\bmax_connections\s+-1\b|"
    r"\b(?:max_packet_size|max_inflight_messages)\s+0\b|"
    r"\brate_limit\s*[:=]\s*0\b)"
)


def _redact_evidence(snippet: str) -> str:
    cleaned = snippet.strip()
    if len(cleaned) > 180:
        cleaned = cleaned[:177] + "..."

    def _mask(match: re.Match[str]) -> str:
        prefix, secret, suffix = match.group(1), match.group(2), match.group(3)
        if PLACEHOLDER_VALUES.match(secret):
            return match.group(0)
        return f"{prefix}[REDACTED]{suffix}"

    return SECRET_REDACT_REGEX.sub(_mask, cleaned)


def _is_comment_line(line: str, is_c_family: bool = False) -> bool:
    stripped = line.lstrip()
    if is_c_family:
        return stripped.startswith(("//", "/*", "*"))
    return stripped.startswith(("#", "//", ";", "/*"))


def _compute_risk_and_grade(findings: List[IoTFinding]) -> Tuple[int, str]:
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


class IoTFirmwareICSAuditor:
    """Static security auditor for IoT, Embedded Firmware, MQTT/CoAP & ICS/SCADA."""

    def is_candidate_file(self, path: Path) -> bool:
        name_lower = path.name.lower()
        if any(kw in name_lower for kw in IOT_FILE_KEYWORDS):
            return True
        if path.suffix.lower() in IOT_EXTENSIONS:
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    return False
                head = path.read_text(encoding="utf-8", errors="ignore")[:8192]
                return bool(CONTENT_MARKERS.search(head))
            except OSError:
                return False
        return False

    def audit_content(self, content: str, file_path: str) -> List[IoTFinding]:
        findings: List[IoTFinding] = []
        seen: set[str] = set()
        lines = content.splitlines()
        is_c_family = Path(file_path).suffix.lower() in {".c", ".h", ".cpp", ".cc", ".hpp"}

        def add_finding(rule_id: str, line_no: int, raw_line: str) -> None:
            rule = RULES[rule_id]
            evidence = _redact_evidence(raw_line)
            finding = IoTFinding(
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

        for idx, line in enumerate(lines, start=1):
            if not line.strip() or _is_comment_line(line, is_c_family):
                continue

            if _RE_IOT_001.search(line):
                add_finding("IOT-001", idx, line)

            m_sec = _RE_IOT_002.search(line)
            if m_sec:
                val = m_sec.group(1).strip()
                if len(val) >= 6 and not PLACEHOLDER_VALUES.match(val):
                    add_finding("IOT-002", idx, line)

            if _RE_IOT_003.search(line):
                add_finding("IOT-003", idx, line)

            if _RE_IOT_004.search(line):
                add_finding("IOT-004", idx, line)

            if _RE_IOT_005.search(line):
                add_finding("IOT-005", idx, line)

            if _RE_IOT_006.search(line):
                add_finding("IOT-006", idx, line)

            if _RE_IOT_007.search(line):
                add_finding("IOT-007", idx, line)

            if is_c_family and _RE_IOT_008.search(line):
                add_finding("IOT-008", idx, line)

            if _RE_IOT_009.search(line):
                add_finding("IOT-009", idx, line)

            if _RE_IOT_010.search(line):
                add_finding("IOT-010", idx, line)

            if _RE_IOT_011.search(line):
                add_finding("IOT-011", idx, line)

            if _RE_IOT_012.search(line):
                add_finding("IOT-012", idx, line)

        return findings

    def audit_file(self, path: Path, base_dir: Path | None = None) -> List[IoTFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> IoTAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[IoTFinding] = []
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

        return IoTAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_iot_ics_stack(target_path: str | Path) -> IoTAuditReport:
    """Convenience entrypoint for auditing an IoT, firmware, or ICS directory/file."""
    return IoTFirmwareICSAuditor().audit_directory(target_path)
