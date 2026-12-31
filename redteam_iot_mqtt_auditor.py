"""Red Team IoT, Embedded Firmware, MQTT/CoAP & Edge Device Security Auditor (RT-49).

Pure-stdlib static security auditor for IoT brokers (Mosquitto, EMQX, HiveMQ),
edge gateways, OTA firmware pipelines, and embedded device codebases (Python,
C/C++/Arduino/ESP-IDF, Node.js, YAML/INI/conf).

Rules:
- IO-001 (CRITICAL, CWE-306): MQTT broker anonymous access allowed
- IO-002 (CRITICAL, CWE-319): Unencrypted MQTT/CoAP transport or TLS verification bypass
- IO-003 (HIGH,     CWE-284): Wildcard MQTT ACL granting global readwrite (#) access
- IO-004 (CRITICAL, CWE-494): Unverified or plaintext HTTP OTA firmware update
- IO-005 (CRITICAL, CWE-798): Hardcoded Wi-Fi PSK, MQTT password, or device provisioning key
- IO-006 (HIGH,     CWE-284): Exposed Telnet, unauthenticated OPC-UA, or production JTAG/flash bypass

100% offline, Docker-free Ubuntu VPS compatible, with automatic credential
redaction in evidence snippets and 1 MB bounded file reads.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_FILE_BYTES: int = 1_048_576  # 1 MB per-file safety limit

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "coverage",
        ".tox",
        "vendor",
    }
)

SCANNABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".ino",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".conf",
        ".cfg",
        ".ini",
        ".acl",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".env",
        ".sh",
        ".defaults",
        ".config",
    }
)

SCANNABLE_FILENAMES: frozenset[str] = frozenset(
    {
        "mosquitto.conf",
        "aclfile",
        "sdkconfig",
        "sdkconfig.defaults",
        "platformio.ini",
        ".env",
        ".env.example",
        "docker-compose.yml",
        "docker-compose.yaml",
    }
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?i)((?:mqtts?|ws|wss|https?)://)([^:@/\s]+):([^@/\s]+)@"),
        r"\1[REDACTED]:[REDACTED]@",
    ),
    (
        re.compile(
            r"(?i)\b(wifi_pass(?:word)?|mqtt_pass(?:word)?|device_secret|ota_token|psk|api[_-]?key|secret|token|password|passwd)"
            r'(\s*[:=]\s*["\']?)([A-Za-z0-9_\-./+=!@#$%^&*]{6,})(["\']?)'
        ),
        r"\1\2[REDACTED]\4",
    ),
    (
        re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16})\b"),
        "[REDACTED]",
    ),
)

# --- Rule Regexes ---

# IO-001: MQTT broker anonymous access allowed
_IO001_MQTT_ANON_RE = re.compile(
    r"(?:"
    r"\ballow_anonymous\s+(?:true|yes|1)\b"
    r"|[\"']?allow_anonymous[\"']?\s*[:=]\s*[\"']?true[\"']?"
    r"|\bEMQX_ALLOW_ANONYMOUS\b\s*[:=]\s*[\"']?true[\"']?"
    r")",
    re.IGNORECASE,
)

# IO-002: Unencrypted MQTT/CoAP transport or TLS verification bypass
_IO002_UNENCRYPTED_IOT_RE = re.compile(
    r"(?:"
    r"\blistener\s+1883\s+0\.0\.0\.0\b"
    r"|[\"']?mqtt://(?!(?:localhost|127\.0\.0\.1|\[::1\]))[^\"'\s]+"
    r"|\btls_insecure_set\s*\(\s*True\s*\)"
    r"|\bclient\.setInsecure\s*\(\s*\)"
    r"|[\"']?rejectUnauthorized[\"']?\s*[:=]\s*false\b"
    r")",
    re.IGNORECASE,
)

# IO-003: Wildcard MQTT ACL granting global readwrite (#) access
_IO003_MQTT_WILDCARD_ACL_RE = re.compile(
    r"(?:"
    r"^\s*topic\s+(?:readwrite\s+)?#\s*$"
    r"|\bpattern\s+(?:readwrite\s+)?#\s*$"
    r")",
    re.IGNORECASE,
)

# IO-004: Unverified or plaintext HTTP OTA firmware update
_IO004_UNSAFE_OTA_RE = re.compile(
    r"(?:"
    r"\b(?:ota_url|firmware_url|OTA_UPDATE_URL|FIRMWARE_DOWNLOAD_URL)\b\s*[:=]\s*[\"']http://[^\s\"']+"
    r"|[\"']?(?:verify_firmware_signature|verify_ota_signature|ota_verify_signature)[\"']?\s*[:=]\s*[\"']?(?:false|0)[\"']?"
    r"|[\"']?skip_cert_common_name_check[\"']?\s*[:=]\s*(?:true|1)\b"
    r"|\bCONFIG_ESP_HTTPS_OTA_ALLOW_HTTP\s*=\s*y\b"
    r")",
    re.IGNORECASE,
)

# IO-005: Hardcoded Wi-Fi PSK, MQTT password, or device provisioning key
_IO005_HARDCODED_IOT_CRED_RE = re.compile(
    r"(?:"
    r"\b(?:WIFI_PASSWORD|WIFI_PASS|MQTT_PASSWORD|MQTT_PASS|DEVICE_SECRET|PROVISIONING_KEY)\b"
    r"\s*[:=]\s*[\"'](?!\$\{|\s*$|changeme|replace_me|your_|example)([A-Za-z0-9_\-./+=!@#$%^&*]{8,})[\"']"
    r"|\bmqtts?://[^:@/\s]+:[^@/\s${}]{4,}@[^\s\"']+"
    r")",
    re.IGNORECASE,
)

# IO-006: Exposed Telnet, unauthenticated OPC-UA, or production JTAG/flash bypass
_IO006_EDGE_DEBUG_RE = re.compile(
    r"(?:"
    r"\btelnetd\b[^\n]*(?:-l\s+/bin/(?:sh|bash)|-p\s+23)"
    r"|[\"']?OPCUA_SECURITY_POLICY[\"']?\s*[:=]\s*[\"']?None[\"']?"
    r"|\bSecurityPolicy\.None\b"
    r"|[\"']?(?:enable_jtag|disable_flash_encryption)[\"']?\s*[:=]\s*[\"']?(?:true|1)[\"']?"
    r"|\bCONFIG_SECURE_FLASH_ENC_ENABLED\s*=\s*n\b"
    r")",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    """Mask embedded Wi-Fi PSKs, MQTT credentials, and tokens in evidence snippets."""
    masked = text
    for pattern, replacement in _SECRET_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def _truncate_snippet(line: str, max_len: int = 180) -> str:
    cleaned = redact_secrets(line.strip())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


@dataclass(frozen=True)
class IoTMqttFinding:
    """Single security finding from the IoT, firmware & MQTT/edge auditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "mitre_attack": self.mitre_attack,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class IoTMqttAuditReport:
    """Aggregated report for RT-49 IoT, firmware & MQTT/edge security audit."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list[IoTMqttFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "RT-49 IoT, Embedded Firmware, MQTT/CoAP & Edge Device Security Auditor",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines: list[str] = [
            "# RT-49 IoT, Embedded Firmware, MQTT/CoAP & Edge Device Security Audit",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned} (Skipped: {self.files_skipped})",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, "
                f"MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No IoT, firmware, MQTT, or edge device security vulnerabilities detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Finding |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| {f.rule_id} | {f.severity} | {f.cwe} | {f.mitre_attack} | {loc} | {f.title} |"
            )

        lines.append("")
        lines.append("## Remediation Details")
        lines.append("")
        for f in self.findings:
            lines.append(f"### {f.rule_id}: {f.title} ({f.severity})")
            lines.append(f"- **Location:** `{f.file_path}:{f.line_number}`")
            lines.append(f"- **Evidence:** `{f.evidence}`")
            lines.append(f"- **Remediation:** {f.remediation}")
            lines.append("")
        return "\n".join(lines)


class IoTMqttSecurityAuditor:
    """Static security auditor for IoT brokers, OTA firmware, and edge devices."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        if path.name in SCANNABLE_FILENAMES:
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def scan_text(self, content: str, source_name: str = "<inline>") -> list[IoTMqttFinding]:
        """Scan text content and return all matched IoT/MQTT/firmware findings."""
        findings: list[IoTMqttFinding] = []
        lines = content.splitlines()
        seen: set[tuple[str, int]] = set()

        def add_finding(
            rule_id: str,
            title: str,
            severity: str,
            cwe: str,
            mitre_attack: str,
            line_idx: int,
            remediation: str,
        ) -> None:
            key = (rule_id, line_idx + 1)
            if key in seen:
                return
            seen.add(key)
            findings.append(
                IoTMqttFinding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    cwe=cwe,
                    mitre_attack=mitre_attack,
                    file_path=source_name,
                    line_number=line_idx + 1,
                    evidence=_truncate_snippet(lines[line_idx]),
                    remediation=remediation,
                )
            )

        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", ";")):
                continue

            # IO-001: MQTT broker anonymous access allowed
            if _IO001_MQTT_ANON_RE.search(line):
                add_finding(
                    rule_id="IO-001",
                    title="MQTT Broker Anonymous Access Allowed",
                    severity="CRITICAL",
                    cwe="CWE-306",
                    mitre_attack="T1190",
                    line_idx=idx,
                    remediation=(
                        "Set allow_anonymous false in mosquitto.conf / broker config and enforce "
                        "per-device credentials or mutual TLS (mTLS) client certificates."
                    ),
                )

            # IO-002: Unencrypted MQTT/CoAP transport or TLS verification bypass
            if _IO002_UNENCRYPTED_IOT_RE.search(line):
                add_finding(
                    rule_id="IO-002",
                    title="Unencrypted MQTT Transport or Disabled TLS Certificate Verification",
                    severity="CRITICAL",
                    cwe="CWE-319",
                    mitre_attack="T1040",
                    line_idx=idx,
                    remediation=(
                        "Use mqtts:// on port 8883 with TLS 1.2+/1.3, remove tls_insecure_set(True) "
                        "and client.setInsecure(), and pin or validate the broker CA certificate."
                    ),
                )

            # IO-003: Wildcard MQTT ACL granting global readwrite (#) access
            if _IO003_MQTT_WILDCARD_ACL_RE.search(line):
                add_finding(
                    rule_id="IO-003",
                    title="Overly Permissive Wildcard MQTT ACL (# Topic Access)",
                    severity="HIGH",
                    cwe="CWE-284",
                    mitre_attack="T1078",
                    line_idx=idx,
                    remediation=(
                        "Scope Mosquitto/broker ACLs per device identity (e.g., pattern readwrite "
                        "devices/%u/#) instead of granting global # topic access."
                    ),
                )

            # IO-004: Unverified or plaintext HTTP OTA firmware update
            if _IO004_UNSAFE_OTA_RE.search(line):
                add_finding(
                    rule_id="IO-004",
                    title="Unverified or Plaintext HTTP OTA Firmware Update",
                    severity="CRITICAL",
                    cwe="CWE-494",
                    mitre_attack="T1195.002",
                    line_idx=idx,
                    remediation=(
                        "Deliver OTA firmware exclusively over HTTPS with CA verification, disable "
                        "CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP, and verify cryptographic firmware signatures."
                    ),
                )

            # IO-005: Hardcoded Wi-Fi PSK, MQTT password, or device provisioning key
            if _IO005_HARDCODED_IOT_CRED_RE.search(line):
                add_finding(
                    rule_id="IO-005",
                    title="Hardcoded Wi-Fi PSK, MQTT Password, or Device Provisioning Key",
                    severity="CRITICAL",
                    cwe="CWE-798",
                    mitre_attack="T1552.001",
                    line_idx=idx,
                    remediation=(
                        "Provision unique per-device credentials via NVS/secure element or env vars "
                        "at flash/runtime and never commit Wi-Fi or MQTT secrets to firmware source."
                    ),
                )

            # IO-006: Exposed Telnet, unauthenticated OPC-UA, or production JTAG/flash bypass
            if _IO006_EDGE_DEBUG_RE.search(line):
                add_finding(
                    rule_id="IO-006",
                    title="Exposed Telnet, Unauthenticated OPC-UA, or Production JTAG/Flash Bypass",
                    severity="HIGH",
                    cwe="CWE-284",
                    mitre_attack="T1021",
                    line_idx=idx,
                    remediation=(
                        "Disable telnetd in favor of key-only SSH, require SignAndEncrypt security "
                        "policies for OPC-UA, and enable flash encryption while disabling JTAG in production."
                    ),
                )

        return findings

    def scan_file(self, file_path: str | Path) -> IoTMqttAuditReport:
        """Scan a single file and return an IoTMqttAuditReport."""
        path = Path(file_path)
        report = IoTMqttAuditReport(target=str(path))
        if not path.is_file():
            report.files_skipped += 1
            return report

        try:
            size = path.stat().st_size
        except OSError:
            report.files_skipped += 1
            return report

        if size > self.max_file_bytes:
            report.files_skipped += 1
            return report

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            report.files_skipped += 1
            return report

        report.files_scanned = 1
        report.findings.extend(self.scan_text(content, source_name=str(path)))
        return report

    def scan_directory(self, directory: str | Path) -> IoTMqttAuditReport:
        """Recursively scan a directory for IoT, firmware & MQTT/edge risks."""
        root = Path(directory)
        report = IoTMqttAuditReport(target=str(root))
        if not root.exists():
            return report

        if root.is_file():
            return self.scan_file(root)

        for path in sorted(root.rglob("*")):
            if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
                continue
            if not path.is_file():
                continue
            if not self._is_scannable(path):
                continue

            try:
                size = path.stat().st_size
            except OSError:
                report.files_skipped += 1
                continue

            if size > self.max_file_bytes:
                report.files_skipped += 1
                continue

            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                report.files_skipped += 1
                continue

            report.files_scanned += 1
            rel_path = str(path.relative_to(root))
            report.findings.extend(self.scan_text(content, source_name=rel_path))

        return report


def run_iot_mqtt_audit(target: str | Path) -> IoTMqttAuditReport:
    """Convenience entrypoint to audit a file or directory for RT-49 issues."""
    auditor = IoTMqttSecurityAuditor()
    return auditor.scan_directory(target)
