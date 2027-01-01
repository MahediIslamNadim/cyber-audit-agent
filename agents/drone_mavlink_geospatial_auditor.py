"""RT-94: Autonomous Drone, UAV, MAVLink & Geospatial Telemetry Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for MAVLink/PX4/ArduPilot flight
controllers, Ground Control Station (GCS) links, companion computers, geofence
and failsafe policies, NTRIP/RTK geospatial feeds, and FPV video streams.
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
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".sh",
        ".params",
        ".parm",
        ".service",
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
    r"(?i)(\b(?:mavlink_?signing_?key|drone_?wifi_?pass(?:word)?|gcs_?auth_?token|"
    r"ntrip_?password|rtk_?caster_?secret|telemetry_?psk)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)
_STREAM_CRED_REDACT_RE = re.compile(
    r"((?:rtsp|rtmp|http)://[^:/@\s]+:)([^@\s'\"]+)(@)"
)


@dataclass(frozen=True)
class DroneMavlinkRule:
    """Declarative rule definition for UAV/MAVLink & geospatial telemetry auditing."""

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
class DroneMavlinkFinding:
    """Single deduplicated security finding emitted by DroneMavlinkGeospatialAuditor."""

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
class DroneMavlinkAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[DroneMavlinkFinding] = field(default_factory=list)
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
            "# Autonomous Drone, UAV, MAVLink & Geospatial Telemetry Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No UAV, MAVLink, or geospatial telemetry security issues detected.")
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
                            "name": "cyber-audit-agent/DroneMavlinkGeospatialAuditor",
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


DEFAULT_RULES: tuple[DroneMavlinkRule, ...] = (
    DroneMavlinkRule(
        rule_id="UAV-001",
        title="Unencrypted MAVLink v1 or Disabled MAVLink v2 Packet Signing",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Flight controller or companion link uses unsigned MAVLink v1 or disables "
            "MAVLink v2 HMAC-SHA256 message signing, allowing trivial command injection "
            "and hijack over telemetry radio or Wi-Fi."
        ),
        remediation=(
            "Upgrade to MAVLink v2 with cryptographic packet signing enabled and wrap "
            "IP telemetry links inside WireGuard or mutual TLS tunnels."
        ),
        patterns=(
            _compile(r"\bmavlink_?version\s*[:=]\s*1\b"),
            _compile(r"\b(?:mavlink_?signing|mav_?sign_?packets|require_mavlink_signing)\s*[:=]\s*(?:false|0)\b"),
            _compile(r"\bMAVLINK_REQUIRE_SIGNING\s*[:=]\s*0\b"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-002",
        title="Unauthenticated Ground Control Station (GCS) Wildcard Listener",
        severity="HIGH",
        cwe="CWE-306",
        mitre="T1190",
        description=(
            "MAVProxy, MAVSDK, or GCS telemetry server binds to 0.0.0.0:14550/14540 "
            "without authentication or IP restriction, exposing flight control APIs."
        ),
        remediation=(
            "Bind telemetry sockets to loopback or VPN interfaces (127.0.0.1 / wg0) "
            "and enforce firewall allowlists plus MAVLink v2 signing."
        ),
        patterns=(
            _compile(r"\b(?:udpin|udpout|tcpin|tcp):0\.0\.0\.0:(?:14550|14540|5760)\b"),
            _compile(r"\bgcs_?bind_?host\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?"),
            _compile(r"\bmavlink_?auth_?required\s*[:=]\s*false\b"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-003",
        title="Hardcoded MAVLink Signing Key, Drone Wi-Fi Passphrase, or RTK Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "A plaintext MAVLink signing key, drone Wi-Fi passphrase, or NTRIP/RTK "
            "caster credential is embedded in source code or parameter files."
        ),
        remediation=(
            "Load signing keys and caster credentials from protected hardware storage "
            "or environment variables and rotate any committed keys."
        ),
        patterns=(
            _compile(
                r"\b(?:mavlink_?signing_?key|drone_?wifi_?pass(?:word)?|"
                r"gcs_?auth_?token|ntrip_?password|rtk_?caster_?secret|telemetry_?psk)\s*[:=]\s*"
                r"['\"]?[A-Za-z0-9_\-./+=]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-004",
        title="Disabled Geofence or Unrestricted Flight Altitude / Distance Ceiling",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1565",
        description=(
            "Geofence enforcement is disabled or maximum altitude/radius ceilings are "
            "removed, risking flyaways or unauthorized airspace incursion."
        ),
        remediation=(
            "Enable hardware/flight-stack geofencing (FENCE_ENABLE=1, GF_ACTION) with "
            "bounded maximum altitude and horizontal radius limits."
        ),
        patterns=(
            _compile(r"\b(?:FENCE_ENABLE|GF_ACTION|geofence_enabled)\s*[:=]\s*(?:0|false|none)\b"),
            _compile(r"\b(?:FENCE_ALT_MAX|max_flight_altitude)\s*[:=]\s*(?:0|-1)\b"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-005",
        title="Disabled Return-to-Launch (RTL) Failsafe on RC or Telemetry Link Loss",
        severity="HIGH",
        cwe="CWE-693",
        mitre="T1499",
        description=(
            "RC or GCS link-loss failsafe actions are disabled, leaving the UAV "
            "without safe autonomous recovery during RF jamming or signal loss."
        ),
        remediation=(
            "Configure FS_THR_ENABLE / FS_GCS_ENABLE / NAV_RCL_ACT to trigger safe "
            "Return-to-Launch (RTL) or controlled landing upon link loss."
        ),
        patterns=(
            _compile(r"\b(?:FS_THR_ENABLE|FS_GCS_ENABLE|NAV_RCL_ACT|NAV_DLL_ACT)\s*[:=]\s*0\b"),
            _compile(r"\b(?:rc_loss_failsafe|gcs_loss_failsafe)\s*[:=]\s*(?:false|none|disabled)\b"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-006",
        title="Unsigned or Cleartext HTTP Flight Controller Firmware Update",
        severity="CRITICAL",
        cwe="CWE-494",
        mitre="T1195.002",
        description=(
            "Autopilot or companion computer OTA firmware updates download over "
            "unencrypted HTTP or disable cryptographic signature verification."
        ),
        remediation=(
            "Serve UAV firmware exclusively over HTTPS and mandate Ed25519/ECDSA "
            "signature verification prior to flashing."
        ),
        patterns=(
            _compile(r"\b(?:firmware_url|px4_ota_url|autopilot_update_url)\s*[:=]\s*['\"]http://"),
            _compile(r"\b(?:verify_firmware_sig|firmware_signature_check)\s*[:=]\s*false\b"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-007",
        title="Disabled GPS/GNSS Spoofing or EKF Variance Anomaly Checks",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565",
        description=(
            "EKF/GNSS health checks or arming GPS quality checks are disabled, "
            "increasing vulnerability to GPS spoofing and navigation hijacking."
        ),
        remediation=(
            "Keep ARMING_CHECK, EKF variance thresholds, and GNSS anti-spoofing "
            "consistency checks strictly enabled."
        ),
        patterns=(
            _compile(r"\b(?:ARMING_CHECK|EKF_CHECK_THRESH|gnss_spoof_check)\s*[:=]\s*(?:0|false)\b"),
            _compile(r"\b(?:disable_ekf_checks|ignore_gps_glitch)\s*[:=]\s*true\b"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-008",
        title="Exposed Companion Computer Debug Shell or MAVProxy Terminal",
        severity="CRITICAL",
        cwe="CWE-489",
        mitre="T1200",
        description=(
            "Companion computer exposes an unauthenticated MAVProxy shell, telnet, "
            "or open serial/TCP debug bridge in production flight configs."
        ),
        remediation=(
            "Disable telnet, anonymous shells, and debug bridges; use key-based SSH "
            "restricted to an encrypted management network."
        ),
        patterns=(
            _compile(r"\b(?:mavproxy_debug_shell|companion_telnet|serial_debug_console)\s*[:=]\s*true\b"),
            _compile(r"\bssh_password_auth\s*[:=]\s*true\b"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-009",
        title="Cleartext FPV Video Stream or Unauthenticated NTRIP RTK Feed",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "FPV camera stream uses unencrypted RTSP/RTMP with embedded credentials or "
            "connects to an unauthenticated plaintext NTRIP/RTK geospatial caster."
        ),
        remediation=(
            "Use RTSPS/SRT with encryption for FPV streams and TLS-protected "
            "authenticated NTRIP casters."
        ),
        patterns=(
            _compile(r"\b(?:rtsp|rtmp)://[^\s'\"]+:[^\s'\"@]+@"),
            _compile(r"\b(?:ntrip_url|rtk_caster_url)\s*[:=]\s*['\"]http://"),
            _compile(r"\b(?:fpv_stream_encryption|ntrip_tls)\s*[:=]\s*false\b"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-010",
        title="Disabled Remote ID or Open Unencrypted Drone Wi-Fi AP",
        severity="HIGH",
        cwe="CWE-287",
        mitre="T1110",
        description=(
            "Drone Wi-Fi access point uses open/WEP security or disables Remote ID / "
            "telemetry authentication, allowing nearby attackers to hijack the link."
        ),
        remediation=(
            "Configure WPA2/WPA3-SAE on drone Wi-Fi APs and keep telemetry/Remote ID "
            "authentication controls enabled."
        ),
        patterns=(
            _compile(r"\b(?:wifi_security|ap_auth_mode)\s*[:=]\s*['\"]?(?:open|none|wep)['\"]?"),
            _compile(r"\b(?:remote_id_enabled|telemetry_auth_enabled)\s*[:=]\s*false\b"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-011",
        title="Companion Autopilot Daemon Running as Root",
        severity="HIGH",
        cwe="CWE-250",
        mitre="T1068",
        description=(
            "Flight companion service executes as root (User=root) without privilege "
            "dropping, turning any telemetry parser bug into full host compromise."
        ),
        remediation=(
            "Run companion services under a dedicated low-privilege user with "
            "restricted dialout/GPIO group membership and systemd hardening."
        ),
        patterns=(
            _compile(r"^\s*User\s*=\s*root\s*$"),
            _compile(r"\brun_as_root\s*[:=]\s*true\b"),
        ),
    ),
    DroneMavlinkRule(
        rule_id="UAV-012",
        title="Disabled Blackbox Flight Data or Telemetry Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Onboard flight data logging (LOG_BACKEND_TYPE=0) or telemetry audit "
            "logging is disabled, preventing post-incident forensic analysis."
        ),
        remediation=(
            "Enable onboard blackbox flight logging and signed telemetry audit logs "
            "for every mission."
        ),
        patterns=(
            _compile(r"\b(?:LOG_BACKEND_TYPE|SDLOG_MODE)\s*[:=]\s*0\b"),
            _compile(r"\b(?:flight_audit_log|blackbox_logging_enabled)\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive drone/MAVLink secrets or embedded stream credentials."""
    redacted = _CRED_REDACT_RE.sub(r"\1[REDACTED]", line.strip())
    redacted = _STREAM_CRED_REDACT_RE.sub(r"\1[REDACTED]\3", redacted)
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


class DroneMavlinkGeospatialAuditor:
    """Static Red Team auditor for UAV, MAVLink & geospatial telemetry stacks."""

    def __init__(
        self,
        rules: Iterable[DroneMavlinkRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[DroneMavlinkRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        return path.suffix.lower() in SUPPORTED_EXTENSIONS

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[DroneMavlinkFinding]:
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
        findings: list[DroneMavlinkFinding] = []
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
                    finding = DroneMavlinkFinding(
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

    def audit_directory(self, target_dir: str | Path) -> DroneMavlinkAuditReport:
        """Recursively audit a directory and produce a scored DroneMavlinkAuditReport."""
        root = Path(target_dir)
        all_findings: list[DroneMavlinkFinding] = []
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
        return DroneMavlinkAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
