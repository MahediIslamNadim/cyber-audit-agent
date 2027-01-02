"""RT-105: Satellite Ground Station, Space-Link (CCSDS / SDLS / DVB-S2) & GNSS Anti-Spoofing Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for space-segment and ground-station
configurations: CCSDS Space Data Link Security (SDLS), telecommand authentication
and anti-replay counters, flight software / FPGA bitstream signing, GNSS/Galileo
OSNMA anti-spoofing, orbital TLE/ephemeris integrity, MOC backhaul TLS, and pass
audit logging.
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
        "ground_station.yaml",
        "sdls_policy.json",
        "ccsds.conf",
        "gnss.conf",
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
    r"(?i)(\b(?:sdls_?master_?key|spacecraft_?tc_?key|ground_?station_?auth_?secret|"
    r"transponder_?aes_?key|mission_?control_?api_?key)['\"]?\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class SatelliteSpaceLinkRule:
    """Declarative rule definition for Satellite Ground Station & Space-Link auditing."""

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
class SatelliteSpaceLinkFinding:
    """Single deduplicated security finding emitted by SatelliteSpaceLinkGnssAuditor."""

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
class SatelliteSpaceLinkAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[SatelliteSpaceLinkFinding] = field(default_factory=list)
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
            "# Satellite Ground Station, Space-Link (CCSDS/SDLS) & GNSS Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No satellite ground-station, space-link, or GNSS security issues detected.")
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
                            "name": "cyber-audit-agent/SatelliteSpaceLinkGnssAuditor",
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


DEFAULT_RULES: tuple[SatelliteSpaceLinkRule, ...] = (
    SatelliteSpaceLinkRule(
        rule_id="SAT-001",
        title="Unencrypted CCSDS Telecommand (TC) or Telemetry (TM) Link With SDLS Disabled",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Space-link configuration disables CCSDS Space Data Link Security "
            "(SDLS) or telecommand encryption, exposing RF links to eavesdropping."
        ),
        remediation=(
            "Enable CCSDS SDLS (CCSDS 355.0-B) authenticated encryption (AES-256-GCM) "
            "on all telecommand uplinks and sensitive telemetry downlinks."
        ),
        patterns=(
            _compile(r"\b(?:ccsds_sdls_enabled|telecommand_encryption)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_cleartext_tc['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-002",
        title="Unauthenticated Satellite Telecommand (TC) Uplink Without MAC Verification",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre="T1556",
        description=(
            "Spacecraft or ground transceiver disables telecommand authentication, "
            "allowing rogue RF uplinks to hijack attitude or payload control."
        ),
        remediation=(
            "Require cryptographic authentication (AES-GCM / HMAC-SHA256) on every "
            "telecommand frame and drop unauthenticated uplinks at the transponder."
        ),
        patterns=(
            _compile(r"\b(?:tc_auth_enabled|verify_tc_mac)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_unauthenticated_uplink['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-003",
        title="Disabled CCSDS Anti-Replay Sequence Counter Verification on Telecommands",
        severity="CRITICAL",
        cwe="CWE-294",
        mitre="T1550",
        description=(
            "Telecommand receiver skips anti-replay sequence number checks, letting "
            "adversaries capture and replay previously valid uplink commands."
        ),
        remediation=(
            "Enforce monotonic SDLS anti-replay sequence counters (ARSN) with "
            "strict sliding-window validation on every telecommand frame."
        ),
        patterns=(
            _compile(r"\b(?:tc_anti_replay_enabled|verify_frame_sequence_number)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_replayed_tc['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-004",
        title="Hardcoded Spacecraft SDLS Master Key, Transponder Key, or MOC Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext SDLS master key, spacecraft telecommand key, or Mission "
            "Operations Center (MOC) secret is hardcoded in source or config."
        ),
        remediation=(
            "Store flight and ground-station crypto keys inside a FIPS 140-3 HSM "
            "with SDLS Over-The-Air Rekeying (OTAR) and rotate exposed keys."
        ),
        patterns=(
            _compile(
                r"\b(?:sdls_?master_?key|spacecraft_?tc_?key|ground_?station_?auth_?secret|"
                r"transponder_?aes_?key|mission_?control_?api_?key)['\"]?\s*[:=]\s*"
                r"['\"]?[^\s'\",;}{]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-005",
        title="GNSS / GPS Anti-Spoofing or Galileo OSNMA Navigation Auth Disabled",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565",
        description=(
            "Ground station or spacecraft timing receiver disables GNSS anti-spoofing "
            "or OSNMA cryptographic verification, exposing PNT/timing to spoofing."
        ),
        remediation=(
            "Enable multi-constellation GNSS cross-checking, Galileo OSNMA "
            "authentication, and atomic/rubidium holdover anomaly detection."
        ),
        patterns=(
            _compile(r"\b(?:gnss_anti_spoofing|galileo_osnma_verify)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_single_gnss_timing['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-006",
        title="Unsigned On-Board Flight Software (FSW) or FPGA Bitstream Upload Permitted",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1542",
        description=(
            "Spacecraft bootloader accepts unsigned flight software images or "
            "FPGA bitstreams, enabling persistent on-orbit firmware compromise."
        ),
        remediation=(
            "Require dual-key cryptographic signature verification before staging "
            "or booting any FSW update or FPGA bitstream."
        ),
        patterns=(
            _compile(r"\bverify_fsw_signature['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_unsigned_fpga_bitstream['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-007",
        title="Ground Station Antenna/Modem Controller Exposed on 0.0.0.0 Without mTLS",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "Ground-station modem or antenna control interface binds to 0.0.0.0 "
            "or disables mTLS/authentication, enabling unauthorized RF transmission."
        ),
        remediation=(
            "Isolate antenna and modem control planes on a dedicated management "
            "VLAN and enforce mTLS with hardware-backed operator certificates."
        ),
        patterns=(
            _compile(r"\bground_station_bind['\"]?\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?"),
            _compile(r"\b(?:modem_control_mtls|antenna_controller_auth)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-008",
        title="Deprecated Weak Cipher (DES / RC4 / AES-ECB) Configured for Space-Link SDLS",
        severity="HIGH",
        cwe="CWE-327",
        mitre="T1600",
        description=(
            "Space-link crypto profile selects weak or unauthenticated ciphers "
            "(DES, RC4, AES-ECB) that fail CCSDS 352.0-B cryptographic baselines."
        ),
        remediation=(
            "Configure AES-256-GCM (AEAD) per CCSDS 352.0-B cryptographic "
            "algorithm recommendations."
        ),
        patterns=(
            _compile(r"\b(?:sdls_cipher|space_link_cipher|tc_crypto_algo)['\"]?\s*[:=]\s*['\"]?(?:aes[-_]?ecb|des|3des|rc4)['\"]?"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-009",
        title="Unverified Orbital TLE / Ephemeris Data Ingested Without Integrity Check",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565",
        description=(
            "Mission planner ingests Two-Line Element (TLE) or ephemeris feeds "
            "without signature or anomaly verification, risking pointing/collision errors."
        ),
        remediation=(
            "Verify cryptographic signatures and orbital-delta sanity bounds on "
            "all ingested TLE and ephemeris catalogs."
        ),
        patterns=(
            _compile(r"\bverify_tle_integrity['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_untrusted_ephemeris['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-010",
        title="Cleartext HTTP Backhaul Between Ground Station and Mission Operations Center",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Ground station communicates with Mission Operations Center (MOC) or "
            "TLE feeds over cleartext HTTP or with TLS disabled."
        ),
        remediation=(
            "Enforce TLS 1.3 with mTLS or WireGuard/IPsec tunnels for all "
            "ground-station-to-MOC backhaul and catalog feeds."
        ),
        patterns=(
            _compile(r"\bmoc_backhaul_tls['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:ground_station_api_url|tle_feed_url)['\"]?\s*[:=]\s*['\"]http://(?!localhost|127\.0\.0\.1)"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-011",
        title="Disabled Uplink Command Rate Limiting or Safe-Mode Watchdog Fail-Safe",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre="T1499",
        description=(
            "Uplink command throttling or on-board safe-mode watchdog timer is "
            "disabled, risking command-flood DoS or unrecoverable fault states."
        ),
        remediation=(
            "Enforce per-pass telecommand rate caps and maintain an active "
            "hardware/software safe-mode watchdog timer."
        ),
        patterns=(
            _compile(r"\btc_rate_limit_enabled['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:fsw_safe_mode_watchdog_sec|max_uplink_cmds_per_pass)['\"]?\s*[:=]\s*(?:0|-1)\b"),
        ),
    ),
    SatelliteSpaceLinkRule(
        rule_id="SAT-012",
        title="Disabled Telecommand Pass Audit Trail or RF Interference Alert Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Telecommand uplink audit trails, RF jamming/interference logs, or "
            "MOC pass audit logs are explicitly disabled."
        ),
        remediation=(
            "Enable immutable, time-synchronized audit logging for every uplink "
            "command, SDLS authentication failure, and RF anomaly."
        ),
        patterns=(
            _compile(r"\b(?:tc_audit_log_enabled|rf_jamming_alert_log|moc_pass_audit_log)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive SDLS, transponder, or MOC secrets in evidence snippets."""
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


class SatelliteSpaceLinkGnssAuditor:
    """Static Red Team auditor for Satellite Ground Stations, CCSDS/SDLS & GNSS."""

    def __init__(
        self,
        rules: Iterable[SatelliteSpaceLinkRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[SatelliteSpaceLinkRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        return path.name.lower() in SUPPORTED_FILENAMES

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[SatelliteSpaceLinkFinding]:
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
        findings: list[SatelliteSpaceLinkFinding] = []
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
                    finding = SatelliteSpaceLinkFinding(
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

    def audit_directory(self, target_dir: str | Path) -> SatelliteSpaceLinkAuditReport:
        """Recursively audit a directory and produce a scored SatelliteSpaceLinkAuditReport."""
        root = Path(target_dir)
        all_findings: list[SatelliteSpaceLinkFinding] = []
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
        return SatelliteSpaceLinkAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
