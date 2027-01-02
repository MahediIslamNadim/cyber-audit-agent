"""RT-106: Smart Grid, EV Charging Infrastructure (OCPP 2.0.1 / ISO 15118 / IEC 61850) & DER Inverter Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for EV charging networks (CSMS/EVSE),
OCPP 2.0.1 TLS/mTLS profiles, ISO 15118 Plug & Charge V2G PKI, IEC 61850/62351
substation messaging, DER/solar inverter firmware signing, RFID anti-cloning,
and OCPP SecurityEventNotification / signed meter value auditing.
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
        "ocpp_config.json",
        "csms.yaml",
        "evse_policy.yaml",
        "der_inverter.conf",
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
    r"(?i)(\b(?:ocpp_?basic_?auth_?password|v2g_?private_?key|csms_?api_?secret|"
    r"inverter_?admin_?password|der_?grid_?api_?key)['\"]?\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class SmartGridEvRule:
    """Declarative rule definition for Smart Grid & EV Charging security auditing."""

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
class SmartGridEvFinding:
    """Single deduplicated security finding emitted by SmartGridEvOcppAuditor."""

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
class SmartGridEvAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[SmartGridEvFinding] = field(default_factory=list)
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
            "# Smart Grid, EV Charging (OCPP 2.0.1 / ISO 15118) & DER Inverter Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No Smart Grid, EV charging, or DER inverter security issues detected.")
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
                            "name": "cyber-audit-agent/SmartGridEvOcppAuditor",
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


DEFAULT_RULES: tuple[SmartGridEvRule, ...] = (
    SmartGridEvRule(
        rule_id="EVG-001",
        title="Cleartext OCPP WebSocket (ws://) or Weak Security Profile (0/1)",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "EVSE-to-CSMS link uses cleartext ws:// or OCPP Security Profile 0/1 "
            "without TLS, allowing MITM hijacking of charging sessions and grid loads."
        ),
        remediation=(
            "Enforce OCPP 2.0.1 Security Profile 3 (wss:// with TLS 1.3 and mutual "
            "X.509 client certificates) across all charging stations."
        ),
        patterns=(
            _compile(r"\bocpp_security_profile['\"]?\s*[:=]\s*[01]\b"),
            _compile(r"\bocpp_csms_url['\"]?\s*[:=]\s*['\"]ws://(?!localhost|127\.0\.0\.1)"),
            _compile(r"\bocpp_tls_enabled['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-002",
        title="Unauthenticated EV Charger CSMS or Disabled Client Certificate Verification",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre="T1556",
        description=(
            "CSMS disables charger authentication or skips client certificate "
            "validation, allowing rogue stations to inject fake metering or grid loads."
        ),
        remediation=(
            "Require unique per-EVSE X.509 client certificates (OCPP Profile 3) "
            "and reject anonymous or unverified charging station connections."
        ),
        patterns=(
            _compile(r"\b(?:ocpp_require_auth|ocpp_client_cert_verify)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_anonymous_charger['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-003",
        title="ISO 15118 Plug & Charge V2G PKI Certificate or OCSP Verification Disabled",
        severity="CRITICAL",
        cwe="CWE-295",
        mitre="T1553.004",
        description=(
            "ISO 15118 Plug & Charge pipeline skips V2G/MO certificate chain "
            "validation or OCSP stapling, enabling forged vehicle contract auth."
        ),
        remediation=(
            "Validate full ISO 15118 V2G root/sub-CA chains and enforce OCSP "
            "stapling for all Plug & Charge contract certificates."
        ),
        patterns=(
            _compile(r"\b(?:iso15118_verify_v2g_cert|v2g_ocsp_stapling)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_untrusted_mo_cert['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-004",
        title="Hardcoded OCPP Password, V2G Contract Private Key, or Inverter Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext OCPP basic-auth password, V2G private key, CSMS API secret, "
            "or solar/DER inverter admin password is hardcoded in config or source."
        ),
        remediation=(
            "Provision charger/V2G keys in hardware secure elements (TPM/HSM) and "
            "inject CSMS/DER secrets via a secrets manager."
        ),
        patterns=(
            _compile(
                r"\b(?:ocpp_?basic_?auth_?password|v2g_?private_?key|csms_?api_?secret|"
                r"inverter_?admin_?password|der_?grid_?api_?key)['\"]?\s*[:=]\s*"
                r"['\"]?[^\s'\",;}{]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-005",
        title="Unsigned EV Charger (EVSE) or Solar/DER Inverter Firmware OTA Permitted",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1542",
        description=(
            "EV charger or DER inverter accepts unsigned OTA firmware packages, "
            "enabling fleet-wide grid manipulation or bricking attacks."
        ),
        remediation=(
            "Require OCPP 2.0.1 SignedUpdateFirmware cryptographic verification "
            "and hardware secure boot on all EVSE and DER inverter controllers."
        ),
        patterns=(
            _compile(r"\b(?:ocpp_signed_firmware_required|verify_inverter_firmware)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_unsigned_evse_ota['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-006",
        title="Unauthenticated IEC 61850 GOOSE / Sampled Values Without IEC 62351 Security",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T0842",
        description=(
            "Substation automation disables IEC 62351 message authentication for "
            "IEC 61850 GOOSE/SV frames, enabling spoofed breaker trip commands."
        ),
        remediation=(
            "Enable IEC 62351-6 HMAC-SHA256 / GMAC authentication for GOOSE and "
            "Sampled Values on segmented substation VLANs."
        ),
        patterns=(
            _compile(r"\b(?:iec62351_auth_enabled|goose_message_signing)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-007",
        title="EVSE Local Diagnostic Port or Inverter Modbus Interface Exposed Publicly",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "EV charger diagnostic interface or DER inverter control port is "
            "exposed on 0.0.0.0 or the public internet without network isolation."
        ),
        remediation=(
            "Disable field debug ports in production, bind local admin panels to "
            "loopback/private management VLANs, and block public inverter Modbus."
        ),
        patterns=(
            _compile(r"\b(?:evse_debug_interface_open|inverter_modbus_internet_exposed)['\"]?\s*[:=]\s*true\b"),
            _compile(r"\bcharger_local_admin_bind['\"]?\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-008",
        title="Unverified Remote DER Power-Curtailment or Grid-Disconnect Command",
        severity="HIGH",
        cwe="CWE-862",
        mitre="T0855",
        description=(
            "Distributed Energy Resource (DER) or EVSE load-management endpoint "
            "permits unauthenticated remote disconnect or load-shedding commands."
        ),
        remediation=(
            "Require signed IEEE 2030.5 / OpenADR 3.0 control messages, dual "
            "authorization, and hardware ramp-rate limits on remote curtailment."
        ),
        patterns=(
            _compile(r"\bder_remote_disconnect_auth['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:allow_unverified_load_shed|evse_power_limit_override_open)['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-009",
        title="Static RFID UID-Only Charging Authentication Vulnerable to Cloning",
        severity="HIGH",
        cwe="CWE-294",
        mitre="T1550",
        description=(
            "Charging station authenticates drivers solely via unencrypted static "
            "RFID UIDs, allowing trivial card cloning and billing fraud."
        ),
        remediation=(
            "Migrate to cryptographic MIFARE DESFire EV2/EV3 mutual auth, ISO "
            "15118 Plug & Charge, or signed mobile app session tokens."
        ),
        patterns=(
            _compile(r"\b(?:rfid_uid_only_auth|allow_static_rfid_tag)['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-010",
        title="Cleartext HTTP Firmware Download or Disabled TLS Verification for CSMS/DER",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "EVSE downloads firmware over cleartext HTTP or DER cloud client "
            "disables TLS certificate validation."
        ),
        remediation=(
            "Require HTTPS with strict TLS certificate validation for all OTA "
            "firmware URLs, CSMS webhooks, and DER cloud telemetry links."
        ),
        patterns=(
            _compile(r"\bder_cloud_tls_verify['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:ocpp_firmware_url|csms_webhook_url)['\"]?\s*[:=]\s*['\"]http://(?!localhost|127\.0\.0\.1)"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-011",
        title="Missing OCPP WebSocket Rate Limiting or Unbounded Offline Charging Cap",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre="T1499",
        description=(
            "CSMS disables WebSocket rate limits/connection caps or EVSE allows "
            "unbounded offline energy dispensing without a kWh fail-safe cap."
        ),
        remediation=(
            "Configure per-charger OCPP message rate limits, bounded CSMS "
            "connection pools, and finite offline charging kWh caps."
        ),
        patterns=(
            _compile(r"\bocpp_rate_limit_enabled['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:max_offline_kwh_limit|csms_max_ws_connections)['\"]?\s*[:=]\s*(?:0|-1)\b"),
        ),
    ),
    SmartGridEvRule(
        rule_id="EVG-012",
        title="Disabled OCPP SecurityEventNotification, Signed Metering, or DER Audit Log",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "OCPP 2.0.1 SecurityEventNotification alerts, Eichrecht/signed meter "
            "values, or DER grid-control audit trails are disabled."
        ),
        remediation=(
            "Enable OCPP SecurityEventNotification forwarding to SIEM, signed "
            "billing meter values, and immutable DER command audit logs."
        ),
        patterns=(
            _compile(r"\b(?:ocpp_security_events_enabled|signed_meter_values|der_audit_log_enabled)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive OCPP, V2G, or inverter credentials in evidence snippets."""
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


class SmartGridEvOcppAuditor:
    """Static Red Team auditor for Smart Grid, EV Charging (OCPP/ISO 15118) & DER."""

    def __init__(
        self,
        rules: Iterable[SmartGridEvRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[SmartGridEvRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        return path.name.lower() in SUPPORTED_FILENAMES

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[SmartGridEvFinding]:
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
        findings: list[SmartGridEvFinding] = []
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
                    finding = SmartGridEvFinding(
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

    def audit_directory(self, target_dir: str | Path) -> SmartGridEvAuditReport:
        """Recursively audit a directory and produce a scored SmartGridEvAuditReport."""
        root = Path(target_dir)
        all_findings: list[SmartGridEvFinding] = []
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
        return SmartGridEvAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
