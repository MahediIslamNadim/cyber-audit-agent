"""RT-95: Telecom, 5G Core (SBA/PFCP/GTP), LoRaWAN & Private Cellular/RF Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for 5G Core / LTE stacks (Open5GS,
Free5GC, srsRAN), SBA/NRF/PFCP/GTP/Diameter signaling configs, and LoRaWAN /
ChirpStack / private RF gateway deployments.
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
        ".go",
        ".rs",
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
    r"(?i)(\b(?:usim_?k|subscriber_?opc|lorawan_?app_?key|lorawan_?nwk_?skey|"
    r"chirpstack_?api_?secret|diameter_?psk|suci_?private_?key)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class TelecomRfRule:
    """Declarative rule definition for 5G Core, LoRaWAN & Telecom RF auditing."""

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
class TelecomRfFinding:
    """Single deduplicated security finding emitted by Telecom5GLoRaWanRfAuditor."""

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
class TelecomRfAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[TelecomRfFinding] = field(default_factory=list)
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
            "# Telecom, 5G Core (SBA/PFCP/GTP), LoRaWAN & RF Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No 5G Core, LoRaWAN, or Telecom RF security issues detected.")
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
                            "name": "cyber-audit-agent/Telecom5GLoRaWanRfAuditor",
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


DEFAULT_RULES: tuple[TelecomRfRule, ...] = (
    TelecomRfRule(
        rule_id="TEL-001",
        title="Null 5G/LTE NAS/AS Ciphering or Integrity Protection (NEA0 / NIA0 / EEA0 / EIA0)",
        severity="CRITICAL",
        cwe="CWE-327",
        mitre="T1040",
        description=(
            "5G/LTE core or RAN configuration allows null ciphering or integrity "
            "algorithms (NEA0/NIA0/EEA0/EIA0), exposing radio signaling and user plane "
            "traffic to passive interception and bidding-down attacks."
        ),
        remediation=(
            "Remove NEA0/NIA0/EEA0/EIA0 from security algorithm priority lists and "
            "enforce NEA2/NIA2 (AES) or NEA1/NIA1 (SNOW 3G) / NEA3/NIA3 (ZUC)."
        ),
        patterns=(
            _compile(r"\b(?:integrity_order|ciphering_order|nas_security_algos)\s*[:=]\s*[^\n]*(?:NIA0|NEA0|EIA0|EEA0)\b"),
            _compile(r"^\s*-\s*(?:NIA0|NEA0|EIA0|EEA0)\s*$"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-002",
        title="Unencrypted 5G Service-Based Architecture (SBA) NRF / NF Transport",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "5G Core SBA interfaces (NRF, UDM, AUSF, AMF, SMF) communicate over "
            "plaintext HTTP instead of mutual TLS (HTTPS/HTTP2), enabling lateral "
            "NF impersonation and subscriber credential theft."
        ),
        remediation=(
            "Set sbi_scheme / nrf_scheme to https and enforce mTLS across all 5G "
            "Service-Based Interface (SBI) Network Functions."
        ),
        patterns=(
            _compile(r"\b(?:sbi_?scheme|nrf_?scheme|nf_?scheme)\s*[:=]\s*['\"]?http['\"]?\b"),
            _compile(r"\b(?:sba_?tls_?enabled|sbi_?tls_?enabled)\s*[:=]\s*false\b"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-003",
        title="Disabled OAuth2 Token Validation on 5G NRF / SBA Network Functions",
        severity="HIGH",
        cwe="CWE-306",
        mitre="T1190",
        description=(
            "5G Core SBA disables NRF OAuth2 access token validation, allowing any "
            "compromised pod or host on the core network to invoke UDM/AUSF APIs."
        ),
        remediation=(
            "Enable NRF OAuth2 (3GPP TS 33.501) token issuance and strict audience/scope "
            "verification on every NF producer."
        ),
        patterns=(
            _compile(r"\b(?:nrf_?oauth2?|sba_?oauth2?_?enabled|verify_nf_token)\s*[:=]\s*false\b"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-004",
        title="Hardcoded USIM K/OPc Key, LoRaWAN AppKey/NwkSKey, or ChirpStack Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext USIM subscriber authentication keys (K/OPc), LoRaWAN root/session "
            "keys, or ChirpStack/Diameter API secrets are hardcoded in config or code."
        ),
        remediation=(
            "Store USIM K/OPc and LoRaWAN AppKeys inside an HSM/KMS or encrypted vault "
            "and rotate any exposed subscriber or gateway keys."
        ),
        patterns=(
            _compile(
                r"\b(?:usim_?k|subscriber_?opc|lorawan_?app_?key|lorawan_?nwk_?skey|"
                r"chirpstack_?api_?secret|diameter_?psk|suci_?private_?key)\s*[:=]\s*"
                r"['\"]?[A-Fa-f0-9A-Za-z_\-./+=]{12,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-005",
        title="Insecure LoRaWAN ABP Activation or Frame Counter Replay Check Disabled",
        severity="HIGH",
        cwe="CWE-287",
        mitre="T1556",
        description=(
            "LoRaWAN device profile uses static ABP session keys or disables frame "
            "counter (FCnt) validation, permitting trivial packet replay and spoofing."
        ),
        remediation=(
            "Use OTAA (Over-the-Air Activation) with per-join derived session keys and "
            "keep strict monotonic frame counter validation enabled."
        ),
        patterns=(
            _compile(r"\blorawan_?activation\s*[:=]\s*['\"]?abp['\"]?\b"),
            _compile(r"\b(?:disable_fcnt_check|skip_fcnt_check|relax_fcnt)\s*[:=]\s*true\b"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-006",
        title="Unencrypted PFCP (N4) or GTP-U/GTP-C Interface Exposed on Wildcard 0.0.0.0",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "5G SMF-UPF PFCP (N4) or GTP-U/GTP-C user-plane tunnel binds to 0.0.0.0 "
            "or disables IPsec protection, enabling session hijacking and billing fraud."
        ),
        remediation=(
            "Bind PFCP and GTP interfaces to isolated internal VLANs/VRFs and enforce "
            "IPsec tunnel-mode encryption between SMF, UPF, and gNB nodes."
        ),
        patterns=(
            _compile(r"\b(?:pfcp_?bind|gtpu_?bind|gtpc_?bind)\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?"),
            _compile(r"\b(?:pfcp_?ipsec_?enabled|gtpu_?ipsec)\s*[:=]\s*false\b"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-007",
        title="Cleartext SUPI / IMSI Transmission (SUCI Concealment Disabled)",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "5G subscriber privacy configuration disables SUCI (Subscription Concealed "
            "Identifier) ECIES encryption or permits null-scheme SUCI, enabling IMSI catching."
        ),
        remediation=(
            "Enable SUCI concealment with Profile A (Curve25519) or Profile B (P-256) "
            "and reject null-scheme SUCI registrations."
        ),
        patterns=(
            _compile(r"\b(?:suci_?concealment|suci_?encryption)\s*[:=]\s*false\b"),
            _compile(r"\b(?:allow_null_suci|imsi_plaintext_allowed)\s*[:=]\s*true\b"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-008",
        title="Cleartext Diameter / SCTP Signaling or Missing SEPP Roaming TLS",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Core telecom signaling disables TLS/DTLS on Diameter, SCTP, or 5G SEPP "
            "inter-PLMN roaming links, exposing subscriber location and session keys."
        ),
        remediation=(
            "Enforce TLS/DTLS over SCTP/Diameter and mandatory N32-c/N32-f PRINS/TLS "
            "protection on SEPP roaming edges."
        ),
        patterns=(
            _compile(r"\b(?:diameter_?tls|sctp_?dtls_?enabled|roaming_?sepp_?tls)\s*[:=]\s*false\b"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-009",
        title="Unauthenticated LoRaWAN Gateway Bridge or Semtech UDP Packet Forwarder",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "LoRaWAN gateway bridge exposes unauthenticated Semtech UDP (port 1700) on "
            "0.0.0.0 or disables MQTT broker authentication, allowing spoofed uplinks."
        ),
        remediation=(
            "Migrate from unauthenticated Semtech UDP to Basics Station (TLS + client "
            "certs) and require mTLS/credentials on LoRaWAN MQTT bridges."
        ),
        patterns=(
            _compile(r"\bgateway_?udp_?bind\s*[:=]\s*['\"]?0\.0\.0\.0:1700['\"]?"),
            _compile(r"\b(?:lorawan_?mqtt_?auth|packet_?forwarder_?auth)\s*[:=]\s*false\b"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-010",
        title="Open Private 5G/LTE SIM Auto-Provisioning or Wildcard PLMN Roaming",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "Private cellular core permits unknown IMSIs/SIMs to auto-register or "
            "accepts wildcard roaming PLMNs, allowing unauthorized devices onto the core."
        ),
        remediation=(
            "Disable automatic unknown-SIM provisioning and enforce explicit PLMN and "
            "subscriber allowlists in UDM/HSS."
        ),
        patterns=(
            _compile(r"\b(?:auto_provision_sim|allow_unknown_imsi)\s*[:=]\s*true\b"),
            _compile(r"\b(?:allowed_plmns|roaming_plmn_allowlist)\s*[:=]\s*\[?\s*['\"]?\*['\"]?\s*\]?"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-011",
        title="Exposed Telecom Core / Base-Station Web Admin or Debug Interface",
        severity="HIGH",
        cwe="CWE-489",
        mitre="T1200",
        description=(
            "Open5GS WebUI, ChirpStack console, or gNB/eNB debug interface disables "
            "authentication or TLS in production deployments."
        ),
        remediation=(
            "Enable TLS and strong MFA/RBAC on all core/LoRaWAN management UIs and "
            "disable gNB/eNB debug consoles in production."
        ),
        patterns=(
            _compile(r"\b(?:open5gs_?webui_?auth|chirpstack_?tls_?enabled)\s*[:=]\s*false\b"),
            _compile(r"\b(?:gnb_?debug_?interface|enb_?debug_?port)\s*[:=]\s*true\b"),
        ),
    ),
    TelecomRfRule(
        rule_id="TEL-012",
        title="Disabled Telecom Signaling, Roaming Firewall, or Join-Server Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Audit logging for PFCP/Diameter signaling, SEPP roaming firewall events, "
            "or LoRaWAN Join-Server requests is disabled."
        ),
        remediation=(
            "Enable structured security audit logging for all core signaling, roaming "
            "policy decisions, and LoRaWAN join/rekey events."
        ),
        patterns=(
            _compile(r"\b(?:signaling_?audit_?log|pfcp_?audit_?logging|lorawan_?join_?audit|sepp_?audit_?enabled)\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive telecom subscriber or gateway keys in evidence snippets."""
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


class Telecom5GLoRaWanRfAuditor:
    """Static Red Team auditor for 5G Core, LoRaWAN & private cellular/RF stacks."""

    def __init__(
        self,
        rules: Iterable[TelecomRfRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[TelecomRfRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        return path.suffix.lower() in SUPPORTED_EXTENSIONS

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[TelecomRfFinding]:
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
        findings: list[TelecomRfFinding] = []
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
                    finding = TelecomRfFinding(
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

    def audit_directory(self, target_dir: str | Path) -> TelecomRfAuditReport:
        """Recursively audit a directory and produce a scored TelecomRfAuditReport."""
        root = Path(target_dir)
        all_findings: list[TelecomRfFinding] = []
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
        return TelecomRfAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
