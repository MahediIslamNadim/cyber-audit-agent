"""RT-85: VoIP, WebRTC, SIP & Real-Time Media Signaling Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for real-time communications
infrastructure (Asterisk, FreeSWITCH, Kamailio, OpenSIPS, coturn TURN/STUN,
LiveKit, Jitsi, Twilio, Agora, WebRTC signaling servers).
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
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".java",
        ".kt",
        ".rs",
        ".rb",
        ".php",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".xml",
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
    r"(?i)(\b(?:sip_?password|turn_?static_?secret|static-auth-secret|"
    r"livekit_?api_?secret|agora_?app_?certificate|twilio_?auth_?token|"
    r"secret)\s*[:=]\s*)(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class VoIPRule:
    """Declarative rule definition for VoIP, WebRTC & SIP security auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class VoIPFinding:
    """Single deduplicated VoIP/WebRTC/SIP security finding."""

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
class VoIPAuditReport:
    """Aggregated report returned by VoIPWebRTCSIPAuditor."""

    target: str
    files_scanned: int
    findings: list[VoIPFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "VoIPWebRTCSIPAuditor",
            "rule_pack": "RT-85",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": dict(self.severity_counts),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# VoIP, WebRTC & SIP Real-Time Media Security Audit Report",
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
            lines.append("No VoIP, WebRTC, or SIP signaling security issues detected.")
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
                            "name": "cyber-audit-agent/VoIPWebRTCSIPAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


DEFAULT_RULES: tuple[VoIPRule, ...] = (
    VoIPRule(
        rule_id="VOIP-001",
        title="Unencrypted SIP Signaling Transport (UDP/TCP 5060)",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "Running SIP signaling over cleartext UDP/TCP exposes Digest authentication "
            "challenges, caller/callee metadata, and SDP encryption keys to eavesdropping."
        ),
        remediation="Enforce SIPS over TLS 1.3 (port 5061) with mutual certificate authentication.",
        pattern=re.compile(
            r"(?i)(?:\btransport\s*[:=]\s*['\"]?(?:udp|tcp)['\"]?\b|"
            r"\ballow_?unencrypted_?sip\s*[:=]\s*true\b|"
            r"\bsip://(?!localhost\b|127\.0\.0\.1\b)[^\s'\"]+:5060\b)"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-002",
        title="Unencrypted RTP Media Stream (SRTP / DTLS Disabled)",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "Disabling SRTP or DTLS-SRTP media encryption allows passive network capture "
            "and direct audio/video reconstruction of live calls."
        ),
        remediation="Mandate SRTP (AES-256-GCM) or DTLS-SRTP for all voice and video streams.",
        pattern=re.compile(
            r"(?i)(?:\bmedia_?encryption\s*[:=]\s*['\"]?(?:no|none|false)['\"]?\b|"
            r"\bsrtp_?enabled\s*[:=]\s*false\b|"
            r"\bdtls_?enable\s*[:=]\s*(?:no|false)\b|"
            r"\brtp_?encryption\s*[:=]\s*(?:no|false)\b)"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-003",
        title="Open / Unauthenticated TURN Media Relay",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1090",
        description=(
            "Running a TURN relay (coturn) without authentication (`no-auth` or anonymous "
            "relay enabled) turns the server into an open proxy for SSRF and traffic amplification."
        ),
        remediation="Enable time-limited HMAC TURN REST credentials (`use-auth-secret`) and disable `no-auth`.",
        pattern=re.compile(
            r"(?i)(?:^\s*no-auth\s*$|"
            r"\ballow_?anonymous_?turn\s*[:=]\s*true\b|"
            r"\bturn_?auth_?enabled\s*[:=]\s*false\b)"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-004",
        title="TURN Relay Permitting Loopback or Private-Network Peer Pivoting",
        severity="CRITICAL",
        cwe="CWE-918",
        mitre_attack="T1090.001",
        description=(
            "Allowing TURN allocations to relay traffic to loopback (127.0.0.0/8) or "
            "private RFC1918/metadata peers lets external callers pivot into internal services."
        ),
        remediation="Enable `no-loopback-peers`, `no-multicast-peers`, and explicit `denied-peer-ip` rules for RFC1918 and 169.254.169.254.",
        pattern=re.compile(
            r"(?i)(?:\ballow-loopback-peers\b|"
            r"\ballow_?private_?relay\s*[:=]\s*true\b|"
            r"\bturn_?allow_?rfc1918\s*[:=]\s*true\b)"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-005",
        title="Hardcoded SIP Trunk, TURN Static Secret, or Real-Time Media API Key",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "Hardcoded SIP trunk passwords, coturn `static-auth-secret`, or LiveKit/Twilio/Agora "
            "API secrets allow unauthorized call origination, toll fraud, and room hijacking."
        ),
        remediation="Inject VoIP/WebRTC secrets via environment variables or a secret manager and rotate immediately.",
        pattern=re.compile(
            r"(?i)\b(?:SIP_PASSWORD|TURN_STATIC_SECRET|static-auth-secret|"
            r"LIVEKIT_API_SECRET|AGORA_APP_CERTIFICATE|TWILIO_AUTH_TOKEN)\s*[:=]\s*['\"]?[A-Za-z0-9_.:/-]{10,}['\"]?"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-006",
        title="Anonymous SIP Guest Calling or User Enumeration Enabled",
        severity="HIGH",
        cwe="CWE-287",
        mitre_attack="T1110",
        description=(
            "Enabling `allowguest=yes` or `alwaysauthreject=no` in Asterisk/SIP servers "
            "allows unauthenticated call injection and extension enumeration."
        ),
        remediation="Set `allowguest=no`, `alwaysauthreject=yes`, and enforce strict IP/TLS ACLs.",
        pattern=re.compile(
            r"(?i)(?:\ballowguest\s*[:=]\s*(?:yes|true)\b|"
            r"\balwaysauthreject\s*[:=]\s*(?:no|false)\b|"
            r"\bauth_?calls\s*[:=]\s*false\b)"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-007",
        title="Unrestricted International Dialplan / Toll-Fraud Exposure",
        severity="HIGH",
        cwe="CWE-285",
        mitre_attack="T1496",
        description=(
            "Permitting unrestricted international or premium-rate outbound calling in "
            "default SIP contexts exposes VoIP trunks to automated toll fraud."
        ),
        remediation="Disable international/premium routes by default and enforce per-trunk spend caps and allowlists.",
        pattern=re.compile(
            r"(?i)(?:\ballow_?international_?calls\s*[:=]\s*true\b|"
            r"\bexten\s*=>\s*_(?:011|00)\.,1,Dial\b|"
            r"\btoll_?fraud_?guard\s*[:=]\s*false\b)"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-008",
        title="Disabled WebRTC DTLS Fingerprint Verification or Host IP Leakage",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        description=(
            "Disabling DTLS certificate fingerprint verification or exposing raw local "
            "host ICE candidates undermines WebRTC transport security and internal IP privacy."
        ),
        remediation="Enforce DTLS-SRTP fingerprint verification and use mDNS/relay ICE candidate policies.",
        pattern=re.compile(
            r"(?i)(?:\bdisable_?dtls_?verify\s*[:=]\s*true\b|"
            r"\bverify_?ice_?fingerprint\s*[:=]\s*false\b|"
            r"\bexpose_?host_?candidates\s*[:=]\s*true\b)"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-009",
        title="Unauthenticated WebRTC Room Join or Signaling Access",
        severity="HIGH",
        cwe="CWE-306",
        mitre_attack="T1078",
        description=(
            "Allowing anonymous room joins without signed JWT room tokens lets unauthorized "
            "participants eavesdrop on private calls or inject media streams."
        ),
        remediation="Require short-lived, room-scoped signed JWT tokens for every WebRTC signaling connection.",
        pattern=re.compile(
            r"(?i)(?:\brequire_?room_?token\s*[:=]\s*false\b|"
            r"\ballow_?anonymous_?join\s*[:=]\s*true\b|"
            r"\bjitsi_?auth_?enabled\s*[:=]\s*false\b)"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-010",
        title="Unencrypted or Publicly Accessible Call Recordings / Voicemail",
        severity="HIGH",
        cwe="CWE-311",
        mitre_attack="T1530",
        description=(
            "Storing call recordings or voicemails unencrypted or behind public URLs "
            "exposes sensitive customer conversations and payment/PII disclosures."
        ),
        remediation="Encrypt all recordings at rest with KMS and serve them strictly via short-lived signed URLs.",
        pattern=re.compile(
            r"(?i)(?:\brecording_?public\s*[:=]\s*true\b|"
            r"\bencrypt_?recordings\s*[:=]\s*false\b|"
            r"\bvoicemail_?encryption\s*[:=]\s*false\b)"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-011",
        title="Disabled SIP Flood / Brute-Force Rate Limiting",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre_attack="T1498",
        description=(
            "Disabling SIP pike flood protection or brute-force rate limiting leaves "
            "signaling proxies vulnerable to INVITE/REGISTER floods and credential stuffing."
        ),
        remediation="Enable Kamailio/OpenSIPS pike rate limiting and automated IP blocking.",
        pattern=re.compile(
            r"(?i)(?:\bsip_?rate_?limit\s*[:=]\s*false\b|"
            r"\bpike_?enabled\s*[:=]\s*false\b|"
            r"\bfail2ban_?sip\s*[:=]\s*false\b)"
        ),
    ),
    VoIPRule(
        rule_id="VOIP-012",
        title="Disabled SIP/WebRTC Call Detail Record (CDR) & Signaling Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.008",
        description=(
            "Turning off CDR or SIP signaling audit logging prevents detection of toll "
            "fraud, unauthorized trunk usage, and call-hijacking incidents."
        ),
        remediation="Enable immutable CDR and signaling event logging with SIEM anomaly alerts.",
        pattern=re.compile(
            r"(?i)(?:\bcdr_?enabled\s*[:=]\s*false\b|"
            r"\bsip_?audit_?log\s*[:=]\s*false\b|"
            r"\bcall_?logging\s*[:=]\s*false\b)"
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    redacted = line.strip()
    redacted = _CRED_REDACT_RE.sub(r"\1'[REDACTED]'", redacted)
    if len(redacted) > 160:
        return redacted[:157] + "..."
    return redacted


def _is_comment_line(line: str, ext: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".rs", ".php"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    if ext in {".py", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".rb", ".env"}:
        return stripped.startswith("#") or stripped.startswith(";") or stripped.startswith("//")
    return False


def _score_and_grade(findings: Iterable[VoIPFinding]) -> tuple[int, str, dict[str, int]]:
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


class VoIPWebRTCSIPAuditor:
    """Static Red Team auditor for VoIP, WebRTC, SIP & TURN signaling infrastructure."""

    def __init__(self, rules: Iterable[VoIPRule] = DEFAULT_RULES) -> None:
        self.rules: tuple[VoIPRule, ...] = tuple(rules)

    def audit_file(self, file_path: str | Path, root: Path | None = None) -> list[VoIPFinding]:
        path = Path(file_path)
        if not path.is_file():
            return []
        ext = path.suffix.lower()
        rel_path = str(path.relative_to(root)) if root else path.name
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        findings: list[VoIPFinding] = []
        seen_fingerprints: set[str] = set()
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            if _is_comment_line(raw_line, ext):
                continue
            for rule in self.rules:
                if rule.pattern.search(raw_line):
                    finding = VoIPFinding(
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

    def audit_path(self, target: str | Path) -> VoIPAuditReport:
        target_path = Path(target)
        findings: list[VoIPFinding] = []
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
        return VoIPAuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=findings,
            risk_score=score,
            grade=grade,
            severity_counts=counts,
        )
