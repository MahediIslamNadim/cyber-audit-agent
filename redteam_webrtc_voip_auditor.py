"""RT-51: VoIP, WebRTC, SIP & TURN/STUN Signaling Security Auditor.

Pure-stdlib static security auditor for WebRTC apps, Coturn (TURN/STUN) relays,
Asterisk/FreeSWITCH/Kamailio SIP configs, and real-time media signaling code.
Designed for Docker-free Ubuntu VPS deployment.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 1_048_576  # 1 MB bounded read

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "venv",
        ".venv",
        "env",
        "dist",
        "build",
        "coverage",
    }
)

SCANNABLE_EXTENSIONS = frozenset(
    {
        ".conf",
        ".cfg",
        ".ini",
        ".xml",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".env",
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".sh",
        ".service",
    }
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

_REDACT_PATTERNS = (
    re.compile(
        r"""(["']?(?:static-auth-secret|turn_?secret|sip_?secret|sip_?password|credential|secret|password)["']?\s*[:=]\s*["']?)([^"'\s,;}\n\r]{4,})(["']?)""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""(\buser\s*=\s*[^:\s]+:)([^\s\n\r]+)""",
        re.IGNORECASE,
    ),
)


def _redact_snippet(line: str) -> str:
    """Mask TURN/SIP secrets and passwords in stored evidence snippets."""
    redacted = _REDACT_PATTERNS[0].sub(r"\1[REDACTED]\3", line)
    redacted = _REDACT_PATTERNS[1].sub(r"\1[REDACTED]", redacted)
    return redacted.strip()[:240]


@dataclass(frozen=True)
class AuditRule:
    """Definition of a VoIP / WebRTC / TURN static audit rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class VoipFinding:
    """Single finding produced by the VoIP & WebRTC auditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    snippet: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class VoipAuditReport:
    """Aggregated report for a VoIP, WebRTC, SIP & TURN/STUN audit."""

    target: str
    files_scanned: int
    findings: list[VoipFinding] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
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
            "auditor": "RT-51 VoIP, WebRTC, SIP & TURN/STUN Signaling Security Auditor",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "skipped_files": self.skipped_files,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# RT-51 VoIP, WebRTC, SIP & TURN/STUN Security Audit",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Breakdown:** Critical: {counts['critical']} | "
                f"High: {counts['high']} | Medium: {counts['medium']} | Low: {counts['low']}"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No VoIP, WebRTC, SIP, or TURN/STUN security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "## Findings",
                "",
                "| Rule | Severity | CWE | File:Line | Issue |",
                "|------|----------|-----|-----------|-------|",
            ]
        )
        for f in self.findings:
            lines.append(
                f"| `{f.rule_id}` | **{f.severity.upper()}** | {f.cwe} | "
                f"`{f.file_path}:{f.line_number}` | {f.title} |"
            )
        lines.append("")
        lines.append("## Remediation Summary")
        lines.append("")
        seen_rules: set[str] = set()
        for f in self.findings:
            if f.rule_id not in seen_rules:
                seen_rules.add(f.rule_id)
                lines.append(f"- **{f.rule_id} ({f.title}):** {f.remediation}")
        return "\n".join(lines)


RULES: tuple[AuditRule, ...] = (
    AuditRule(
        rule_id="VOIP-001",
        title="Hardcoded TURN/STUN Shared Secret or SIP Credentials",
        severity="critical",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "A static TURN auth secret, hardcoded Coturn user:password entry, or SIP trunk "
            "credential is embedded in configuration or client/server source code."
        ),
        remediation=(
            "Inject TURN/SIP secrets from environment variables or a secret manager and mint "
            "short-lived HMAC-SHA1 time-limited TURN credentials server-side."
        ),
        pattern=re.compile(
            r"""(?:^\s*static-auth-secret\s*=\s*(?!\$\{)[^\s#]{6,}"""
            r"""|^\s*user\s*=\s*[a-zA-Z0-9_.-]+:(?!\$\{)[^\s#]{4,}"""
            r"""|["']?(?:turn_?secret|sip_?secret|sip_?password)["']?\s*[:=]\s*["'](?!\$\{)[^"']{6,}["']"""
            r"""|["']?credential["']?\s*[:=]\s*["'](?!\$\{)[^"']{6,}["'][^\n]*(?:turn:|turns:|iceServers))""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="VOIP-002",
        title="Open TURN Relay or Loopback Peer SSRF Exposure",
        severity="critical",
        cwe="CWE-284",
        mitre_attack="T1190",
        description=(
            "TURN relay allows unauthenticated usage (no-auth) or permits relaying to loopback "
            "(allow-loopback-peers), enabling SSRF against internal VPS services and cloud metadata."
        ),
        remediation=(
            "Remove no-auth and allow-loopback-peers, enforce use-auth-secret / lt-cred-mech, "
            "and explicitly configure denied-peer-ip for 127.0.0.0/8, 169.254.169.254, and RFC1918 ranges."
        ),
        pattern=re.compile(
            r"""(?:^\s*no-auth\b|^\s*allow-loopback-peers\b|["']?(?:allow_?loopback_?peers|no_?auth)["']?\s*[:=]\s*true\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="VOIP-003",
        title="Unencrypted SIP/RTP Media or Disabled SRTP/DTLS",
        severity="critical",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "SIP signaling or RTP media encryption is explicitly disabled (encryption=no, "
            "media_encryption=no, srtp=false, or cleartext ws:// signaling), exposing audio/video to interception."
        ),
        remediation=(
            "Enforce SIPS/TLS for SIP signaling, DTLS-SRTP (media_encryption=dtls or sdes) for RTP "
            "media, and wss:// for all WebRTC signaling channels."
        ),
        pattern=re.compile(
            r"""(?:^\s*(?:media_)?encryption\s*=\s*(?:no|none|false)\b"""
            r"""|["']?(?:srtp|dtls_?enable|media_?encryption)["']?\s*[:=]\s*(?:false|["']?(?:no|none)["']?)"""
            r"""|["']ws://[^"'\s]*(?:signal|rtc|webrtc|sip|janus|livekit|socket)[^"'\s]*["'])""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="VOIP-004",
        title="Anonymous Guest SIP Access or Permissive Authentication",
        severity="high",
        cwe="CWE-287",
        mitre_attack="T1078",
        description=(
            "SIP server allows unauthenticated guest calls (allowguest=yes), disables auth rejection "
            "masking (alwaysauthreject=no), or bypasses INVITE authentication (insecure=port,invite)."
        ),
        remediation=(
            "Set allowguest=no and alwaysauthreject=yes, remove insecure=invite, and restrict "
            "SIP trunk peers by IP ACL and mutual TLS."
        ),
        pattern=re.compile(
            r"""(?:^\s*allowguest\s*=\s*yes\b"""
            r"""|^\s*alwaysauthreject\s*=\s*no\b"""
            r"""|^\s*insecure\s*=\s*[^\n]*\binvite\b"""
            r"""|["']?allow_?guest["']?\s*[:=]\s*true\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="VOIP-005",
        title="Cleartext TURN URI or Unprotected STUN/TURN Transport",
        severity="high",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "WebRTC ICE configuration uses cleartext turn: (non-TLS) or disables TLS/DTLS on "
            "the TURN server (no-tls / no-dtls), exposing relay signaling and credentials in transit."
        ),
        remediation=(
            "Use turns: over TLS (port 5349 or 443) for TURN relays and remove no-tls / no-dtls "
            "directives from Coturn configuration."
        ),
        pattern=re.compile(
            r"""(?:^\s*no-(?:tls|dtls)\b|["']turn:(?://)?[^"'\s]+["'])""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="VOIP-006",
        title="Disabled TLS Certificate Verification in SIP/WebRTC Signaling",
        severity="medium",
        cwe="CWE-295",
        mitre_attack="T1557",
        description=(
            "SIP or WebRTC signaling client disables TLS certificate validation "
            "(tlsdontverifyserver=yes, verify_server=no, or rejectUnauthorized: false), enabling MITM attacks."
        ),
        remediation=(
            "Enable strict TLS server certificate verification (tlsdontverifyserver=no, "
            "verify_server=yes, rejectUnauthorized: true) with trusted CA bundles."
        ),
        pattern=re.compile(
            r"""(?:^\s*tlsdontverifyserver\s*=\s*yes\b"""
            r"""|^\s*verify_server\s*=\s*no\b"""
            r"""|["']?rejectUnauthorized["']?\s*[:=]\s*false\b)""",
            re.IGNORECASE,
        ),
    ),
)


class WebRTCVoipAuditor:
    """Static security auditor for VoIP, WebRTC, SIP, and TURN/STUN deployments."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        name = path.name.lower()
        if name in {".env", ".env.local", ".env.production", "turnserver.conf"}:
            return True
        if name.startswith(".env."):
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def scan_text(self, text: str, file_path: str = "<memory>") -> list[VoipFinding]:
        """Scan in-memory config or source text against all VoIP/WebRTC rules."""
        findings: list[VoipFinding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";", "//", "/*", "*")):
                continue
            for rule in RULES:
                if rule.pattern.search(line):
                    findings.append(
                        VoipFinding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            cwe=rule.cwe,
                            mitre_attack=rule.mitre_attack,
                            file_path=file_path,
                            line_number=line_number,
                            snippet=_redact_snippet(line),
                            description=rule.description,
                            remediation=rule.remediation,
                        )
                    )
        return findings

    def scan_file(self, file_path: str | Path) -> tuple[list[VoipFinding], bool]:
        """Scan a single file safely within the byte limit. Returns (findings, skipped)."""
        path = Path(file_path)
        try:
            if path.stat().st_size > self.max_file_bytes:
                return [], True
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return [], True
        return self.scan_text(content, str(path)), False

    def scan_directory(self, directory: str | Path) -> VoipAuditReport:
        """Recursively scan a project or configuration directory."""
        root = Path(directory)
        report = VoipAuditReport(target=str(root), files_scanned=0)

        if root.is_file():
            findings, skipped = self.scan_file(root)
            if skipped:
                report.skipped_files.append(str(root))
            else:
                report.files_scanned = 1
                report.findings.extend(findings)
            return report

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if not self._is_scannable(fpath):
                    continue
                findings, skipped = self.scan_file(fpath)
                if skipped:
                    report.skipped_files.append(str(fpath))
                else:
                    report.files_scanned += 1
                    report.findings.extend(findings)
        return report


def run_webrtc_voip_audit(target: str | Path) -> VoipAuditReport:
    """Convenience entrypoint to run the RT-51 VoIP & WebRTC audit."""
    auditor = WebRTCVoipAuditor()
    return auditor.scan_directory(target)
