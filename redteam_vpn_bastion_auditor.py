"""RT-53: VPN, WireGuard, OpenVPN & IPsec Remote Access Security Auditor.

Pure-stdlib static security auditor for WireGuard, OpenVPN, IPsec/StrongSwan,
and Tailscale/Headscale ACL remote-access configurations. Designed for
Docker-free Ubuntu VPS deployment.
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
        ".ovpn",
        ".secrets",
        ".cfg",
        ".ini",
        ".yaml",
        ".yml",
        ".json",
        ".hujson",
        ".toml",
        ".env",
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
        r"""(\b(?:PrivateKey|PresharedKey|secret)\s*[:=]\s*["']?)([A-Za-z0-9+/=_-]{16,})(["']?)""",
        re.IGNORECASE,
    ),
    re.compile(
        r"""(\bPSK\s+["']?)([^"'\s\n\r]{4,})(["']?)""",
        re.IGNORECASE,
    ),
)


def _redact_snippet(line: str) -> str:
    """Mask WireGuard private keys, preshared keys, and IPsec PSKs in snippets."""
    redacted = _REDACT_PATTERNS[0].sub(r"\1[REDACTED]\3", line)
    redacted = _REDACT_PATTERNS[1].sub(r"\1[REDACTED]\3", redacted)
    return redacted.strip()[:240]


@dataclass(frozen=True)
class AuditRule:
    """Definition of a VPN / Remote Access static audit rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class VpnFinding:
    """Single finding produced by the VPN & Remote Access auditor."""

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
class VpnAuditReport:
    """Aggregated report for a VPN, WireGuard, OpenVPN & IPsec audit."""

    target: str
    files_scanned: int
    findings: list[VpnFinding] = field(default_factory=list)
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
            "auditor": "RT-53 VPN, WireGuard, OpenVPN & IPsec Remote Access Security Auditor",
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
            "# RT-53 VPN, WireGuard, OpenVPN & IPsec Security Audit",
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
            lines.append("No VPN, WireGuard, OpenVPN, or IPsec security issues detected.")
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
        rule_id="VPN-001",
        title="Hardcoded WireGuard PrivateKey/PresharedKey or IPsec PSK",
        severity="critical",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "A WireGuard PrivateKey/PresharedKey or IPsec PSK is committed in plaintext "
            "configuration files, enabling tunnel impersonation or traffic decryption."
        ),
        remediation=(
            "Keep PrivateKey and PSK files out of Git with 0600 permissions, use PostUp "
            "secret injection or wg set, and rotate exposed keys immediately."
        ),
        pattern=re.compile(
            r"""(?:^\s*(?:PrivateKey|PresharedKey)\s*=\s*(?!\$\{)[A-Za-z0-9+/]{32,}={0,2}\s*$"""
            r"""|:\s*PSK\s+["']?(?!\$\{)[^"'\s]{6,}["']?)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="VPN-002",
        title="Unauthenticated OpenVPN Client or Wildcard Mesh VPN ACL",
        severity="critical",
        cwe="CWE-284",
        mitre_attack="T1133",
        description=(
            "OpenVPN disables client certificate verification (client-cert-not-required / "
            "verify-client-cert none) or a Tailscale/Headscale ACL grants wildcard *:* access."
        ),
        remediation=(
            "Require mutual TLS client certificates in OpenVPN and scope Tailscale/Headscale "
            "ACLs to explicit user groups, tags, and service ports."
        ),
        pattern=re.compile(
            r"""(?:^\s*client-cert-not-required\b"""
            r"""|^\s*verify-client-cert\s+none\b"""
            r"""|["']dst["']\s*:\s*\[\s*["']\*:\*["']\s*\])""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="VPN-003",
        title="Legacy or Weak VPN Cipher, Digest, or IKEv1 Aggressive Mode",
        severity="critical",
        cwe="CWE-327",
        mitre_attack="T1600",
        description=(
            "VPN configuration uses broken/deprecated cryptography (BF-CBC, 3DES, DES, RC4, "
            "cipher none, auth MD5/SHA1/none, IKEv1, aggressive=yes, or modp1024)."
        ),
        remediation=(
            "Enforce AEAD ciphers (AES-256-GCM or CHACHA20-POLY1305), SHA-256/SHA-512 HMAC, "
            "and IKEv2 with modern DH groups (curve25519 / modp2048+)."
        ),
        pattern=re.compile(
            r"""(?:^\s*cipher\s+(?:BF-CBC|DES-CBC|DES-EDE3-CBC|RC2-CBC|AES-128-ECB|none)\b"""
            r"""|^\s*auth\s+(?:MD5|SHA1|none)\b"""
            r"""|^\s*keyexchange\s*=\s*ikev1\b"""
            r"""|^\s*aggressive\s*=\s*yes\b"""
            r"""|\b(?:3des|modp1024|modp768)\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="VPN-004",
        title="Deprecated VPN TLS Version or Disabled Certificate Check",
        severity="high",
        cwe="CWE-295",
        mitre_attack="T1557",
        description=(
            "VPN tunnel allows deprecated TLS 1.0/1.1 (tls-version-min 1.0/1.1) or disables "
            "TLS certificate validation."
        ),
        remediation=(
            "Set tls-version-min 1.2 (or 1.3), enable tls-crypt/tls-auth, and enforce "
            "strict remote-cert-tls verification."
        ),
        pattern=re.compile(
            r"""(?:^\s*tls-version-min\s+1\.[01]\b"""
            r"""|\b(?:no-verify-cert|insecure-skip-verify)\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="VPN-005",
        title="OpenVPN Client-to-Client Lateral Movement or Shared Certificate (duplicate-cn)",
        severity="high",
        cwe="CWE-284",
        mitre_attack="T1021",
        description=(
            "OpenVPN enables client-to-client direct routing (bypassing host firewall controls) "
            "or duplicate-cn (sharing one certificate across multiple endpoints, breaking revocation)."
        ),
        remediation=(
            "Remove client-to-client and duplicate-cn; issue unique per-device certificates and "
            "filter inter-client traffic via iptables/nftables."
        ),
        pattern=re.compile(
            r"""(?:^\s*client-to-client\b|^\s*duplicate-cn\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="VPN-006",
        title="OpenVPN VORACLE Compression Enabled or Unsafe script-security 3",
        severity="medium",
        cwe="CWE-310",
        mitre_attack="T1040",
        description=(
            "OpenVPN enables LZO/LZ4 tunnel compression (vulnerable to VORACLE side-channel "
            "attacks) or script-security 3 (exposing credentials via environment variables to external scripts)."
        ),
        remediation=(
            "Disable compression (remove comp-lzo / compress lz4 or use allow-compression no) "
            "and restrict script-security to <= 2."
        ),
        pattern=re.compile(
            r"""(?:^\s*comp-lzo(?:\s+yes)?\s*$"""
            r"""|^\s*compress\s+(?:lzo|lz4(?:-v2)?)\b"""
            r"""|^\s*script-security\s+3\b)""",
            re.IGNORECASE,
        ),
    ),
)


class VpnBastionAuditor:
    """Static security auditor for WireGuard, OpenVPN, IPsec, and Mesh VPN configs."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        name = path.name.lower()
        if name in {"ipsec.conf", "ipsec.secrets", "swanctl.conf", "acl.hujson", "policy.hujson"}:
            return True
        if name.startswith("wg") and path.suffix.lower() == ".conf":
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def scan_text(self, text: str, file_path: str = "<memory>") -> list[VpnFinding]:
        """Scan in-memory VPN configuration text against all rules."""
        findings: list[VpnFinding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", ";", "//", "/*", "*")):
                continue
            for rule in RULES:
                if rule.pattern.search(line):
                    findings.append(
                        VpnFinding(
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

    def scan_file(self, file_path: str | Path) -> tuple[list[VpnFinding], bool]:
        """Scan a single file safely within the byte limit. Returns (findings, skipped)."""
        path = Path(file_path)
        try:
            if path.stat().st_size > self.max_file_bytes:
                return [], True
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return [], True
        return self.scan_text(content, str(path)), False

    def scan_directory(self, directory: str | Path) -> VpnAuditReport:
        """Recursively scan a project or VPN configuration directory."""
        root = Path(directory)
        report = VpnAuditReport(target=str(root), files_scanned=0)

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


def run_vpn_bastion_audit(target: str | Path) -> VpnAuditReport:
    """Convenience entrypoint to run the RT-53 VPN & Remote Access audit."""
    auditor = VpnBastionAuditor()
    return auditor.scan_directory(target)
