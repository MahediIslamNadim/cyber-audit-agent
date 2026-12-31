"""RT-52: Secrets Vault, KMS & Internal PKI/CA Security Auditor.

Pure-stdlib static security auditor for HashiCorp Vault HCL/env/service configs,
AWS/GCP/Azure KMS IaC definitions, and OpenSSL/CFSSL/Smallstep internal PKI/CA
configurations. Designed for Docker-free Ubuntu VPS deployment.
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
        ".hcl",
        ".tf",
        ".tfvars",
        ".conf",
        ".cnf",
        ".cfg",
        ".ini",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".env",
        ".sh",
        ".bash",
        ".service",
        ".py",
        ".js",
        ".ts",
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
        r"""(["']?(?:vault_?token|root_?token|unseal_?key|recovery_?key|kms_?key_?material)["']?\s*[:=]\s*["']?)([^"'\s,;}\n\r]{4,})(["']?)""",
        re.IGNORECASE,
    ),
    re.compile(r"\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{12,}\b"),
)


def _redact_snippet(line: str) -> str:
    """Mask Vault tokens and unseal/recovery keys in evidence snippets."""
    redacted = _REDACT_PATTERNS[0].sub(r"\1[REDACTED]\3", line)
    redacted = _REDACT_PATTERNS[1].sub("[REDACTED]", redacted)
    return redacted.strip()[:240]


@dataclass(frozen=True)
class AuditRule:
    """Definition of a Vault / KMS / PKI static audit rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class VaultPkiFinding:
    """Single finding produced by the Vault, KMS & PKI auditor."""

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
class VaultPkiAuditReport:
    """Aggregated report for a Vault, KMS & Internal PKI/CA audit."""

    target: str
    files_scanned: int
    findings: list[VaultPkiFinding] = field(default_factory=list)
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
            "auditor": "RT-52 Secrets Vault, KMS & Internal PKI/CA Security Auditor",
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
            "# RT-52 Secrets Vault, KMS & Internal PKI/CA Security Audit",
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
            lines.append("No Vault, KMS, or internal PKI/CA security issues detected.")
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
        rule_id="PKI-001",
        title="Hardcoded Vault Root Token or Unseal/Recovery Key Share",
        severity="critical",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "A HashiCorp Vault token (VAULT_TOKEN / hvs.*) or unseal/recovery key share is "
            "hardcoded in source or configuration files, risking complete secret store compromise."
        ),
        remediation=(
            "Revoke exposed Vault tokens immediately, rekey unseal shares, and authenticate "
            "workloads via short-lived AppRole, OIDC, or Kubernetes/systemd identity tokens."
        ),
        pattern=re.compile(
            r"""(?:["']?(?:vault_?token|root_?token|unseal_?key|recovery_?key)["']?\s*[:=]\s*["']?(?!\$\{)(?:hvs\.|hvb\.|hvr\.|s\.)?[A-Za-z0-9_/+=-]{10,}["']?"""
            r"""|\b(?:hvs|hvb|hvr)\.[A-Za-z0-9_-]{16,}\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="PKI-002",
        title="Vault Dev-Mode Server or Overly Permissive Sudo/Wildcard Policy",
        severity="critical",
        cwe="CWE-284",
        mitre_attack="T1078",
        description=(
            "Vault server runs in insecure -dev mode (unsealed in-memory with root token) or "
            "an ACL policy grants sudo/root capabilities."
        ),
        remediation=(
            "Never run vault server -dev in production; use Raft/integrated storage with auto-unseal "
            "and enforce least-privilege path-scoped ACL policies without sudo."
        ),
        pattern=re.compile(
            r"""(?:\bvault\s+server\s+[^\n]*-dev\b"""
            r"""|\bcapabilities\s*=\s*\[[^\]]*["'](?:sudo|root)["'][^\]]*\])""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="PKI-003",
        title="Vault TLS Disabled or Cleartext Vault Endpoint / Skip Verify",
        severity="critical",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "Vault listener disables TLS (tls_disable = 1/true), client skips TLS verification "
            "(VAULT_SKIP_VERIFY=true), or VAULT_ADDR points to a non-localhost cleartext http:// URL."
        ),
        remediation=(
            "Enable TLS on all Vault TCP listeners (tls_disable = 0 with valid cert/key), "
            "use https:// for VAULT_ADDR, and unset VAULT_SKIP_VERIFY."
        ),
        pattern=re.compile(
            r"""(?:["']?tls_disable["']?\s*[:=]\s*(?:1|true|"1"|"true")"""
            r"""|\bVAULT_SKIP_VERIFY\s*=\s*["']?(?:1|true|yes)["']?"""
            r"""|\bVAULT_ADDR\s*=\s*["']?http://(?!127\.0\.0\.1|localhost)[^\s"']+)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="PKI-004",
        title="Overly Permissive Internal PKI/CA Role or Excessive Cert Lifetime",
        severity="high",
        cwe="CWE-295",
        mitre_attack="T1553.004",
        description=(
            "Internal PKI/CA role allows issuing certificates for any domain (allow_any_name=true, "
            "enforce_hostnames=false, allow_glob_domains=true) or configures multi-year leaf lifetimes."
        ),
        remediation=(
            "Restrict PKI roles to explicit allowed_domains with allow_any_name=false, "
            "enforce_hostnames=true, and short leaf certificate TTLs (<= 720h / 30 days)."
        ),
        pattern=re.compile(
            r"""(?:["']?allow_any_name["']?\s*[:=]\s*true\b"""
            r"""|["']?enforce_hostnames["']?\s*[:=]\s*false\b"""
            r"""|["']?allow_glob_domains["']?\s*[:=]\s*true\b"""
            r"""|\bdefault_days\s*=\s*(?:[4-9]\d{2}|[1-9]\d{3,})\b)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="PKI-005",
        title="Disabled KMS Automatic Key Rotation or Wildcard KMS Policy",
        severity="high",
        cwe="CWE-320",
        mitre_attack="T1552",
        description=(
            "Cloud KMS key disables automatic cryptographic rotation (enable_key_rotation = false) "
            "or grants wildcard kms:* permissions."
        ),
        remediation=(
            "Enable annual automatic KMS key rotation (enable_key_rotation = true) and scope "
            "KMS key policies to specific IAM principals and minimal actions."
        ),
        pattern=re.compile(
            r"""(?:["']?enable_key_rotation["']?\s*[:=]\s*false\b"""
            r"""|["']kms:\*["'])""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="PKI-006",
        title="Weak CA/CSR Key Size or Legacy Hash Algorithm (SHA-1/MD5)",
        severity="medium",
        cwe="CWE-327",
        mitre_attack="T1600",
        description=(
            "PKI/OpenSSL/CFSSL configuration uses weak RSA key sizes (<= 1024 bits) or deprecated "
            "signature digests (md5 / sha1)."
        ),
        remediation=(
            "Use at least RSA 2048/4096 bits or ECDSA P-256/P-384 (Ed25519) with SHA-256 or "
            "SHA-384 signatures."
        ),
        pattern=re.compile(
            r"""(?:["']?(?:default_bits|key_bits|size)["']?\s*[:=]\s*(?:512|768|1024)\b"""
            r"""|["']?default_md["']?\s*[:=]\s*["']?(?:md5|sha1)["']?)""",
            re.IGNORECASE,
        ),
    ),
)


class VaultPkiAuditor:
    """Static security auditor for Secrets Vault, Cloud KMS, and Internal PKI/CA."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        name = path.name.lower()
        if name in {".env", ".env.local", ".env.production", "openssl.cnf"}:
            return True
        if name.startswith(".env."):
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def scan_text(self, text: str, file_path: str = "<memory>") -> list[VaultPkiFinding]:
        """Scan in-memory configuration or code text against all Vault/KMS/PKI rules."""
        findings: list[VaultPkiFinding] = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue
            for rule in RULES:
                if rule.pattern.search(line):
                    findings.append(
                        VaultPkiFinding(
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

    def scan_file(self, file_path: str | Path) -> tuple[list[VaultPkiFinding], bool]:
        """Scan a single file safely within the byte limit. Returns (findings, skipped)."""
        path = Path(file_path)
        try:
            if path.stat().st_size > self.max_file_bytes:
                return [], True
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return [], True
        return self.scan_text(content, str(path)), False

    def scan_directory(self, directory: str | Path) -> VaultPkiAuditReport:
        """Recursively scan a repository or configuration directory."""
        root = Path(directory)
        report = VaultPkiAuditReport(target=str(root), files_scanned=0)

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


def run_vault_pki_audit(target: str | Path) -> VaultPkiAuditReport:
    """Convenience entrypoint to run the RT-52 Vault, KMS & PKI audit."""
    auditor = VaultPkiAuditor()
    return auditor.scan_directory(target)
