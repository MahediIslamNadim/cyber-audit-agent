"""RT-99: Hardware Root-of-Trust, TPM 2.0, UEFI Secure Boot, Confidential Computing (SGX/TDX/SEV) & Attestation Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for UEFI Secure Boot, GRUB2
lockdown, TPM 2.0 PCR sealing, LUKS encryption, Intel SGX/TDX, AMD SEV-SNP,
AWS Nitro Enclaves, and remote attestation / Key Broker Service (KBS) configs.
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
        "grub",
        "grub.cfg",
        "crypttab",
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
    r"(?i)(\b(?:tpm_?owner_?password|luks_?passphrase|enclave_?signing_?key|"
    r"attestation_?api_?key|vcek_?private_?key)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class ConfidentialComputeRule:
    """Declarative rule definition for TPM, Secure Boot & Confidential Computing auditing."""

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
class ConfidentialComputeFinding:
    """Single deduplicated security finding emitted by ConfidentialComputeTpmBootAuditor."""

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
class ConfidentialComputeAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[ConfidentialComputeFinding] = field(default_factory=list)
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
            "# Hardware Root-of-Trust, TPM 2.0, UEFI Secure Boot & Confidential Computing Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No TPM, Secure Boot, or Confidential Computing security issues detected.")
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
                            "name": "cyber-audit-agent/ConfidentialComputeTpmBootAuditor",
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


DEFAULT_RULES: tuple[ConfidentialComputeRule, ...] = (
    ConfidentialComputeRule(
        rule_id="TEE-001",
        title="UEFI Secure Boot Disabled or Unsigned Kernel Module Boot Permitted",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1542",
        description=(
            "Host or shielded VM configuration disables UEFI Secure Boot or kernel "
            "module signature enforcement, exposing the boot chain to bootkits."
        ),
        remediation=(
            "Enable UEFI Secure Boot (enable_secure_boot = true) and enforce signed "
            "kernel images and modules (module.sig_enforce=1)."
        ),
        patterns=(
            _compile(r"\b(?:enable_secure_boot|secure_boot|uefi_secure_boot)\s*[:=]\s*false\b"),
            _compile(r"\bmodule\.sig_enforce\s*=\s*0\b"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-002",
        title="Unauthenticated GRUB2 Bootloader or Kernel Lockdown Disabled",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre="T1542",
        description=(
            "Bootloader disables GRUB2 password/signature checks or sets Linux "
            "lockdown=none, allowing physical/console attackers to tamper with kernel args."
        ),
        remediation=(
            "Protect GRUB2 with a PBKDF2 password, enable check_signatures=enforce, "
            "and boot with lockdown=integrity or lockdown=confidentiality."
        ),
        patterns=(
            _compile(r"\bgrub_?password_?enabled\s*[:=]\s*false\b"),
            _compile(r"\blockdown\s*=\s*none\b"),
            _compile(r"\bcheck_signatures\s*=\s*no\b"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-003",
        title="Disabled Remote Attestation or Unverified TEE Quote (SGX / TDX / SEV / Nitro)",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1556",
        description=(
            "Confidential workload skips cryptographic TEE quote verification or "
            "allows unattested enclaves to retrieve secrets from the Key Broker Service."
        ),
        remediation=(
            "Require full cryptographic quote, certificate chain, and TCB-level "
            "verification before releasing any secret to an enclave or CVM."
        ),
        patterns=(
            _compile(r"\b(?:verify_attestation_quote|nitro_attestation_verify)\s*[:=]\s*false\b"),
            _compile(r"\b(?:skip_tee_attestation|allow_unattested_enclave)\s*[:=]\s*true\b"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-004",
        title="Production Enclave or Confidential VM Running in Debug Mode",
        severity="CRITICAL",
        cwe="CWE-489",
        mitre="T1005",
        description=(
            "SGX/TDX/SEV-SNP or AWS Nitro Enclave runs with debug mode enabled, "
            "allowing the untrusted host hypervisor to dump encrypted enclave memory."
        ),
        remediation=(
            "Disable debug flags in production enclave manifests and reject any "
            "attestation quote with the debug attribute set."
        ),
        patterns=(
            _compile(r"\b(?:enclave_debug_mode|sev_snp_debug|tdx_debug|sgx_debug_flag)\s*[:=]\s*true\b"),
            _compile(r"\bnitro-cli\s+run-enclave[^\n]*--debug-mode\b"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-005",
        title="Weak SHA-1 TPM PCR Bank or Missing PCR Binding for Secret Unsealing",
        severity="HIGH",
        cwe="CWE-327",
        mitre="T1556",
        description=(
            "TPM 2.0 sealing uses deprecated SHA-1 PCR banks or unseals disk/secret "
            "keys without binding to boot-state PCRs (PCR 0/2/4/7)."
        ),
        remediation=(
            "Use SHA-256 (or SHA-384) TPM 2.0 PCR banks and bind LUKS/sealed keys "
            "strictly to verified Secure Boot and firmware PCR measurements."
        ),
        patterns=(
            _compile(r"\b(?:tpm_pcr_bank|pcr_hash_algo)\s*[:=]\s*['\"]?sha-?1['\"]?"),
            _compile(r"\btpm_pcr_binding\s*[:=]\s*false\b"),
            _compile(r"\bunseal_without_pcr\s*[:=]\s*true\b"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-006",
        title="Hardcoded TPM Owner Password, LUKS Passphrase, or Enclave Signing Key",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext TPM owner/endorsement password, LUKS disk passphrase, or "
            "enclave signing/VCEK private key is hardcoded in source or IaC files."
        ),
        remediation=(
            "Store TPM/LUKS/enclave secrets in an HSM or external KMS with attestation "
            "policies and rotate any exposed keys."
        ),
        patterns=(
            _compile(
                r"\b(?:tpm_?owner_?password|luks_?passphrase|enclave_?signing_?key|"
                r"attestation_?api_?key|vcek_?private_?key)\s*[:=]\s*"
                r"['\"]?[^\s'\",;}{]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-007",
        title="Confidential VM Memory Encryption (SEV/TDX), vTPM, or LUKS Encryption Disabled",
        severity="HIGH",
        cwe="CWE-311",
        mitre="T1005",
        description=(
            "Shielded/confidential VM disables vTPM, hardware memory encryption, or "
            "LUKS full-disk encryption, leaving data-in-use or data-at-rest exposed."
        ),
        remediation=(
            "Enable vTPM, Confidential VM memory encryption (SEV-SNP/TDX), and LUKS2 "
            "full-disk encryption on sensitive infrastructure."
        ),
        patterns=(
            _compile(r"\b(?:enable_vtpm|confidential_vm_enabled|memory_encryption|luks_disk_encryption)\s*[:=]\s*false\b"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-008",
        title="CPU Side-Channel / Transient Execution Mitigations Disabled",
        severity="HIGH",
        cwe="CWE-203",
        mitre="T1005",
        description=(
            "Kernel boot command line disables Spectre, Meltdown, MDS, or L1TF "
            "hardware mitigations (mitigations=off, nopti, nospectre_v2)."
        ),
        remediation=(
            "Remove mitigations=off / nopti / nospectre_v2 from GRUB kernel command "
            "lines and keep CPU microcode up to date."
        ),
        patterns=(
            _compile(r"\b(?:mitigations=off|nospectre_v[12]|nopti|mds=off|l1tf=off)\b"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-009",
        title="Disabled Enclave Measurement Pinning (MRENCLAVE / MRSIGNER / PCR0 Wildcard)",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1556",
        description=(
            "Attestation policy accepts wildcard MRENCLAVE/PCR0 measurements or "
            "disables measurement verification, letting any arbitrary enclave pass."
        ),
        remediation=(
            "Pin exact expected MRENCLAVE/MRSIGNER/PCR0/launch-digest hashes in "
            "Key Broker Service and KMS attestation policies."
        ),
        patterns=(
            _compile(r"\b(?:allowed_mrenclave|allowed_pcr0)\s*[:=]\s*['\"]?\*['\"]?"),
            _compile(r"\b(?:verify_mrenclave|verify_pcr0)\s*[:=]\s*false\b"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-010",
        title="World-Accessible /dev/tpm0 or /dev/sev-guest Hardware Device Permissions",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1068",
        description=(
            "TPM or SEV guest character device permissions are relaxed to 0666/0777, "
            "allowing unprivileged local users to abuse hardware attestation keys."
        ),
        remediation=(
            "Restrict /dev/tpm* and /dev/sev-guest permissions to 0660 owned by root "
            "and a dedicated tss/enclave service group."
        ),
        patterns=(
            _compile(r"chmod\s+(?:0?666|0?777)\s+[^\n]*/dev/(?:tpm|sev)"),
            _compile(r"\btpm_device_mode\s*[:=]\s*['\"]?0?(?:666|777)['\"]?"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-011",
        title="Cleartext Attestation Service / Key Broker (KBS/PCCS) Endpoint or TLS Disabled",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "TEE attestation client connects to a Key Broker Service (KBS) or Intel "
            "PCCS over cleartext HTTP or disables TLS certificate verification."
        ),
        remediation=(
            "Enforce HTTPS with strict TLS certificate validation for all attestation "
            "verifiers, PCCS collateral servers, and Key Broker Services."
        ),
        patterns=(
            _compile(r"\b(?:kbs_tls_verify|pccs_use_secure_cert|verify_kbs_tls)\s*[:=]\s*false\b"),
            _compile(r"\b(?:attestation_url|kbs_url|pccs_url)\s*[:=]\s*['\"]http://(?!localhost|127\.0\.0\.1)"),
        ),
    ),
    ConfidentialComputeRule(
        rule_id="TEE-012",
        title="Disabled Measured Boot Event Log, IMA Integrity, or Attestation Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Measured boot event logging, Linux IMA integrity auditing, or remote "
            "attestation audit trails are explicitly disabled."
        ),
        remediation=(
            "Enable TPM measured boot event logs, IMA integrity auditing, and "
            "immutable attestation decision logs."
        ),
        patterns=(
            _compile(r"\b(?:ima_audit_enabled|attestation_audit_log|measured_boot_log|tpm_event_log_enabled)\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive TPM, LUKS, or enclave credentials in evidence snippets."""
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


class ConfidentialComputeTpmBootAuditor:
    """Static Red Team auditor for TPM 2.0, Secure Boot & Confidential Computing."""

    def __init__(
        self,
        rules: Iterable[ConfidentialComputeRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[ConfidentialComputeRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        return path.name.lower() in SUPPORTED_FILENAMES

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[ConfidentialComputeFinding]:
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
        findings: list[ConfidentialComputeFinding] = []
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
                    finding = ConfidentialComputeFinding(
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

    def audit_directory(self, target_dir: str | Path) -> ConfidentialComputeAuditReport:
        """Recursively audit a directory and produce a scored ConfidentialComputeAuditReport."""
        root = Path(target_dir)
        all_findings: list[ConfidentialComputeFinding] = []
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
        return ConfidentialComputeAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
