"""Payment Processing, PCI-DSS, ISO 8583, POS, EMV 3DS2 & Open Banking (FAPI) Security Auditor (RT-109).

Pure Python 3 stdlib static security auditor detecting cleartext PAN/CVV/Track2
storage, unencrypted ISO 8583/POS transport, missing webhook/MAC verification,
hardcoded gateway/HSM/DUKPT secrets, disabled 3DS2/SCA, missing FAPI mTLS,
unsegmented CDE networks, weak PIN-block cryptography, and card-testing gaps.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".go",
    ".java",
    ".rs",
    ".c",
    ".cpp",
    ".h",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".xml",
    ".properties",
    ".sh",
    ".tf",
    ".hcl",
}

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
}

_CRED_REDACT_RE = re.compile(
    r"""(?i)\b(payment_gateway_secret|hsm_lmk_key|acquirer_api_key|pos_dukpt_bdk|openbanking_client_secret|swift_bic_password|iso8583_mac_key)['"]?\s*[:=]\s*['"]?([^\s'",;}{]+)['"]?"""
)


@dataclass(frozen=True)
class AuditRule:
    """Declarative static security rule for payment, PCI-DSS, and Open Banking systems."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    description: str
    remediation: str
    patterns: Tuple[re.Pattern[str], ...]
    safe_patterns: Tuple[re.Pattern[str], ...] = ()


@dataclass
class AuditFinding:
    """Single deduplicated payment / PCI-DSS security finding."""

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
    fingerprint: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "mitre": self.mitre,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "description": self.description,
            "remediation": self.remediation,
            "fingerprint": self.fingerprint,
        }


@dataclass
class AuditReport:
    """Aggregated payment, PCI-DSS, ISO 8583 & Open Banking security audit report."""

    target: str
    files_scanned: int
    findings: List[AuditFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "auditor": "payment_pcidss_iso8583_openbanking_auditor",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# Payment, PCI-DSS, ISO 8583 & Open Banking Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Severity Breakdown:** CRITICAL={counts['CRITICAL']}, "
                f"HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No payment, PCI-DSS, ISO 8583, or Open Banking security findings detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Evidence |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in self.findings:
            safe_ev = f.evidence.replace("|", "\\|")
            lines.append(
                f"| {f.rule_id} | {f.severity} | {f.cwe} | {f.mitre} | "
                f"`{f.file_path}:{f.line_number}` | `{safe_ev}` |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        severity_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        rules_index: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for f in self.findings:
            if f.rule_id not in rules_index:
                rules_index[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "severity": f.severity,
                        "cwe": f.cwe,
                        "mitre": f.mitre,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": severity_map.get(f.severity, "warning"),
                    "message": {"text": f"{f.title}: {f.evidence}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "PaymentPCIDSSOpenBankingAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_index.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Tuple[AuditRule, ...] = (
    AuditRule(
        rule_id="PAYPCI-001",
        title="Prohibited Cleartext PAN, CVV/CVC, or Magnetic Stripe Track Data Storage/Logging",
        severity="CRITICAL",
        cwe="CWE-312",
        mitre="T1552.001",
        description=(
            "Sensitive Authentication Data (CVV/CVC, Track 2) is stored post-authorization "
            "or full PANs are logged/stored unencrypted in violation of PCI-DSS v4.0 Req 3."
        ),
        remediation=(
            "Never persist CVV/CVC or magnetic stripe Track data after authorization; "
            "tokenize PANs and encrypt any required cardholder data with HSM-managed AES-256."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:store_cvv|log_full_pan|store_track2_data)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:pan_encryption_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-002",
        title="Unencrypted ISO 8583, POS Terminal, or Payment Switch Transport",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "ISO 8583 authorization messages, POS terminal links, or PIN blocks are "
            "transmitted without TLS, P2PE, or HSM PIN-block encryption."
        ),
        remediation=(
            "Enforce TLS 1.3 with mutual authentication on ISO 8583 switches, enable "
            "PCI-validated P2PE on POS terminals, and always transmit ISO 9564 encrypted PIN blocks."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:iso8583_tls_enabled|pos_p2pe_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:pin_block_plaintext)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:payment_switch_url)['"]?\s*[:=]\s*['"]?(?:http://|tcp://|plaintext)"""
            ),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-003",
        title="Missing Payment Webhook Signature Verification or Idempotency Replay Guard",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1565.002",
        description=(
            "Webhook cryptographic signature verification, ISO 8583 MAC checking, or "
            "payment idempotency keys are disabled, allowing forged settlements or replay double-charges."
        ),
        remediation=(
            "Verify HMAC/asymmetric webhook signatures with timestamp tolerance, validate "
            "ISO 8583 MACs, and enforce unique idempotency keys on all state-changing payment APIs."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:webhook_signature_verify|stripe_sig_verify|payment_idempotency_required|iso8583_mac_verify)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-004",
        title="Hardcoded Payment Gateway, HSM LMK, DUKPT BDK, or Open Banking Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Static payment gateway secrets, HSM master keys, POS DUKPT BDKs, or "
            "Open Banking client secrets are hardcoded in source or configuration."
        ),
        remediation=(
            "Store payment keys in a FIPS 140-3 Level 3 HSM or secrets vault referenced "
            "via runtime environment injection and rotate any exposed credentials immediately."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:payment_gateway_secret|hsm_lmk_key|acquirer_api_key|pos_dukpt_bdk|openbanking_client_secret|swift_bic_password|iso8583_mac_key)['"]?\s*[:=]\s*['"]?[A-Za-z0-9_\-!@#$%^&*]{6,}['"]?"""
            ),
        ),
        safe_patterns=(
            re.compile(r"""(?i)(?:\$\{|os\.environ|getenv|vault:|secret_ref|hsm:|kms:|<redacted>|changeme|placeholder|example)"""),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-005",
        title="Disabled EMV 3DS2 or Strong Customer Authentication (PSD2 SCA)",
        severity="HIGH",
        cwe="CWE-287",
        mitre="T1078",
        description=(
            "EMV 3D Secure 2 (3DS2) or PSD2 Strong Customer Authentication (SCA) is "
            "bypassed or disabled on card-not-present payment flows."
        ),
        remediation=(
            "Enforce EMV 3DS2 and PSD2 SCA across eligible card-not-present transactions "
            "and restrict exemptions strictly to risk-scored TRA thresholds."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:emv_3ds2_required|sca_enforcement)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:psd2_sca_bypass|allow_zero_auth_capture)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-006",
        title="Missing Mutual-TLS (mTLS) or Sender-Constrained Tokens on Open Banking (FAPI)",
        severity="HIGH",
        cwe="CWE-295",
        mitre="T1557",
        description=(
            "Open Banking (FAPI 1.0/2.0 / PSD2) endpoints omit mTLS client-certificate "
            "validation, QWAC checks, or certificate-bound/DPoP access tokens."
        ),
        remediation=(
            "Require FAPI 2.0 compliant mTLS (RFC 8705) or DPoP sender-constrained tokens "
            "and validate eIDAS QWAC/QSEAL certificates on Open Banking interfaces."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:fapi_mtls_required|openbanking_mtls_verify|fapi_dpop_or_mtls_bound|qwac_cert_validation)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-007",
        title="Missing Cardholder Data Environment (CDE) Network Segmentation",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1599",
        description=(
            "Cardholder Data Environment (CDE) or POS terminal VLAN lacks strict firewall "
            "segmentation or permits direct untrusted internet access."
        ),
        remediation=(
            "Isolate CDE and POS networks behind default-deny firewalls with explicit "
            "egress/ingress allowlists per PCI-DSS v4.0 Req 1."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:cde_network_segmentation|pos_vlan_isolated|pci_firewall_default_deny)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:cde_allow_direct_internet)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-008",
        title="Weak PIN-Block Cryptography, Static DUKPT Keys, or Legacy PAN Hashing",
        severity="HIGH",
        cwe="CWE-327",
        mitre="T1600",
        description=(
            "Payment cryptography relies on single-DES, 3DES-ECB, non-FIPS HSM mode, "
            "disabled DUKPT key rotation, or broken MD5/SHA-1 PAN hashing."
        ),
        remediation=(
            "Upgrade to ISO 9564 Format 4 (AES-128) PIN blocks, enforce AES-DUKPT per-transaction "
            "key derivation, run HSMs in FIPS 140-3 mode, and use HMAC-SHA-256 for PAN indexing."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:pin_block_cipher)['"]?\s*[:=]\s*['"]?(?:des|single_des|3des_ecb|ecb)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:pan_hash_algo)['"]?\s*[:=]\s*['"]?(?:md5|sha1|sha-1)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:dukpt_key_rotation|hsm_fips_mode)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-009",
        title="Disabled PCI-DSS Audit Logging, HSM Access Logs, or POS Tamper Alerting",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.001",
        description=(
            "Tamper-evident PCI-DSS audit trails, HSM key-usage logs, settlement "
            "reconciliation logs, or POS physical tamper alerts are disabled."
        ),
        remediation=(
            "Enable immutable, NTP-synchronized audit logging across CDE hosts, HSMs, "
            "and POS terminals with automated SIEM alerting (PCI-DSS Req 10)."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:pci_audit_logging|hsm_audit_log_enabled|settlement_reconciliation_log|pos_tamper_alerting)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-010",
        title="Missing Server-Side Amount/Currency Integrity or Refund Bounds Check",
        severity="MEDIUM",
        cwe="CWE-840",
        mitre="T1565.001",
        description=(
            "Payment backend trusts client-supplied amounts, allows negative charges, "
            "permits refunds exceeding captured totals, or skips currency matching."
        ),
        remediation=(
            "Compute all order totals server-side from authoritative catalog prices, "
            "reject negative/zero charges, cap cumulative refunds at captured amounts, and enforce ISO 4217 currency matching."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:trust_client_payment_amount|allow_negative_charge_amount|refund_exceeds_capture_allowed)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:currency_mismatch_check)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-011",
        title="Missing Card-Testing Velocity Limits and BIN-Attack Rate Limiting",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre="T1499",
        description=(
            "Checkout velocity limits, BIN-attack detection, or CVV retry lockouts are "
            "disabled, enabling automated card-testing and credential-stuffing abuse."
        ),
        remediation=(
            "Enforce per-IP/account/BIN velocity thresholds, exponential backoff, and "
            "strict CVV failure lockouts on payment authorization endpoints."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:card_velocity_limit_enabled|bin_attack_protection|checkout_rate_limit|cvv_retry_lockout)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="PAYPCI-012",
        title="Verbose Payment Decline Diagnostics, Raw ISO 8583 Leakage, or POS Debug Shell",
        severity="LOW",
        cwe="CWE-200",
        mitre="T1082",
        description=(
            "Raw ISO 8583 issuer response codes, verbose gateway errors, unmasked PANs "
            "in receipts, or POS debug shells are exposed in production."
        ),
        remediation=(
            "Return generic decline messages to end users, mask PANs to last 4 digits "
            "on receipts, and disable POS debug shells in production firmware."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:expose_raw_iso8583_response|payment_debug_verbose_errors|leak_pan_in_receipt|pos_debug_shell_enabled)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Redact secret values in matched evidence lines before reporting."""
    redacted = _CRED_REDACT_RE.sub(r"\1=[REDACTED]", line.strip())
    if len(redacted) > 180:
        return redacted[:177] + "..."
    return redacted


def _compute_fingerprint(rule_id: str, file_path: str, line_number: int, evidence: str) -> str:
    raw = f"{rule_id}|{file_path}|{line_number}|{evidence}".encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:16]


def _compute_grade(risk_score: int) -> str:
    if risk_score == 0:
        return "A"
    if risk_score <= 15:
        return "B"
    if risk_score <= 35:
        return "C"
    if risk_score <= 60:
        return "D"
    return "F"


class PaymentPCIDSSOpenBankingAuditor:
    """Static security auditor for payment, PCI-DSS, ISO 8583, POS, and Open Banking systems."""

    def __init__(self, rules: Sequence[AuditRule] = RULES) -> None:
        self.rules: Tuple[AuditRule, ...] = tuple(rules)

    def _iter_files(self, target_path: Path) -> Iterable[Path]:
        if target_path.is_file():
            yield target_path
            return
        for root, dirs, files in os.walk(target_path):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
            for fname in sorted(files):
                fpath = Path(root) / fname
                if fpath.suffix.lower() in SUPPORTED_EXTENSIONS or fname.lower().startswith(".env"):
                    yield fpath

    def audit_file(self, file_path: str | Path) -> List[AuditFinding]:
        path = Path(file_path)
        findings: List[AuditFinding] = []
        seen: set[str] = set()
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return findings

        rel_path = str(path)
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            for rule in self.rules:
                if any(sp.search(raw_line) for sp in rule.safe_patterns):
                    continue
                if any(pat.search(raw_line) for pat in rule.patterns):
                    evidence = _redact_evidence(raw_line)
                    fp = _compute_fingerprint(rule.rule_id, rel_path, line_no, evidence)
                    if fp in seen:
                        continue
                    seen.add(fp)
                    findings.append(
                        AuditFinding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            cwe=rule.cwe,
                            mitre=rule.mitre,
                            file_path=rel_path,
                            line_number=line_no,
                            evidence=evidence,
                            description=rule.description,
                            remediation=rule.remediation,
                            fingerprint=fp,
                        )
                    )
        return findings

    def audit_path(self, target: str | Path) -> AuditReport:
        target_path = Path(target)
        files_scanned = 0
        all_findings: List[AuditFinding] = []
        seen_fps: set[str] = set()

        for fpath in self._iter_files(target_path):
            files_scanned += 1
            for finding in self.audit_file(fpath):
                if finding.fingerprint not in seen_fps:
                    seen_fps.add(finding.fingerprint)
                    all_findings.append(finding)

        raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in all_findings)
        risk_score = min(100, raw_score)
        grade = _compute_grade(risk_score)
        return AuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
        )


def audit_payment_pcidss_openbanking(target: str | Path) -> AuditReport:
    """Convenience entry point to audit a file or directory for PAYPCI-001..PAYPCI-012."""
    return PaymentPCIDSSOpenBankingAuditor().audit_path(target)


__all__ = [
    "AuditFinding",
    "AuditReport",
    "AuditRule",
    "PaymentPCIDSSOpenBankingAuditor",
    "RULES",
    "audit_payment_pcidss_openbanking",
]
