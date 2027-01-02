"""RT-102: Biometric Authentication, Identity Verification (eKYC / Liveness / Deepfake Defense) & Template Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for biometric auth systems,
eKYC pipelines, Presentation Attack Detection (PAD / liveness), deepfake and
camera-injection defenses, cancelable/encrypted biometric templates, server-side
assertion verification, retention/consent guardrails, and spoof audit logging.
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
        ".ts",
        ".tsx",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".swift",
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
        "ekyc.yaml",
        "ekyc.json",
        "biometric_policy.yaml",
        "liveness_config.json",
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
    r"(?i)(\b(?:ekyc_?api_?key|biometric_?sdk_?secret|liveness_?api_?secret|"
    r"template_?encryption_?key|kyc_?vendor_?secret)['\"]?\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class BiometricEkycRule:
    """Declarative rule definition for biometric auth & eKYC security auditing."""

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
class BiometricEkycFinding:
    """Single deduplicated security finding emitted by BiometricEkycLivenessAuditor."""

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
class BiometricEkycAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[BiometricEkycFinding] = field(default_factory=list)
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
            "# Biometric Auth, eKYC, Liveness & Deepfake Defense Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No biometric authentication, eKYC, or liveness security issues detected.")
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
                            "name": "cyber-audit-agent/BiometricEkycLivenessAuditor",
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


DEFAULT_RULES: tuple[BiometricEkycRule, ...] = (
    BiometricEkycRule(
        rule_id="BIO-001",
        title="Presentation Attack Detection (PAD) / Liveness Verification Disabled",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre="T1556",
        description=(
            "Biometric or eKYC verification disables Presentation Attack Detection "
            "(ISO/IEC 30107-3) or liveness checks, allowing static photo/mask spoofing."
        ),
        remediation=(
            "Enforce active or ISO 30107-3 Level-2 passive liveness checks on every "
            "biometric enrollment, step-up authentication, and eKYC verification."
        ),
        patterns=(
            _compile(r"\b(?:liveness_check_enabled|pad_detection|require_liveness)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bskip_liveness_verification['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-002",
        title="Raw Unencrypted Biometric Templates, Faceprints, or Voiceprints Stored at Rest",
        severity="CRITICAL",
        cwe="CWE-311",
        mitre="T1005",
        description=(
            "System persists raw biometric images or disables encryption for stored "
            "biometric templates, creating irrevocable identity compromise risk."
        ),
        remediation=(
            "Never persist raw biometric images; store only AES-256-GCM encrypted, "
            "cancelable biometric templates protected by HSM-backed keys."
        ),
        patterns=(
            _compile(r"\b(?:encrypt_biometric_template|biometric_template_encryption)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bstore_raw_biometric_image['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-003",
        title="Overly Permissive Biometric Match / False Accept Rate (FAR) Threshold",
        severity="HIGH",
        cwe="CWE-303",
        mitre="T1110",
        description=(
            "Biometric matcher accepts low-confidence similarity scores (< 0.6) or "
            "permits high False Accept Rates, increasing impostor acceptance."
        ),
        remediation=(
            "Calibrate match thresholds to meet strict FAR targets (e.g., <= 1 in 100,000) "
            "and require step-up MFA for borderline similarity scores."
        ),
        patterns=(
            _compile(r"\b(?:biometric_match_threshold|face_match_threshold)['\"]?\s*[:=]\s*0?\.[0-5]\d*\b"),
            _compile(r"\ballow_low_confidence_match['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-004",
        title="Deepfake Synthesis, Camera Injection, or Biometric Replay Protection Disabled",
        severity="HIGH",
        cwe="CWE-294",
        mitre="T1550",
        description=(
            "eKYC/biometric pipeline disables deepfake detection, virtual-camera "
            "injection checks, or one-time challenge nonces, allowing replay attacks."
        ),
        remediation=(
            "Enable deepfake/synthetic-media detection, verify camera hardware "
            "integrity, and bind every liveness session to a short-lived server nonce."
        ),
        patterns=(
            _compile(r"\b(?:deepfake_detection_enabled|camera_injection_protection|biometric_challenge_nonce)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-005",
        title="Hardcoded eKYC Vendor API Key, Biometric SDK Secret, or Template Key",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext eKYC API key, biometric SDK license secret, or template "
            "encryption key is hardcoded in source code or configuration."
        ),
        remediation=(
            "Store biometric/eKYC credentials in a dedicated secrets manager or HSM "
            "and rotate any exposed keys immediately."
        ),
        patterns=(
            _compile(
                r"\b(?:ekyc_?api_?key|biometric_?sdk_?secret|liveness_?api_?secret|"
                r"template_?encryption_?key|kyc_?vendor_?secret)['\"]?\s*[:=]\s*"
                r"['\"]?[^\s'\",;}{]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-006",
        title="Non-Cancelable or Reversible Biometric Template Encoding",
        severity="HIGH",
        cwe="CWE-327",
        mitre="T1600",
        description=(
            "Biometric templates disable cancelable transforms or per-user salting, "
            "preventing template revocation if a database breach occurs."
        ),
        remediation=(
            "Apply irreversible, per-user salted cancelable biometric transforms "
            "(ISO/IEC 24745) so compromised templates can be reissued."
        ),
        patterns=(
            _compile(r"\b(?:cancelable_biometrics|biometric_template_salting)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\breversible_biometric_encoding['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-007",
        title="Client-Side Only Biometric Check Without Server-Side Cryptographic Assertion",
        severity="HIGH",
        cwe="CWE-602",
        mitre="T1556",
        description=(
            "Backend trusts a boolean biometric/liveness result from the mobile/web "
            "client without verifying a hardware-backed cryptographic assertion."
        ),
        remediation=(
            "Require server-side verification of signed biometric assertions "
            "(Keystore/Secure Enclave/WebAuthn) and signed liveness session tokens."
        ),
        patterns=(
            _compile(r"\b(?:client_only_biometric_auth|trust_client_liveness_result)['\"]?\s*[:=]\s*true\b"),
            _compile(r"\bverify_biometric_assertion_server['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-008",
        title="Missing Biometric Attempt Lockout or Unlimited eKYC Retry Abuse",
        severity="HIGH",
        cwe="CWE-307",
        mitre="T1110",
        description=(
            "Biometric authentication disables failed-attempt lockout or allows "
            "unlimited retries, enabling automated presentation/hill-climbing attacks."
        ),
        remediation=(
            "Enforce strict retry caps (e.g., 3–5 attempts), exponential cooldowns, "
            "and account-lockout alerts on repeated biometric failures."
        ),
        patterns=(
            _compile(r"\bbiometric_max_attempts['\"]?\s*[:=]\s*(?:0|-1)\b"),
            _compile(r"\bbiometric_lockout_enabled['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bunlimited_kyc_retries['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-009",
        title="Indefinite Biometric/eKYC Data Retention or Missing Explicit Consent Gate",
        severity="HIGH",
        cwe="CWE-359",
        mitre="T1005",
        description=(
            "Biometric/eKYC data lacks a finite retention TTL or bypasses explicit "
            "user consent, violating GDPR/BIPA data-minimization principles."
        ),
        remediation=(
            "Require explicit, auditable biometric consent before capture and enforce "
            "automated TTL deletion of raw eKYC artifacts after verification."
        ),
        patterns=(
            _compile(r"\bbiometric_retention_days['\"]?\s*[:=]\s*(?:0|-1|null|none)\b"),
            _compile(r"\brequire_biometric_consent['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bretain_kyc_documents_forever['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-010",
        title="Cleartext HTTP Transport or Disabled TLS Verification for Biometric/eKYC API",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Biometric or eKYC service communicates over cleartext HTTP or disables "
            "TLS certificate validation, exposing identity documents and face data."
        ),
        remediation=(
            "Enforce HTTPS with TLS 1.3 and strict certificate validation (or mTLS) "
            "for all biometric and eKYC vendor endpoints."
        ),
        patterns=(
            _compile(r"\bekyc_tls_verify['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:biometric_api_url|ekyc_api_url|liveness_endpoint)['\"]?\s*[:=]\s*['\"]http://(?!localhost|127\.0\.0\.1)"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-011",
        title="Raw Biometric Embeddings or Exact Similarity Scores Exposed in Logs/Responses",
        severity="MEDIUM",
        cwe="CWE-200",
        mitre="T1552",
        description=(
            "API leaks raw embedding vectors or granular similarity scores to "
            "callers/logs, enabling hill-climbing reconstruction and privacy leaks."
        ),
        remediation=(
            "Return only coarse pass/fail decisions to clients and scrub biometric "
            "vectors and similarity scores from application logs."
        ),
        patterns=(
            _compile(r"\b(?:expose_biometric_embedding|log_biometric_vectors|return_raw_similarity_score)['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    BiometricEkycRule(
        rule_id="BIO-012",
        title="Disabled Biometric Verification, Spoof-Attempt, or eKYC Audit Trail Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Biometric authentication decisions, PAD/deepfake spoof alerts, or eKYC "
            "audit trails are explicitly disabled."
        ),
        remediation=(
            "Enable tamper-evident audit logging for all biometric enrollments, "
            "spoof/liveness rejections, and eKYC identity decisions."
        ),
        patterns=(
            _compile(r"\b(?:biometric_audit_log|log_spoof_attempts|ekyc_decision_audit)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive eKYC API keys or biometric template keys in evidence snippets."""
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


class BiometricEkycLivenessAuditor:
    """Static Red Team auditor for Biometric Auth, eKYC & Liveness/Deepfake defense."""

    def __init__(
        self,
        rules: Iterable[BiometricEkycRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[BiometricEkycRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        return path.name.lower() in SUPPORTED_FILENAMES

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[BiometricEkycFinding]:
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
        findings: list[BiometricEkycFinding] = []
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
                    finding = BiometricEkycFinding(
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

    def audit_directory(self, target_dir: str | Path) -> BiometricEkycAuditReport:
        """Recursively audit a directory and produce a scored BiometricEkycAuditReport."""
        root = Path(target_dir)
        all_findings: list[BiometricEkycFinding] = []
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
        return BiometricEkycAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
