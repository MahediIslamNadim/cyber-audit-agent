"""RT-107: Healthcare Clinical Systems, Medical IoT (HL7 v2 / FHIR / DICOM PACS) & HIPAA PHI Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for clinical healthcare stacks:
HL7 v2 MLLP & DICOM TLS encryption, PACS AE-Title authentication, SMART-on-FHIR
least-privilege OAuth scopes, ePHI encryption at rest, clinical IoMT VLAN
isolation, PHI de-identification/redaction, break-glass MFA, and HIPAA ATNA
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
        ".java",
        ".cs",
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
        "fhir_config.json",
        "pacs.conf",
        "hl7_gateway.yaml",
        "hipaa_policy.yaml",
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
    r"(?i)(\b(?:fhir_?client_?secret|pacs_?admin_?password|ehr_?api_?secret|"
    r"phi_?encryption_?key|hl7_?gateway_?token)['\"]?\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class HealthcareClinicalRule:
    """Declarative rule definition for Healthcare Clinical & HIPAA security auditing."""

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
class HealthcareClinicalFinding:
    """Single deduplicated security finding emitted by HealthcareFhirDicomHipaaAuditor."""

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
class HealthcareClinicalAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[HealthcareClinicalFinding] = field(default_factory=list)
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
            "# Healthcare Clinical (HL7 / FHIR / DICOM PACS) & HIPAA PHI Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No healthcare clinical, medical IoT, or HIPAA PHI security issues detected.")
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
                            "name": "cyber-audit-agent/HealthcareFhirDicomHipaaAuditor",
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


DEFAULT_RULES: tuple[HealthcareClinicalRule, ...] = (
    HealthcareClinicalRule(
        rule_id="MED-001",
        title="Cleartext Unencrypted HL7 v2 MLLP Feed or DICOM Transfer Without TLS",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Clinical integration engine transmits HL7 v2 MLLP messages or DICOM "
            "medical imaging without TLS, exposing patient PHI on the hospital network."
        ),
        remediation=(
            "Enforce TLS 1.3 with mutual authentication (mTLS) for all HL7 v2 MLLP "
            "feeds and DICOM DIMSE/DICOMweb transfers."
        ),
        patterns=(
            _compile(r"\b(?:hl7_mllp_tls_enabled|dicom_tls_enabled)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_cleartext_hl7['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-002",
        title="Unauthenticated DICOM PACS C-FIND/C-STORE or Unverified AE Title",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre="T1190",
        description=(
            "DICOM PACS server permits anonymous associations or skips Application "
            "Entity (AE) Title allowlisting, exposing radiology archives to extraction."
        ),
        remediation=(
            "Disable anonymous DICOM associations, enforce strict AE-Title + IP "
            "allowlists, and require mTLS/OAuth2 for DICOMweb endpoints."
        ),
        patterns=(
            _compile(r"\bdicom_allow_anonymous['\"]?\s*[:=]\s*true\b"),
            _compile(r"\b(?:pacs_verify_ae_title|dicom_require_auth)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-003",
        title="Overly Broad SMART-on-FHIR Wildcard Scope or Disabled FHIR Auth",
        severity="CRITICAL",
        cwe="CWE-862",
        mitre="T1078",
        description=(
            "FHIR server grants wildcard scopes (system/*.* or patient/*.*) or "
            "disables OAuth2 authentication, risking bulk ePHI exfiltration."
        ),
        remediation=(
            "Enforce SMART-on-FHIR v2 granular resource scopes (e.g., "
            "patient/Observation.rs) with short-lived OAuth2 tokens and PKCE."
        ),
        patterns=(
            _compile(r"\bfhir_oauth_scope['\"]?\s*[:=]\s*['\"]?(?:system|patient|user)/\*\.[\*w]"),
            _compile(r"\bfhir_auth_enabled['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_unauthenticated_fhir['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-004",
        title="Unencrypted Protected Health Information (ePHI) Stored at Rest",
        severity="CRITICAL",
        cwe="CWE-311",
        mitre="T1005",
        description=(
            "EHR database or clinical archive disables encryption at rest or stores "
            "plaintext ePHI, violating HIPAA Security Rule safeguards."
        ),
        remediation=(
            "Enable FIPS 140-3 AES-256 encryption at rest with KMS/HSM-managed "
            "envelope keys for all EHR databases, backups, and PACS storage."
        ),
        patterns=(
            _compile(r"\b(?:phi_encryption_at_rest|ehr_db_encryption)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bstore_plaintext_phi['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-005",
        title="Hardcoded EHR/FHIR Client Secret, PACS Password, or PHI Encryption Key",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext FHIR OAuth client secret, PACS admin password, HL7 gateway "
            "token, or PHI encryption key is hardcoded in source or configuration."
        ),
        remediation=(
            "Store healthcare secrets in an enterprise secrets manager/HSM, inject "
            "at runtime via environment references, and rotate exposed keys."
        ),
        patterns=(
            _compile(
                r"\b(?:fhir_?client_?secret|pacs_?admin_?password|ehr_?api_?secret|"
                r"phi_?encryption_?key|hl7_?gateway_?token)['\"]?\s*[:=]\s*"
                r"['\"]?[^\s'\",;}{]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-006",
        title="Clinical Medical IoT (IoMT) Not Segmented from Corporate/Guest Networks",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "Infusion pumps, patient monitors, or clinical IoMT devices share flat "
            "networks with corporate/guest VLANs or are exposed to the internet."
        ),
        remediation=(
            "Isolate clinical IoMT devices on dedicated micro-segmented VLANs with "
            "default-deny east-west firewalls and zero direct internet exposure."
        ),
        patterns=(
            _compile(r"\bmedical_iot_vlan_isolated['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:allow_corp_to_clinical_vlan|iomt_internet_exposed)['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-007",
        title="Unsigned Medical Device (IoMT) or Clinical Gateway Firmware Update Allowed",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1542",
        description=(
            "Medical device management permits unsigned OTA firmware packages, "
            "endangering patient safety and clinical device integrity."
        ),
        remediation=(
            "Enforce cryptographic signature verification and hardware secure boot "
            "on all medical device and clinical gateway firmware updates."
        ),
        patterns=(
            _compile(r"\bverify_iomt_firmware_sig['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_unsigned_medical_ota['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-008",
        title="Unmasked PHI in Application Logs or Non-Deidentified Test/DICOM Exports",
        severity="HIGH",
        cwe="CWE-200",
        mitre="T1552",
        description=(
            "Application logs patient PHI directly or skips Safe Harbor "
            "de-identification / DICOM header scrubbing for non-prod/research exports."
        ),
        remediation=(
            "Scrub PHI (names, MRNs, DOBs, SSNs) from logs and enforce automated "
            "HIPAA Safe Harbor de-identification on all non-production/DICOM exports."
        ),
        patterns=(
            _compile(r"\blog_patient_phi['\"]?\s*[:=]\s*true\b"),
            _compile(r"\b(?:deidentify_nonprod_phi|dicom_strip_phi_headers)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-009",
        title="Cleartext HTTP FHIR / EHR API Endpoint or Disabled TLS Verification",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Clinical integration connects to FHIR/EHR APIs over cleartext HTTP "
            "or disables TLS certificate verification."
        ),
        remediation=(
            "Require HTTPS (TLS 1.2+/1.3) with strict certificate verification for "
            "all FHIR base URLs, EHR webhooks, and HIE connectors."
        ),
        patterns=(
            _compile(r"\bfhir_tls_verify['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:fhir_base_url|ehr_webhook_url)['\"]?\s*[:=]\s*['\"]http://(?!localhost|127\.0\.0\.1)"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-010",
        title="Missing Clinical Workstation Auto-Lock, Session Timeout, or Break-Glass MFA",
        severity="HIGH",
        cwe="CWE-613",
        mitre="T1550",
        description=(
            "EHR disables automatic session timeout/workstation lock or waives "
            "MFA for emergency break-glass access to restricted patient records."
        ),
        remediation=(
            "Enforce automatic clinical session idle timeouts (<= 15 minutes), "
            "workstation badge-tap lock, and MFA + justification for break-glass."
        ),
        patterns=(
            _compile(r"\behr_session_timeout_minutes['\"]?\s*[:=]\s*(?:0|-1)\b"),
            _compile(r"\b(?:workstation_auto_lock_enabled|break_glass_mfa_required)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-011",
        title="Missing FHIR Bulk-Export Rate Limiting or Unbounded Patient Query Size",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre="T1499",
        description=(
            "FHIR API or PACS server disables bulk-export rate limits or allows "
            "unbounded search/association counts, risking clinical availability DoS."
        ),
        remediation=(
            "Enforce per-client FHIR bulk-export quotas, bounded _count page caps, "
            "and finite DICOM concurrent association limits."
        ),
        patterns=(
            _compile(r"\bfhir_bulk_export_rate_limit['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:fhir_max_search_count|dicom_max_associations)['\"]?\s*[:=]\s*(?:0|-1)\b"),
        ),
    ),
    HealthcareClinicalRule(
        rule_id="MED-012",
        title="Disabled HIPAA ATNA Audit Trail or Break-Glass Access Alerting",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "HIPAA/IHE ATNA PHI access audit logging or break-glass alerting is "
            "explicitly disabled, preventing breach detection and compliance review."
        ),
        remediation=(
            "Enable immutable IHE ATNA / HIPAA audit trails for every ePHI read, "
            "export, modification, and break-glass access event."
        ),
        patterns=(
            _compile(r"\b(?:hipaa_audit_log_enabled|atna_audit_logging|log_break_glass_access)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive FHIR, PACS, EHR, or PHI keys in evidence snippets."""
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


class HealthcareFhirDicomHipaaAuditor:
    """Static Red Team auditor for Healthcare Clinical (HL7/FHIR/DICOM) & HIPAA PHI."""

    def __init__(
        self,
        rules: Iterable[HealthcareClinicalRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[HealthcareClinicalRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        return path.name.lower() in SUPPORTED_FILENAMES

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[HealthcareClinicalFinding]:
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
        findings: list[HealthcareClinicalFinding] = []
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
                    finding = HealthcareClinicalFinding(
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

    def audit_directory(self, target_dir: str | Path) -> HealthcareClinicalAuditReport:
        """Recursively audit a directory and produce a scored HealthcareClinicalAuditReport."""
        root = Path(target_dir)
        all_findings: list[HealthcareClinicalFinding] = []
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
        return HealthcareClinicalAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
