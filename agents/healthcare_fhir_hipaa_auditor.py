"""RT-84: Healthcare FHIR, HL7 & HIPAA PHI Data-Flow Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for healthcare applications,
FHIR R4/R5 APIs, SMART on FHIR OAuth2 integrations, HL7v2 MLLP/DICOM gateways,
and HIPAA-regulated PHI data flows.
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
        ".cs",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".tf",
        ".hcl",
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
    r"(?i)(\b(?:fhir_?client_?secret|epic_?client_?secret|cerner_?api_?key|"
    r"hl7_?gateway_?password|ehr_?api_?token|client_?secret)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)
_SSN_REDACT_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")


@dataclass(frozen=True)
class HealthcareRule:
    """Declarative rule definition for FHIR/HL7/HIPAA PHI security auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    hipaa_ref: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class HealthcareFinding:
    """Single deduplicated healthcare/PHI security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    hipaa_ref: str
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
class HealthcareAuditReport:
    """Aggregated report returned by HealthcareFHIRHIPAAAuditor."""

    target: str
    files_scanned: int
    findings: list[HealthcareFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    hipaa_posture: str = "COMPLIANT"
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "HealthcareFHIRHIPAAAuditor",
            "rule_pack": "RT-84",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "hipaa_posture": self.hipaa_posture,
            "severity_counts": dict(self.severity_counts),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Healthcare FHIR, HL7 & HIPAA PHI Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **HIPAA Posture:** **{self.hipaa_posture}**",
            f"- **Findings:** {len(self.findings)} "
            f"(CRITICAL: {self.severity_counts['CRITICAL']}, "
            f"HIGH: {self.severity_counts['HIGH']}, "
            f"MEDIUM: {self.severity_counts['MEDIUM']}, "
            f"LOW: {self.severity_counts['LOW']})",
            "",
        ]
        if not self.findings:
            lines.append("No FHIR, HL7, or HIPAA PHI data-flow security risks detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | HIPAA | CWE | Location | Summary |",
                "|---|---|---|---|---|---|",
            ]
        )
        for finding in self.findings:
            loc = f"`{finding.file_path}:{finding.line_number}`"
            lines.append(
                f"| `{finding.rule_id}` | **{finding.severity}** | {finding.hipaa_ref} | "
                f"{finding.cwe} | {loc} | {finding.title} |"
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
                        "hipaa_ref": finding.hipaa_ref,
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
                            "name": "cyber-audit-agent/HealthcareFHIRHIPAAAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


DEFAULT_RULES: tuple[HealthcareRule, ...] = (
    HealthcareRule(
        rule_id="HIPAA-001",
        title="Unauthenticated FHIR Server or Anonymous PHI Endpoint Access",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1530",
        hipaa_ref="45 CFR 164.312(a)(1)",
        description=(
            "Disabling authentication on FHIR APIs or enabling anonymous access to "
            "Patient/Observation/DiagnosticReport resources exposes regulated ePHI directly."
        ),
        remediation="Enforce SMART on FHIR OAuth2/OIDC authentication on every FHIR endpoint.",
        pattern=re.compile(
            r"(?i)(?:\bfhir_?auth_?enabled\s*[:=]\s*false\b|"
            r"\banonymous_?fhir_?access\s*[:=]\s*true\b|"
            r"\ballow_?unauthenticated_?phi\s*[:=]\s*true\b|"
            r"\bfhir_?require_?auth\s*[:=]\s*false\b)"
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-002",
        title="Over-Broad SMART on FHIR Wildcard OAuth2 Scope",
        severity="HIGH",
        cwe="CWE-269",
        mitre_attack="T1078",
        hipaa_ref="45 CFR 164.502(b)",
        description=(
            "Requesting wildcard SMART on FHIR scopes (system/*.*, user/*.*, patient/*.*) "
            "violates HIPAA Minimum Necessary principles and magnifies token compromise impact."
        ),
        remediation="Restrict SMART scopes to exact resources and read-only actions (e.g., patient/Observation.read).",
        pattern=re.compile(
            r"(?i)['\"][^'\"]*\b(?:system|user|patient)/\*\.(?:\*|write|cruds)(?=\s|['\"]|$)[^'\"]*['\"]"
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-003",
        title="Cleartext PHI Logged to Application Logs or Console",
        severity="HIGH",
        cwe="CWE-532",
        mitre_attack="T1005",
        hipaa_ref="45 CFR 164.312(b)",
        description=(
            "Writing patient identifiers (SSN, MRN, DOB, diagnosis, raw HL7/PHI records) "
            "to standard application logs propagates ePHI into unencrypted log aggregators."
        ),
        remediation="Scrub or tokenize PHI before logging; log only opaque correlation IDs.",
        pattern=re.compile(
            r"(?i)\b(?:logger\.(?:info|debug|warning|error)|logging\.(?:info|debug|warning|error)|"
            r"console\.log|print)\s*\([^)\n]*\b(?:patient_?ssn|mrn|patient_?dob|diagnosis_?code|"
            r"phi_?record|hl7_?message|medical_?record)\b"
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-004",
        title="Sensitive PHI Passed in URL Query Parameters",
        severity="HIGH",
        cwe="CWE-598",
        mitre_attack="T1557",
        hipaa_ref="45 CFR 164.312(e)(1)",
        description=(
            "Passing SSN, MRN, DOB, or patient names in GET URL query parameters exposes "
            "ePHI in web server access logs, CDN caches, browser history, and Referer headers."
        ),
        remediation="Transmit PHI search filters via POST _search request bodies over TLS 1.3.",
        pattern=re.compile(
            r"(?i)(?:/fhir/|/Patient|/Observation)[^'\"\s]*[?&](?:ssn|mrn|dob|birthdate|patient_?name)="
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-005",
        title="Unencrypted FHIR, HL7v2 MLLP, or DICOM PHI Transport",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre_attack="T1040",
        hipaa_ref="45 CFR 164.312(e)(1)",
        description=(
            "Transmitting FHIR REST calls, HL7v2 MLLP streams, or DICOM imaging over "
            "cleartext protocols exposes ePHI to passive network interception."
        ),
        remediation="Enforce HTTPS (TLS 1.3) for FHIR and wrap HL7 MLLP / DICOM inside mTLS tunnels.",
        pattern=re.compile(
            r"(?i)(?:http://(?!localhost\b|127\.0\.0\.1\b)[^\s'\"]*(?:/fhir\b|hl7|ehr|dicom)|"
            r"\bmllp://(?!localhost\b|127\.0\.0\.1\b)|"
            r"\bdicom://(?!localhost\b|127\.0\.0\.1\b)|"
            r"\bhl7_?use_?tls\s*[:=]\s*false\b)"
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-006",
        title="Disabled HIPAA Audit Trail or FHIR AuditEvent Logging",
        severity="HIGH",
        cwe="CWE-778",
        mitre_attack="T1562.008",
        hipaa_ref="45 CFR 164.312(b)",
        description=(
            "Disabling HIPAA access audit logs or FHIR AuditEvent recording removes "
            "forensic visibility into unauthorized chart lookups and bulk exfiltration."
        ),
        remediation="Enable immutable, tamper-evident HIPAA access logs for all PHI read/write/export events.",
        pattern=re.compile(
            r"(?i)(?:\bhipaa_?audit_?log\s*[:=]\s*false\b|"
            r"\bphi_?access_?logging\s*[:=]\s*false\b|"
            r"\bfhir_?audit_?events?\s*[:=]\s*false\b|"
            r"\bdisable_?hipaa_?audit\s*[:=]\s*true\b)"
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-007",
        title="Unencrypted ePHI Storage at Rest",
        severity="CRITICAL",
        cwe="CWE-311",
        mitre_attack="T1005",
        hipaa_ref="45 CFR 164.312(a)(2)(iv)",
        description=(
            "Disabling encryption at rest for PHI databases, backups, or clinical object "
            "buckets risks full breach notification liability upon disk or snapshot exposure."
        ),
        remediation="Enforce AES-256 KMS encryption at rest for all ePHI databases, buckets, and snapshots.",
        pattern=re.compile(
            r"(?i)(?:\bencrypt_?phi\s*[:=]\s*false\b|"
            r"\bphi_?encryption\s*[:=]\s*false\b|"
            r"\bstorage_?encrypted\s*[:=]\s*false\b|"
            r"\bdicom_?encrypt_?at_?rest\s*[:=]\s*false\b)"
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-008",
        title="Hardcoded EHR, FHIR, or HL7 Gateway Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        hipaa_ref="45 CFR 164.312(d)",
        description=(
            "Hardcoded EHR/FHIR client secrets or HL7 gateway passwords in source code "
            "enable unauthorized access to clinical integration pipelines."
        ),
        remediation="Load EHR/FHIR credentials from a secret manager or HSM-backed private_key_jwt.",
        pattern=re.compile(
            r"(?i)\b(?:FHIR_CLIENT_SECRET|EPIC_CLIENT_SECRET|CERNER_API_KEY|"
            r"HL7_GATEWAY_PASSWORD|EHR_API_TOKEN)\s*[:=]\s*['\"]?[A-Za-z0-9_.:-]{10,}['\"]?"
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-009",
        title="Bypassed Patient Consent or Unaudited Break-the-Glass Access",
        severity="HIGH",
        cwe="CWE-863",
        mitre_attack="T1548",
        hipaa_ref="45 CFR 164.508",
        description=(
            "Bypassing patient consent checks or disabling break-the-glass justification "
            "auditing permits silent unauthorized access to restricted psychiatric/substance records."
        ),
        remediation="Enforce FHIR Consent evaluation and require audited justification for break-the-glass overrides.",
        pattern=re.compile(
            r"(?i)(?:\bbypass_?patient_?consent\s*[:=]\s*true\b|"
            r"\bskip_?consent_?check\s*[:=]\s*true\b|"
            r"\bbreak_?glass_?audit\s*[:=]\s*false\b)"
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-010",
        title="Unrestricted FHIR Bulk Data ($export) Exposure",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre_attack="T1530",
        hipaa_ref="45 CFR 164.312(a)(1)",
        description=(
            "Allowing public or unrestricted FHIR $export jobs enables mass exfiltration "
            "of entire patient populations in NDJSON format."
        ),
        remediation="Restrict FHIR $export to authenticated backend system clients with signed JWTs and signed NDJSON URLs.",
        pattern=re.compile(
            r"(?i)(?:\bbulk_?export_?public\s*[:=]\s*true\b|"
            r"\ballow_?unrestricted_?export\s*[:=]\s*true\b|"
            r"/\$export[^;\n]{0,60}(?:require_?auth\s*=\s*False|auth\s*=\s*None))"
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-011",
        title="Non-Deidentified PHI Shared with Analytics or External AI/Tracking SDKs",
        severity="HIGH",
        cwe="CWE-359",
        mitre_attack="T1567",
        hipaa_ref="45 CFR 164.514(b)",
        description=(
            "Disabling PHI de-identification/redaction or sending raw patient identifiers "
            "to third-party analytics/LLM endpoints violates HIPAA Safe Harbor rules."
        ),
        remediation="Apply HIPAA Safe Harbor 18-identifier de-identification before any analytics or non-BAA LLM call.",
        pattern=re.compile(
            r"(?i)(?:\bsend_?phi_?to_?analytics\s*[:=]\s*true\b|"
            r"\bdeidentify_?phi\s*[:=]\s*false\b|"
            r"\bredact_?phi\s*[:=]\s*false\b|"
            r"\bgtag\s*\([^)\n]*(?:mrn|patient_?ssn|diagnosis))"
        ),
    ),
    HealthcareRule(
        rule_id="HIPAA-012",
        title="Disabled Clinical Session Auto-Logoff or Missing PHI Retention Controls",
        severity="MEDIUM",
        cwe="CWE-613",
        mitre_attack="T1078",
        hipaa_ref="45 CFR 164.312(a)(2)(iii)",
        description=(
            "Disabling automatic session logoff or setting excessive/infinite clinical "
            "session timeouts leaves unattended clinician workstations exposed."
        ),
        remediation="Enforce automatic session logoff (<= 15 minutes idle) and explicit PHI retention policies.",
        pattern=re.compile(
            r"(?i)(?:\bauto_?logoff\s*[:=]\s*false\b|"
            r"\bhipaa_?session_?timeout\s*[:=]\s*(?:0|[2-9]\d{3,})\b|"
            r"\bphi_?retention_?days\s*[:=]\s*0\b)"
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    redacted = line.strip()
    redacted = _CRED_REDACT_RE.sub(r"\1'[REDACTED]'", redacted)
    redacted = _SSN_REDACT_RE.sub("[REDACTED_SSN]", redacted)
    if len(redacted) > 160:
        return redacted[:157] + "..."
    return redacted


def _is_comment_line(line: str, ext: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".rs", ".cs", ".php"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    if ext in {".py", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".rb", ".tf", ".hcl", ".env"}:
        return stripped.startswith("#") or stripped.startswith("//")
    return False


def _score_and_grade(findings: Iterable[HealthcareFinding]) -> tuple[int, str, str, dict[str, int]]:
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

    if counts["CRITICAL"] > 0 or score >= 50:
        posture = "NON_COMPLIANT"
    elif score > 0:
        posture = "NEEDS_REMEDIATION"
    else:
        posture = "COMPLIANT"
    return score, grade, posture, counts


class HealthcareFHIRHIPAAAuditor:
    """Static Red Team auditor for FHIR, HL7, DICOM, and HIPAA PHI data flows."""

    def __init__(self, rules: Iterable[HealthcareRule] = DEFAULT_RULES) -> None:
        self.rules: tuple[HealthcareRule, ...] = tuple(rules)

    def audit_file(self, file_path: str | Path, root: Path | None = None) -> list[HealthcareFinding]:
        path = Path(file_path)
        if not path.is_file():
            return []
        ext = path.suffix.lower()
        rel_path = str(path.relative_to(root)) if root else path.name
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        findings: list[HealthcareFinding] = []
        seen_fingerprints: set[str] = set()
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            if _is_comment_line(raw_line, ext):
                continue
            for rule in self.rules:
                if rule.pattern.search(raw_line):
                    finding = HealthcareFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre_attack=rule.mitre_attack,
                        hipaa_ref=rule.hipaa_ref,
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

    def audit_path(self, target: str | Path) -> HealthcareAuditReport:
        target_path = Path(target)
        findings: list[HealthcareFinding] = []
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

        score, grade, posture, counts = _score_and_grade(findings)
        return HealthcareAuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=findings,
            risk_score=score,
            grade=grade,
            hipaa_posture=posture,
            severity_counts=counts,
        )
