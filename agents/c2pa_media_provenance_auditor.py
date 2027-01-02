"""RT-104: Digital Media Provenance, C2PA Content Credentials, Watermarking & Anti-Tampering Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for C2PA Content Credentials
pipelines, claim-generator signing, X.509 trust-list anchoring, RFC 3161 TSA
timestamping, hard-binding asset hashes, transcoding metadata preservation,
invisible watermark verification, SSRF-safe remote manifests, and tamper logs.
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
        ".js",
        ".ts",
        ".tsx",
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
        "c2pa.yaml",
        "c2pa.json",
        "provenance_policy.yaml",
        "watermark_config.json",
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
    r"(?i)(\b(?:c2pa_?signing_?private_?key|c2pa_?cert_?key_?pass|watermark_?secret_?key|"
    r"provenance_?kms_?secret|tsa_?api_?secret)['\"]?\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class C2paProvenanceRule:
    """Declarative rule definition for C2PA & media provenance security auditing."""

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
class C2paProvenanceFinding:
    """Single deduplicated security finding emitted by C2paMediaProvenanceAuditor."""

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
class C2paProvenanceAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[C2paProvenanceFinding] = field(default_factory=list)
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
            "# Digital Media Provenance, C2PA Content Credentials & Watermarking Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No C2PA media provenance or watermarking security issues detected.")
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
                            "name": "cyber-audit-agent/C2paMediaProvenanceAuditor",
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


DEFAULT_RULES: tuple[C2paProvenanceRule, ...] = (
    C2paProvenanceRule(
        rule_id="C2PA-001",
        title="C2PA Manifest COSE Signature Verification Disabled or Unsigned Media Accepted",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1553",
        description=(
            "Media ingestion or verification pipeline skips C2PA COSE cryptographic "
            "signature verification or accepts unsigned manifests as trusted."
        ),
        remediation=(
            "Enforce strict C2PA COSE signature validation on every verified asset "
            "and reject manifests with missing or invalid cryptographic signatures."
        ),
        patterns=(
            _compile(r"\bverify_c2pa_signature['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:allow_unsigned_c2pa_manifest|skip_provenance_check)['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-002",
        title="Disabled C2PA X.509 Trust-List Anchoring or Revocation Verification",
        severity="CRITICAL",
        cwe="CWE-295",
        mitre="T1553.004",
        description=(
            "Verifier skips C2PA trust-list anchoring, accepts self-signed claim "
            "certificates, or ignores OCSP/CRL certificate revocation checks."
        ),
        remediation=(
            "Anchor verification to the official C2PA Trust List (or curated private "
            "CA anchors) and enforce OCSP/CRL revocation status checks."
        ),
        patterns=(
            _compile(r"\bc2pa_verify_trust_list['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:allow_self_signed_c2pa_cert|ignore_c2pa_cert_revocation)['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-003",
        title="C2PA Hard-Binding Asset Hash Verification Disabled",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565.001",
        description=(
            "Pipeline skips hard-binding (c2pa.hash.data / bmff) verification, "
            "allowing tampered pixels/audio to carry a stolen valid C2PA manifest."
        ),
        remediation=(
            "Verify hard-binding cryptographic hashes across the full media container "
            "and fail closed on any byte-range mismatch."
        ),
        patterns=(
            _compile(r"\bverify_hard_binding_hash['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_modified_asset_hash['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-004",
        title="Hardcoded C2PA Signing Private Key, Cert Passphrase, or Watermark Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext C2PA claim-generator signing key, certificate passphrase, "
            "or invisible watermark master key is hardcoded in source or config."
        ),
        remediation=(
            "Store C2PA signing keys in a FIPS 140-3 HSM or Cloud KMS and rotate "
            "and revoke any exposed signing certificates immediately."
        ),
        patterns=(
            _compile(
                r"\b(?:c2pa_?signing_?private_?key|c2pa_?cert_?key_?pass|watermark_?secret_?key|"
                r"provenance_?kms_?secret|tsa_?api_?secret)['\"]?\s*[:=]\s*"
                r"['\"]?[^\s'\",;}{]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-005",
        title="C2PA Content Credentials Stripped During Media Upload or Transcoding",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1036",
        description=(
            "Media transcoder or CDN strips JUMBF/C2PA provenance chunks on upload, "
            "destroying chain-of-custody verification for downstream consumers."
        ),
        remediation=(
            "Preserve JUMBF Content Credentials across transcoding/resizing and "
            "emit a new signed C2PA derivative manifest recording the edit action."
        ),
        patterns=(
            _compile(r"\b(?:strip_c2pa_metadata|drop_provenance_chunks)['\"]?\s*[:=]\s*true\b"),
            _compile(r"\bpreserve_content_credentials['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-006",
        title="Weak Hash or Signing Algorithm (MD5 / SHA-1 / RSA-1024) in C2PA Claims",
        severity="HIGH",
        cwe="CWE-327",
        mitre="T1600",
        description=(
            "C2PA claim generator specifies deprecated MD5, SHA-1, or RSA-1024 "
            "algorithms that violate the C2PA technical specification."
        ),
        remediation=(
            "Use C2PA-compliant ES256/ES384/PS256/Ed25519 signatures with SHA-256 "
            "or SHA-384 asset digests."
        ),
        patterns=(
            _compile(r"\b(?:c2pa_hash_algo|c2pa_digest)['\"]?\s*[:=]\s*['\"]?(?:md5|sha-?1)['\"]?"),
            _compile(r"\bc2pa_signing_alg['\"]?\s*[:=]\s*['\"]?(?:rs1024|rsa1024|sha1)['\"]?"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-007",
        title="RFC 3161 Trusted Timestamping Authority (TSA) Verification Disabled",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1553",
        description=(
            "C2PA signing or verification disables RFC 3161 trusted timestamps, "
            "preventing validation of signing-time certificate validity after expiry."
        ),
        remediation=(
            "Require RFC 3161 timestamps from a trusted TSA in every C2PA COSE "
            "signature and verify timestamp tokens during ingestion."
        ),
        patterns=(
            _compile(r"\b(?:c2pa_require_tsa_timestamp|verify_rfc3161_timestamp)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-008",
        title="Invisible Watermark Verification or AI-Generated Disclosure Assertion Disabled",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1036",
        description=(
            "Generative media pipeline disables durable watermark checks or "
            "bypasses mandatory AI-generated provenance disclosure assertions."
        ),
        remediation=(
            "Embed and verify both C2PA digitalSourceType AI-disclosure assertions "
            "and durable invisible watermarks on synthetic media outputs."
        ),
        patterns=(
            _compile(r"\b(?:watermark_verification_enabled|require_ai_disclosure_assertion)['\"]?\s*[:=]\s*false\b"),
            _compile(r"\bbypass_synthetic_media_label['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-009",
        title="Cleartext HTTP Remote Manifest Store or TSA Endpoint / TLS Disabled",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "C2PA client fetches remote manifests or contacts a TSA over cleartext "
            "HTTP or disables TLS certificate verification."
        ),
        remediation=(
            "Enforce HTTPS with strict TLS certificate validation for all remote "
            "C2PA manifest repositories and RFC 3161 TSA endpoints."
        ),
        patterns=(
            _compile(r"\bprovenance_tls_verify['\"]?\s*[:=]\s*false\b"),
            _compile(r"\b(?:c2pa_remote_manifest_url|c2pa_tsa_url)['\"]?\s*[:=]\s*['\"]http://(?!localhost|127\.0\.0\.1)"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-010",
        title="Unbounded Remote C2PA Manifest Fetching (SSRF / Resource Exhaustion Risk)",
        severity="HIGH",
        cwe="CWE-918",
        mitre="T1090",
        description=(
            "Verifier fetches arbitrary remote C2PA manifest URLs without blocking "
            "private IPs/metadata addresses or bounding manifest payload size."
        ),
        remediation=(
            "Restrict remote manifest fetches to an HTTPS allowlist, block RFC1918 "
            "and cloud metadata IPs, and cap maximum manifest download bytes."
        ),
        patterns=(
            _compile(r"\b(?:allow_untrusted_remote_manifest_fetch|c2pa_fetch_private_ips)['\"]?\s*[:=]\s*true\b"),
            _compile(r"\bc2pa_max_manifest_bytes['\"]?\s*[:=]\s*(?:0|-1)\b"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-011",
        title="Missing C2PA Ingredient / Edit-History Lineage Validation",
        severity="MEDIUM",
        cwe="CWE-345",
        mitre="T1565",
        description=(
            "Pipeline skips validation of parent ingredient manifests or allows "
            "broken edit-history chains in composite/derivative media assets."
        ),
        remediation=(
            "Recursively validate C2PA ingredient manifests and flag assets with "
            "broken or unverified edit-history lineage."
        ),
        patterns=(
            _compile(r"\bverify_c2pa_ingredients['\"]?\s*[:=]\s*false\b"),
            _compile(r"\ballow_broken_edit_lineage['\"]?\s*[:=]\s*true\b"),
        ),
    ),
    C2paProvenanceRule(
        rule_id="C2PA-012",
        title="Disabled Provenance Verification, Tamper-Alert, or C2PA Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "C2PA signature/hash verification failures, watermark tampering alerts, "
            "or provenance audit logs are explicitly disabled."
        ),
        remediation=(
            "Enable structured, immutable audit logging for all C2PA verification "
            "outcomes, trust-list failures, and watermark tamper detections."
        ),
        patterns=(
            _compile(r"\b(?:c2pa_audit_log_enabled|log_provenance_failures|watermark_tamper_audit)['\"]?\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive C2PA signing keys or watermark secrets in evidence snippets."""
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


class C2paMediaProvenanceAuditor:
    """Static Red Team auditor for Digital Media Provenance, C2PA & Watermarking."""

    def __init__(
        self,
        rules: Iterable[C2paProvenanceRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[C2paProvenanceRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        return path.name.lower() in SUPPORTED_FILENAMES

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[C2paProvenanceFinding]:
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
        findings: list[C2paProvenanceFinding] = []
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
                    finding = C2paProvenanceFinding(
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

    def audit_directory(self, target_dir: str | Path) -> C2paProvenanceAuditReport:
        """Recursively audit a directory and produce a scored C2paProvenanceAuditReport."""
        root = Path(target_dir)
        all_findings: list[C2paProvenanceFinding] = []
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
        return C2paProvenanceAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
