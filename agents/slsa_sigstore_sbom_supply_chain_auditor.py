"""Software Supply Chain, SLSA Provenance, Sigstore/Cosign & SBOM Security Auditor (RT-111).

Pure Python 3 stdlib static security auditor detecting disabled Cosign/Sigstore
verification, unpinned CI actions/floating tags, dependency confusion/lockfile
integrity gaps, hardcoded signing/publish keys, Rekor/Fulcio bypasses,
non-hermetic CI runners, missing SBOM attestations, and unsigned OCI deployments.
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
    r"""(?i)\b(cosign_private_key|gpg_signing_passphrase|pypi_api_token|npm_publish_token|oci_registry_password|sigstore_oidc_secret|artifact_signing_key)['"]?\s*[:=]\s*['"]?([^\s'",;}{]+)['"]?"""
)


@dataclass(frozen=True)
class AuditRule:
    """Declarative static security rule for SLSA, Sigstore, and SBOM supply-chain integrity."""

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
    """Single deduplicated software supply-chain security finding."""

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
    """Aggregated SLSA, Sigstore, and SBOM supply-chain security audit report."""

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
            "auditor": "slsa_sigstore_sbom_supply_chain_auditor",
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
            "# Software Supply Chain, SLSA, Sigstore & SBOM Security Audit Report",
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
            lines.append("No SLSA, Sigstore, SBOM, or supply-chain security findings detected.")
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
                            "name": "SLSASigstoreSBOMSupplyChainAuditor",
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
        rule_id="SLSA-001",
        title="Disabled Cosign, Sigstore, or SLSA Provenance Verification",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1195.002",
        description=(
            "Cryptographic artifact signature or SLSA build provenance verification is "
            "disabled, allowing tampered packages or container images into deployment."
        ),
        remediation=(
            "Enforce Cosign/Sigstore signature and SLSA Level 3 provenance attestation "
            "verification on all build artifacts prior to promotion or deployment."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:cosign_verify_enabled|sigstore_verify_attestation|slsa_provenance_verify)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:skip_artifact_signature)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="SLSA-002",
        title="Unpinned CI Actions, Floating Container Tags, or Remote Script Piping",
        severity="CRITICAL",
        cwe="CWE-829",
        mitre="T1195.002",
        description=(
            "CI/CD workflows reference mutable tags (@main/@master/@latest), allow "
            "floating container image tags, or pipe unverified remote scripts to a shell."
        ),
        remediation=(
            "Pin GitHub Actions to full 40-char commit SHAs, pin container images by "
            "SHA-256 digest, and verify checksums/signatures before executing downloaded scripts."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:allow_floating_image_tags)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:pin_action_sha_required)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(r"""(?i)\buses\s*:\s*['"]?[A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@(?:main|master|latest)\b"""),
            re.compile(r"""(?i)\b(?:curl|wget)\b[^|\n]*\|\s*(?:ba)?sh\b"""),
        ),
    ),
    AuditRule(
        rule_id="SLSA-003",
        title="Dependency Confusion Fallback or Disabled Lockfile Hash Verification",
        severity="CRITICAL",
        cwe="CWE-494",
        mitre="T1195.001",
        description=(
            "Package installation permits public registry fallback for private scopes "
            "or disables lockfile cryptographic hash verification (pip --require-hashes / npm ci)."
        ),
        remediation=(
            "Scope private packages exclusively to internal registries without public "
            "fallback and enforce lockfile hash verification in CI builds."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:allow_public_registry_fallback)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:lockfile_integrity_verify|npm_strict_registry_scope|pip_require_hashes)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="SLSA-004",
        title="Hardcoded Artifact Signing Key, GPG Passphrase, or Registry Publish Token",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Static Cosign/GPG signing keys or PyPI/npm/OCI publish tokens are hardcoded "
            "instead of using keyless OIDC signing or short-lived vault credentials."
        ),
        remediation=(
            "Adopt Sigstore keyless OIDC signing (Fulcio) or KMS-backed signing keys "
            "and use OIDC Trusted Publishing instead of long-lived static registry tokens."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:cosign_private_key|gpg_signing_passphrase|pypi_api_token|npm_publish_token|oci_registry_password|sigstore_oidc_secret|artifact_signing_key)['"]?\s*[:=]\s*['"]?[A-Za-z0-9_\-!@#$%^&*]{6,}['"]?"""
            ),
        ),
        safe_patterns=(
            re.compile(r"""(?i)(?:\$\{|os\.environ|getenv|vault:|secret_ref|kms:|oidc:|<redacted>|changeme|placeholder|example)"""),
        ),
    ),
    AuditRule(
        rule_id="SLSA-005",
        title="Disabled Rekor Transparency Log or Fulcio OIDC Certificate Identity Pinning",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565.001",
        description=(
            "Sigstore Rekor transparency log verification or Fulcio OIDC certificate "
            "identity/issuer pinning is disabled, weakening keyless signing guarantees."
        ),
        remediation=(
            "Keep Rekor transparency log verification enabled and pin exact expected "
            "--certificate-identity and --certificate-oidc-issuer values during cosign verify."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:rekor_tlog_verify|fulcio_identity_pinning|oidc_issuer_verify)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:cosign_skip_tlog_verify)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="SLSA-006",
        title="Non-Hermetic, Persistent, or Over-Privileged CI Build Environment",
        severity="HIGH",
        cwe="CWE-250",
        mitre="T1078",
        description=(
            "Build pipeline runs on non-ephemeral runners, disables hermetic isolation, "
            "or grants broad write-all CI token permissions (violating SLSA Build L2/L3)."
        ),
        remediation=(
            "Use ephemeral, hermetic CI runners with least-privilege scoped OIDC tokens "
            "and block arbitrary outbound network access during build steps."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:hermetic_build_enabled|ephemeral_runner_required)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:ci_token_write_all|allow_unisolated_build_network)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="SLSA-007",
        title="Missing Signed SBOM Generation/Attestation (SPDX / CycloneDX)",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1195.002",
        description=(
            "Software Bill of Materials (SPDX/CycloneDX) generation or cryptographic "
            "SBOM attestation attachment is disabled, obscuring transitive vulnerability exposure."
        ),
        remediation=(
            "Generate SPDX or CycloneDX SBOMs automatically in CI and attach them as "
            "signed in-toto attestations alongside every release artifact."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:sbom_generation_enabled|sbom_attestation_required|cyclonedx_verify|spdx_provenance_attach)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="SLSA-008",
        title="Unauthenticated Artifact Registry Push or Unsigned OCI/Helm Deployment",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "Container/OCI registry permits anonymous pushes, or admission control "
            "(Kyverno/Sigstore Policy Controller/Helm) allows unsigned artifacts to deploy."
        ),
        remediation=(
            "Disable anonymous registry writes and enforce Kubernetes/deployment admission "
            "policies that block unsigned container images and unverified Helm charts."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:oci_registry_anonymous_push|allow_unsigned_container_deploy)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:helm_verify_provenance|kyverno_verify_images)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="SLSA-009",
        title="Disabled Build Provenance Audit Trail or Reproducible Build Verification",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.001",
        description=(
            "Build audit logging, admission-controller verification logs, or "
            "reproducible-build checks are disabled, limiting supply-chain forensics."
        ),
        remediation=(
            "Archive signed SLSA provenance attestations, enable admission-controller "
            "audit logs, and run periodic reproducible-build verification checks."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:build_audit_log_enabled|admission_controller_audit|reproducible_build_check|slsa_attestation_archive)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="SLSA-010",
        title="Disabled TLS Verification on Package Registry, Rekor, or Artifact Mirror",
        severity="MEDIUM",
        cwe="CWE-295",
        mitre="T1557",
        description=(
            "TLS certificate validation is disabled for package registries, Rekor "
            "transparency logs, or artifact mirrors, exposing builds to MitM tampering."
        ),
        remediation=(
            "Enforce strict TLS certificate validation across all package registries, "
            "Sigstore endpoints, and internal artifact mirrors."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:registry_tls_verify|rekor_ssl_verify)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:artifact_mirror_insecure_tls|pip_trusted_host_insecure)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="SLSA-011",
        title="Missing CI Build Timeouts, Artifact Size Caps, or Registry Rate Limits",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre="T1499",
        description=(
            "CI build timeouts, artifact upload size caps, dependency resolution quotas, "
            "or registry rate limits are disabled, risking runner/storage exhaustion."
        ),
        remediation=(
            "Set explicit CI job timeouts, enforce artifact upload quotas, and apply "
            "rate limits on internal package registries."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:ci_build_timeout_enforced|artifact_upload_size_limit|dependency_resolution_quota|registry_rate_limit)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="SLSA-012",
        title="Verbose CI Environment Dumping or Internal Topology Leakage in SBOMs",
        severity="LOW",
        cwe="CWE-200",
        mitre="T1082",
        description=(
            "CI logs dump raw environment variables/debug traces, public builds ship "
            "internal source maps, or SBOMs leak private infrastructure hostnames."
        ),
        remediation=(
            "Disable CI environment dumping and debug secret tracing, scrub internal "
            "hostnames from external SBOMs, and keep source maps private."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:ci_dump_env_vars|sbom_expose_internal_hostnames|build_debug_trace_secrets|publish_source_maps_public)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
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


class SLSASigstoreSBOMSupplyChainAuditor:
    """Static security auditor for SLSA provenance, Sigstore/Cosign, and SBOM pipelines."""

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


def audit_slsa_sigstore_sbom_supply_chain(target: str | Path) -> AuditReport:
    """Convenience entry point to audit a file or directory for SLSA-001..SLSA-012."""
    return SLSASigstoreSBOMSupplyChainAuditor().audit_path(target)


__all__ = [
    "AuditFinding",
    "AuditReport",
    "AuditRule",
    "RULES",
    "SLSASigstoreSBOMSupplyChainAuditor",
    "audit_slsa_sigstore_sbom_supply_chain",
]
