"""RT-100: Post-Quantum Cryptography (PQC) Readiness, Harvest-Now-Decrypt-Later (HNDL), Hybrid TLS/KEX & Cryptographic Agility Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for NIST FIPS 203/204/205 PQC
readiness (ML-KEM, ML-DSA, SLH-DSA), hybrid TLS 1.3 key exchange, legacy
asymmetric/symmetric cipher exposure, broken draft PQC algorithms (SIKE/SIDH/
Rainbow), cryptographic agility, and CBOM telemetry configurations.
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
        "nginx.conf",
        "openssl.cnf",
        "sshd_config",
        "haproxy.cfg",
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
    r"(?i)(\b(?:ml_?dsa_?private_?key|ml_?kem_?secret_?key|pqc_?signing_?seed|"
    r"hsm_?master_?key|hybrid_?private_?key)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class PostQuantumRule:
    """Declarative rule definition for PQC readiness & cryptographic agility auditing."""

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
class PostQuantumFinding:
    """Single deduplicated security finding emitted by PostQuantumCryptoAgilityAuditor."""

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
class PostQuantumAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[PostQuantumFinding] = field(default_factory=list)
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
            "# Post-Quantum Cryptography (PQC) Readiness & Cryptographic Agility Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No Post-Quantum Cryptography or cryptographic agility issues detected.")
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
                            "name": "cyber-audit-agent/PostQuantumCryptoAgilityAuditor",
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


DEFAULT_RULES: tuple[PostQuantumRule, ...] = (
    PostQuantumRule(
        rule_id="PQC-001",
        title="Deprecated Legacy Asymmetric or Stream Cipher (RSA-1024 / DSA / RC4 / 3DES)",
        severity="CRITICAL",
        cwe="CWE-327",
        mitre="T1600",
        description=(
            "Configuration or code uses cryptographically broken or classically weak "
            "algorithms (RSA-1024, DSA, DH-1024, RC4, 3DES) that fail both classical "
            "and post-quantum baselines."
        ),
        remediation=(
            "Migrate to NIST FIPS 203/204 hybrid algorithms (X25519MLKEM768, ML-DSA-65) "
            "and modern AEAD ciphers (AES-256-GCM / ChaCha20-Poly1305)."
        ),
        patterns=(
            _compile(r"\b(?:rsa[-_]?1024|dh[-_]?1024|dsa[-_]?1024|rc4|3des|des-ede3)\b"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-002",
        title="Insufficient Asymmetric Key Size (< 3072-bit RSA or Weak ECC Curve)",
        severity="HIGH",
        cwe="CWE-326",
        mitre="T1600",
        description=(
            "Key generation or TLS profile specifies RSA key sizes under 3072 bits "
            "(e.g., 1024/2048) or weak ECC curves (secp192r1, secp224r1, prime192v1)."
        ),
        remediation=(
            "Use >= 3072-bit RSA or P-384/X25519 paired with ML-KEM-768/1024 hybrid "
            "key encapsulation for long-lived identities."
        ),
        patterns=(
            _compile(r"\b(?:rsa_?key_?size|key_?bits|modulus_?length)\s*[:=]\s*(?:512|1024|2048)\b"),
            _compile(r"\b(?:secp192r1|secp224r1|prime192v1|nistp192|nistp224)\b"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-003",
        title="Hybrid Post-Quantum Key Exchange (ML-KEM / Kyber) Explicitly Disabled",
        severity="HIGH",
        cwe="CWE-327",
        mitre="T1040",
        description=(
            "TLS 1.3 or VPN configuration explicitly disables hybrid post-quantum key "
            "exchange (X25519MLKEM768 / PQC KEX), leaving recorded sessions exposed to "
            "Harvest-Now-Decrypt-Later (HNDL) adversaries."
        ),
        remediation=(
            "Enable hybrid post-quantum key agreement (X25519MLKEM768 / SecP256r1MLKEM768) "
            "in TLS 1.3 and SSH (sntrup761x25519 / mlkem768x25519-sha256)."
        ),
        patterns=(
            _compile(r"\b(?:pqc_hybrid_kex|enable_mlkem_kex|tls_pqc_enabled|ssh_pqc_kex)\s*[:=]\s*false\b"),
            _compile(r"\bdisable_post_quantum_kex\s*[:=]\s*true\b"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-004",
        title="Legacy TLS 1.0/1.1 or Static RSA Key Exchange Without Perfect Forward Secrecy",
        severity="CRITICAL",
        cwe="CWE-327",
        mitre="T1040",
        description=(
            "Server allows TLS 1.0/1.1 or static RSA key exchange without ephemeral "
            "PFS, enabling retroactive decryption of captured traffic once a server "
            "key is compromised or broken."
        ),
        remediation=(
            "Enforce TLS 1.3 only with ephemeral hybrid post-quantum key exchange and "
            "disable all static RSA cipher suites."
        ),
        patterns=(
            _compile(r"\b(?:tlsv1\.0|tlsv1\.1|tls_?1_0|tls_?1_1|sslv3)\b"),
            _compile(r"\bTLS_RSA_WITH_[A-Z0-9_]+\b"),
            _compile(r"\bperfect_forward_secrecy\s*[:=]\s*false\b"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-005",
        title="Weak Collision-Prone Hash Algorithm (MD5 / SHA-1) in Signatures or KDFs",
        severity="HIGH",
        cwe="CWE-328",
        mitre="T1600",
        description=(
            "Cryptographic signing, certificate issuance, or key derivation relies on "
            "MD5 or SHA-1, which are classically broken and provide inadequate "
            "collision resistance."
        ),
        remediation=(
            "Use SHA-256, SHA-384, SHA-512, or SHA3/SHAKE256 for all signatures, "
            "certificates, and key derivation functions."
        ),
        patterns=(
            _compile(r"\b(?:signature_?hash|cert_?digest|kdf_?hash|hmac_?algo)\s*[:=]\s*['\"]?(?:md5|sha-?1)['\"]?"),
            _compile(r"\b(?:sha1WithRSAEncryption|md5WithRSAEncryption)\b"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-006",
        title="Hardcoded PQC / Hybrid Private Key, ML-DSA Seed, or HSM Master Key",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext ML-DSA private key, ML-KEM secret key, PQC signing seed, or "
            "HSM master key is hardcoded in source code or configuration."
        ),
        remediation=(
            "Store PQC and hybrid private keys inside a FIPS 140-3 HSM or KMS and "
            "inject runtime references via environment/secret managers."
        ),
        patterns=(
            _compile(
                r"\b(?:ml_?dsa_?private_?key|ml_?kem_?secret_?key|pqc_?signing_?seed|"
                r"hsm_?master_?key|hybrid_?private_?key)\s*[:=]\s*"
                r"['\"]?[^\s'\",;}{]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-007",
        title="Broken or Unauthenticated Symmetric Cipher Mode (AES-ECB / DES / Blowfish)",
        severity="HIGH",
        cwe="CWE-327",
        mitre="T1600",
        description=(
            "Code or config uses ECB mode, DES, or Blowfish, leaking plaintext "
            "structure and lacking authenticated encryption integrity."
        ),
        remediation=(
            "Replace with AES-256-GCM or ChaCha20-Poly1305 authenticated encryption "
            "with unique 96-bit nonces."
        ),
        patterns=(
            _compile(r"\b(?:aes[-_]?128[-_]?ecb|aes[-_]?256[-_]?ecb|MODE_ECB|cipher_mode\s*[:=]\s*['\"]?ecb['\"]?|blowfish)\b"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-008",
        title="Long-Term Archive Encryption Below Grover-Safe 256-bit Symmetric Threshold",
        severity="HIGH",
        cwe="CWE-326",
        mitre="T1600",
        description=(
            "Long-term archival or PQC-targeted data-at-rest configuration uses "
            "128-bit symmetric keys instead of Grover-resilient 256-bit keys."
        ),
        remediation=(
            "Upgrade archival and long-retention data-at-rest encryption to "
            "AES-256-GCM or ChaCha20-Poly1305 (256-bit symmetric keys)."
        ),
        patterns=(
            _compile(r"\b(?:archive_cipher|long_term_cipher|pqc_symmetric_cipher)\s*[:=]\s*['\"]?aes[-_]?128"),
            _compile(r"\b(?:archive_key_bits|pqc_symmetric_bits)\s*[:=]\s*128\b"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-009",
        title="Broken or Unstandardized Pre-FIPS Draft PQC Algorithm (SIKE / SIDH / Rainbow)",
        severity="HIGH",
        cwe="CWE-327",
        mitre="T1600",
        description=(
            "Configuration references cryptographically broken NIST PQC round "
            "candidates (SIKE, SIDH, Rainbow, GeMSS) or non-standard draft variants."
        ),
        remediation=(
            "Migrate immediately to finalized NIST standards: ML-KEM (FIPS 203), "
            "ML-DSA (FIPS 204), and SLH-DSA (FIPS 205)."
        ),
        patterns=(
            _compile(r"\b(?:sike[-_]?p(?:434|503|610|751)|sidh[-_]?p\d+|rainbow[-_]?classic|gemss[-_]?\d+|kyber512[-_]?90s)\b"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-010",
        title="Disabled Cryptographic Agility or Hard-Pinned Non-Negotiable Algorithm",
        severity="MEDIUM",
        cwe="CWE-1104",
        mitre="T1600",
        description=(
            "Service disables cryptographic agility or algorithm negotiation, "
            "preventing rapid rotation to PQC standards without breaking clients."
        ),
        remediation=(
            "Enable algorithm negotiation, versioned key envelopes, and declarative "
            "crypto policy profiles for seamless PQC migration."
        ),
        patterns=(
            _compile(r"\b(?:crypto_agility_enabled|allow_cipher_negotiation|pqc_algorithm_agility)\s*[:=]\s*false\b"),
            _compile(r"\bpin_legacy_algorithm\s*[:=]\s*true\b"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-011",
        title="Non-Cryptographic PRNG Used for Key, Nonce, or PQC Seed Generation",
        severity="HIGH",
        cwe="CWE-330",
        mitre="T1552",
        description=(
            "Predictable non-cryptographic PRNG (random.random, Math.random, mt_rand) "
            "is used in key, nonce, IV, or PQC seed generation."
        ),
        remediation=(
            "Use OS CSPRNGs (secrets.token_bytes, os.urandom, crypto.randomBytes, "
            "or hardware DRBG) for all cryptographic material."
        ),
        patterns=(
            _compile(r"\b(?:key|nonce|iv|seed|salt)\w*\s*=\s*(?:random\.(?:random|randint|getrandbits)|Math\.random|mt_rand)\s*\("),
            _compile(r"\bcsprng_enabled\s*[:=]\s*false\b"),
        ),
    ),
    PostQuantumRule(
        rule_id="PQC-012",
        title="Disabled Cryptographic Bill of Materials (CBOM) or PQC Telemetry Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Cryptographic inventory (CBOM) generation, TLS handshake cipher logging, "
            "or PQC migration telemetry is explicitly disabled."
        ),
        remediation=(
            "Enable automated CBOM discovery, TLS negotiated-group telemetry, and "
            "certificate algorithm expiry auditing."
        ),
        patterns=(
            _compile(r"\b(?:cbom_inventory_enabled|pqc_telemetry_enabled|tls_cipher_audit_log)\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive PQC/hybrid private keys or HSM secrets in evidence snippets."""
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


class PostQuantumCryptoAgilityAuditor:
    """Static Red Team auditor for Post-Quantum Cryptography readiness & crypto agility."""

    def __init__(
        self,
        rules: Iterable[PostQuantumRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[PostQuantumRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        return path.name.lower() in SUPPORTED_FILENAMES

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[PostQuantumFinding]:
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
        findings: list[PostQuantumFinding] = []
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
                    finding = PostQuantumFinding(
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

    def audit_directory(self, target_dir: str | Path) -> PostQuantumAuditReport:
        """Recursively audit a directory and produce a scored PostQuantumAuditReport."""
        root = Path(target_dir)
        all_findings: list[PostQuantumFinding] = []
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
        return PostQuantumAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
