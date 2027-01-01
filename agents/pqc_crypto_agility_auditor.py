"""RT-82: Post-Quantum Cryptography (PQC) Migration, Cryptographic Agility & Key-Lifecycle Security Auditor.

Pure-Python 3 stdlib static auditor for detecting Harvest-Now-Decrypt-Later (HNDL)
quantum-vulnerable cryptography, deprecated ciphers/hashes, static IVs/nonces,
legacy TLS suites, weak KDF parameters, embedded private keys, disabled certificate
validation, and excessive key/certificate lifetimes across application code and configs.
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
        ".mjs",
        ".cjs",
        ".go",
        ".java",
        ".kt",
        ".rs",
        ".rb",
        ".php",
        ".cs",
        ".c",
        ".h",
        ".cpp",
        ".hpp",
        ".sh",
        ".bash",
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
        ".pem",
        ".crt",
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

_PEM_REDACT_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*")
_ASSIGN_REDACT_RE = re.compile(
    r"(?i)(\b(?:iv|nonce|salt|key|secret|password|token)\s*[:=]\s*)(b?['\"][^'\"]{4,}['\"])"
)
_KDF_SALT_REDACT_RE = re.compile(
    r"(?i)(pbkdf2(?:_hmac|Sync)\s*\([^,\n]+,[^,\n]+,\s*)(b?['\"][^'\"]{4,}['\"])"
)


@dataclass(frozen=True)
class PQCRule:
    """Declarative rule definition for PQC & cryptographic agility auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class PQCFinding:
    """Single deduplicated cryptographic security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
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
class PQCAuditReport:
    """Aggregated report returned by PQCCryptoAgilityAuditor."""

    target: str
    files_scanned: int
    findings: list[PQCFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    pqc_readiness: str = "READY"
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "PQCCryptoAgilityAuditor",
            "rule_pack": "RT-82",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "pqc_readiness": self.pqc_readiness,
            "severity_counts": dict(self.severity_counts),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Post-Quantum Cryptography (PQC) & Crypto-Agility Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **PQC Readiness:** **{self.pqc_readiness}**",
            f"- **Findings:** {len(self.findings)} "
            f"(CRITICAL: {self.severity_counts['CRITICAL']}, "
            f"HIGH: {self.severity_counts['HIGH']}, "
            f"MEDIUM: {self.severity_counts['MEDIUM']}, "
            f"LOW: {self.severity_counts['LOW']})",
            "",
        ]
        if not self.findings:
            lines.append("No cryptographic agility or post-quantum migration risks detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Summary |",
                "|---|---|---|---|---|---|",
            ]
        )
        for finding in self.findings:
            loc = f"`{finding.file_path}:{finding.line_number}`"
            lines.append(
                f"| `{finding.rule_id}` | **{finding.severity}** | {finding.cwe} | "
                f"{finding.mitre_attack} | {loc} | {finding.title} |"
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
                            "name": "cyber-audit-agent/PQCCryptoAgilityAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


DEFAULT_RULES: tuple[PQCRule, ...] = (
    PQCRule(
        rule_id="PQC-001",
        title="Quantum-Vulnerable RSA Key Size (< 3072-bit)",
        severity="HIGH",
        cwe="CWE-327",
        mitre_attack="T1600",
        description=(
            "RSA keys of 1024 or 2048 bits are vulnerable to Harvest-Now-Decrypt-Later (HNDL) "
            "quantum attacks (Shor's algorithm) and fail NIST post-quantum transition baselines."
        ),
        remediation=(
            "Adopt hybrid post-quantum key encapsulation (X25519MLKEM768 / NIST FIPS 203 ML-KEM) "
            "and ML-DSA (FIPS 204) for signatures; if classical RSA is temporarily required, "
            "enforce >= 3072-bit keys behind a crypto-agile abstraction."
        ),
        pattern=re.compile(
            r"(?i)\b(?:RSA\.generate\s*\(\s*(?:512|1024|2048)\b|"
            r"generate_private_key\s*\([^)]*key_size\s*=\s*(?:512|1024|2048)\b|"
            r"openssl\s+genrsa(?:\s+-[a-z0-9-]+)*\s+(?:512|1024|2048)\b|"
            r"(?:rsa_bits|modulusLength|rsa_key_size)\s*[:=]\s*(?:512|1024|2048)\b)"
        ),
    ),
    PQCRule(
        rule_id="PQC-002",
        title="Legacy / Weak Asymmetric Curve or Small DH/DSA Parameters",
        severity="HIGH",
        cwe="CWE-327",
        mitre_attack="T1600",
        description=(
            "Deprecated DSA, small Diffie-Hellman groups (< 2048-bit), or weak NIST/SECG curves "
            "(<= 224-bit) expose key exchanges and signatures to classical and quantum breaks."
        ),
        remediation=(
            "Replace DSA/weak curves with hybrid PQC key exchange (ML-KEM-768 + X25519) "
            "and ML-DSA-65 / Ed25519 signatures."
        ),
        pattern=re.compile(
            r"(?i)\b(?:DSA\.generate\s*\(|dsa\.generate_private_key\s*\(|"
            r"SECP(?:160|192|224)[KR]1|prime192v1|"
            r"getDiffieHellman\s*\(\s*['\"]modp[125]['\"]\s*\)|"
            r"openssl\s+dhparam(?:\s+-[a-z0-9-]+)*\s+(?:512|1024)\b)"
        ),
    ),
    PQCRule(
        rule_id="PQC-003",
        title="Broken or Deprecated Symmetric Cipher (RC4, DES, 3DES, Blowfish)",
        severity="CRITICAL",
        cwe="CWE-327",
        mitre_attack="T1557",
        description=(
            "RC4, DES, 3DES, and Blowfish suffer from known key-recovery, Sweet32 64-bit block "
            "collisions, and bias attacks and are non-compliant with modern cryptographic baselines."
        ),
        remediation="Migrate immediately to authenticated 256-bit ciphers (AES-256-GCM or ChaCha20-Poly1305).",
        pattern=re.compile(
            r"(?i)\b(?:ARC4\.new|DES\.new|DES3\.new|Blowfish\.new|"
            r"algorithms\.(?:TripleDES|Blowfish|ARC4)\b|"
            r"createCipher(?:iv)?\s*\(\s*['\"](?:rc4|des|des-ede3|3des|bf-cbc|blowfish)[^'\"]*['\"]|"
            r"Cipher\.getInstance\s*\(\s*['\"](?:DES|DESede|RC4|Blowfish)[^'\"]*['\"])"
        ),
    ),
    PQCRule(
        rule_id="PQC-004",
        title="Insecure ECB Block Cipher Mode",
        severity="HIGH",
        cwe="CWE-327",
        mitre_attack="T1557",
        description=(
            "Electronic Codebook (ECB) mode leaks plaintext block patterns and provides no "
            "integrity protection or semantic security."
        ),
        remediation="Use an AEAD mode such as AES-256-GCM or ChaCha20-Poly1305 with a unique random nonce.",
        pattern=re.compile(
            r"(?i)(?:\bMODE_ECB\b|\bmodes\.ECB\s*\(|\bCipherMode\.ECB\b|"
            r"['\"]aes-(?:128|192|256)-ecb['\"]|"
            r"['\"]AES/ECB/(?:PKCS5Padding|NoPadding)['\"])"
        ),
    ),
    PQCRule(
        rule_id="PQC-005",
        title="Broken Cryptographic Hash (MD5 or SHA-1)",
        severity="HIGH",
        cwe="CWE-328",
        mitre_attack="T1552",
        description=(
            "MD5 and SHA-1 are vulnerable to practical collision and chosen-prefix attacks, "
            "compromising signatures, integrity checks, and HMAC/token derivation."
        ),
        remediation="Upgrade to SHA-256, SHA-384, SHA-512, or SHA3-256/SHA3-384.",
        pattern=re.compile(
            r"(?i)\b(?:hashlib\.(?:md5|sha1)\s*\(|(?:MD5|SHA1)\.new\s*\(|"
            r"hashes\.(?:MD5|SHA1)\s*\(|"
            r"createHash\s*\(\s*['\"](?:md5|sha1|sha-1)['\"]\s*\)|"
            r"MessageDigest\.getInstance\s*\(\s*['\"](?:MD5|SHA-?1)['\"]\s*\)|"
            r"HMAC-(?:MD5|SHA1)\b)"
        ),
    ),
    PQCRule(
        rule_id="PQC-006",
        title="Static or Hardcoded Cryptographic IV / Nonce",
        severity="CRITICAL",
        cwe="CWE-329",
        mitre_attack="T1557",
        description=(
            "Reusing a static or hardcoded IV/nonce in GCM, CTR, or CBC breaks confidentiality "
            "and enables keystream recovery or authentication tag forgery."
        ),
        remediation="Generate a fresh CSPRNG nonce per encryption operation (e.g., os.urandom(12) for AES-GCM).",
        pattern=re.compile(
            r"(?i)(?:\b(?:iv|nonce)\s*[:=]\s*b?['\"][0-9a-zA-Z+/=_\\x-]{8,}['\"]|"
            r"\b(?:iv|nonce)\s*[:=]\s*(?:bytes\(\s*(?:12|16)\s*\)|b['\"]\\x00['\"]\s*\*\s*(?:12|16))|"
            r"IvParameterSpec\s*\(\s*['\"][^'\"]+['\"])"
        ),
    ),
    PQCRule(
        rule_id="PQC-007",
        title="Legacy TLS Protocol or Non-Forward-Secret Static RSA Cipher Suite",
        severity="HIGH",
        cwe="CWE-757",
        mitre_attack="T1557",
        description=(
            "SSLv2/SSLv3/TLS 1.0/TLS 1.1 and static TLS_RSA_WITH_* suites lack Perfect Forward "
            "Secrecy and expose recorded traffic to immediate downgrade and HNDL decryption."
        ),
        remediation="Enforce TLS 1.3 minimum with ephemeral hybrid PQC key exchange (X25519MLKEM768).",
        pattern=re.compile(
            r"(?i)(?:\b(?:SSLv2|SSLv3|PROTOCOL_TLSv1(?:_1)?|TLSv1\.0|TLSv1\.1)\b|"
            r"\bTLS_RSA_WITH_[A-Z0-9_]+\b|"
            r"ssl_protocols\s+[^;\n]*\bTLSv1(?:\.1)?\b|"
            r"min_tls_version\s*[:=]\s*['\"]?(?:1\.0|1\.1|TLSv1(?:\.1)?)['\"]?)"
        ),
    ),
    PQCRule(
        rule_id="PQC-008",
        title="Weak Password KDF Iterations or Static Salt",
        severity="HIGH",
        cwe="CWE-916",
        mitre_attack="T1110.002",
        description=(
            "Low PBKDF2 iteration counts (< 100,000) or hardcoded salts allow rapid offline "
            "GPU/ASIC password cracking and rainbow-table precomputation."
        ),
        remediation="Use Argon2id or PBKDF2-HMAC-SHA256 with >= 600,000 iterations and a unique 16-byte CSPRNG salt.",
        pattern=re.compile(
            r"(?i)(?:pbkdf2(?:_hmac|Sync)\s*\([^)\n]*,\s*(?:[1-9]\d{0,4})\b|"
            r"PBKDF2HMAC\s*\([^)\n]*iterations\s*=\s*(?:[1-9]\d{0,4})\b|"
            r"\bsalt\s*[:=]\s*b?['\"][A-Za-z0-9_./+=-]{4,}['\"])"
        ),
    ),
    PQCRule(
        rule_id="PQC-009",
        title="Embedded Private Key Material (PEM / PKCS#8 / SSH)",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.004",
        description=(
            "Raw private key headers embedded in source code or configuration files expose "
            "long-term identity and decryption keys to anyone with repository read access."
        ),
        remediation="Revoke and rotate the exposed key immediately; store private keys in HSM/KMS or Vault.",
        pattern=re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
        ),
    ),
    PQCRule(
        rule_id="PQC-010",
        title="Grover-Weakened 128-Bit Symmetric Cipher Configuration",
        severity="MEDIUM",
        cwe="CWE-326",
        mitre_attack="T1600",
        description=(
            "128-bit symmetric keys drop to ~64-bit effective security against Grover's quantum "
            "search algorithm; NIST CNSA 2.0 recommends 256-bit symmetric keys for long-lived data."
        ),
        remediation="Upgrade symmetric encryption to AES-256-GCM or ChaCha20-Poly1305 (256-bit keys).",
        pattern=re.compile(
            r"(?i)(?:['\"]aes-128-(?:gcm|cbc|ctr)['\"]|\bAES_128_(?:GCM|CBC)\b|"
            r"\b(?:aes|cipher|symmetric)[^;\n]{0,40}\b(?:key_size|key_bits)\s*[:=]\s*128\b)"
        ),
    ),
    PQCRule(
        rule_id="PQC-011",
        title="Disabled TLS Certificate or Hostname Verification",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        description=(
            "Disabling X.509 certificate or hostname validation neutralizes TLS authentication "
            "and enables trivial man-in-the-middle interception regardless of PQC cipher strength."
        ),
        remediation="Enforce strict certificate and hostname verification (ssl.CERT_REQUIRED, verify=True).",
        pattern=re.compile(
            r"(?i)(?:\bCERT_NONE\b|\bInsecureSkipVerify\s*:\s*true\b|"
            r"\brejectUnauthorized\s*:\s*false\b|\bcheck_hostname\s*=\s*False\b|"
            r"\bverify\s*=\s*False\b)"
        ),
    ),
    PQCRule(
        rule_id="PQC-012",
        title="Excessive Certificate/Key Lifetime or Disabled Key Rotation",
        severity="MEDIUM",
        cwe="CWE-324",
        mitre_attack="T1552",
        description=(
            "Certificates valid for > 398 days or KMS keys with automatic rotation disabled "
            "extend the blast radius of key compromise and impede rapid PQC algorithm migration."
        ),
        remediation="Cap certificate validity to <= 90 days (automated ACME/SPIFFE) and enable automatic KMS key rotation.",
        pattern=re.compile(
            r"(?i)(?:\b(?:validity_days|cert_days|key_lifetime_days)\s*[:=]\s*(?:[4-9]\d{2}|[1-9]\d{3,})\b|"
            r"openssl\s+req\b[^;\n]*-days\s+(?:[4-9]\d{2}|[1-9]\d{3,})\b|"
            r"\b(?:enable_key_rotation|auto_rotate|key_rotation_enabled)\s*[:=]\s*false\b)"
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    redacted = line.strip()
    redacted = _PEM_REDACT_RE.sub("-----BEGIN [REDACTED PRIVATE KEY]-----", redacted)
    redacted = _ASSIGN_REDACT_RE.sub(r"\1'[REDACTED]'", redacted)
    redacted = _KDF_SALT_REDACT_RE.sub(r"\1'[REDACTED]'", redacted)
    if len(redacted) > 160:
        return redacted[:157] + "..."
    return redacted


def _is_comment_line(line: str, ext: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if ext in {".c", ".h", ".cpp", ".hpp", ".js", ".ts", ".mjs", ".cjs", ".go", ".java", ".kt", ".rs", ".cs", ".php"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    if ext in {".py", ".sh", ".bash", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".rb", ".tf", ".hcl"}:
        return stripped.startswith("#") or stripped.startswith("//")
    return False


def _score_and_grade(findings: Iterable[PQCFinding]) -> tuple[int, str, str, dict[str, int]]:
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
        readiness = "AT_RISK"
    elif counts["HIGH"] > 0 or score > 0:
        readiness = "TRANSITIONAL"
    else:
        readiness = "READY"
    return score, grade, readiness, counts


class PQCCryptoAgilityAuditor:
    """Static Red Team auditor for Post-Quantum Cryptography & key-lifecycle readiness."""

    def __init__(self, rules: Iterable[PQCRule] = DEFAULT_RULES) -> None:
        self.rules: tuple[PQCRule, ...] = tuple(rules)

    def audit_file(self, file_path: str | Path, root: Path | None = None) -> list[PQCFinding]:
        path = Path(file_path)
        if not path.is_file():
            return []
        ext = path.suffix.lower()
        rel_path = str(path.relative_to(root)) if root else path.name
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        findings: list[PQCFinding] = []
        seen_fingerprints: set[str] = set()
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            if _is_comment_line(raw_line, ext):
                continue
            for rule in self.rules:
                if rule.pattern.search(raw_line):
                    finding = PQCFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre_attack=rule.mitre_attack,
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

    def audit_path(self, target: str | Path) -> PQCAuditReport:
        target_path = Path(target)
        findings: list[PQCFinding] = []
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

        score, grade, readiness, counts = _score_and_grade(findings)
        return PQCAuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=findings,
            risk_score=score,
            grade=grade,
            pqc_readiness=readiness,
            severity_counts=counts,
        )
