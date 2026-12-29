"""RT-23: Cryptography, JWT & Auth Implementation Auditor.

Offline, Docker-free, stdlib-only static analyzer (AST + JWT structural inspector) for:
- JWT misuse in Python code (`verify_signature: False`, `verify=False`, missing `algorithms=`, `alg: none`, hardcoded short signing keys)
- Weak/broken cryptographic hashes & ciphers (`md5`, `sha1`, `DES`, `ARC4`, `MODE_ECB`)
- Insecure PRNG (`random.*`) used for tokens/secrets/passwords/OTPs instead of `secrets`
- Non-constant-time secret/signature comparisons (`==` / `!=`) instead of `hmac.compare_digest`
- Captured JWT structural inspection (`alg: none`, `kid` path traversal, missing `exp`, excessive TTL, sensitive payload keys)

Produces CWE + MITRE ATT&CK tags, a 0-100 crypto posture score, risk grade (A-F),
and actionable remediation recommendations.
"""

from __future__ import annotations

import ast
import base64
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

MAX_FILE_BYTES = 512 * 1024
MAX_JWT_TTL_SECONDS = 30 * 24 * 3600  # 30 days

WEAK_HASH_FUNCS = {"md5", "sha1"}
WEAK_CIPHER_RE = re.compile(r"\b(?:MODE_ECB|DES3?|ARC4|RC4|Blowfish)\b")
SECRET_VAR_HINTS = ("token", "secret", "password", "passwd", "apikey", "api_key", "otp", "nonce", "session", "salt")
TIMING_SENSITIVE_NAMES = ("signature", "sig", "hmac", "digest", "api_key", "apikey", "token", "secret")
JWT_SENSITIVE_PAYLOAD_KEYS = {"password", "passwd", "secret", "private_key", "ssn", "credit_card", "api_key"}


@dataclass
class CryptoFinding:
    rule_id: str
    title: str
    severity: str
    category: str  # jwt | hash | cipher | prng | timing | secret
    source: str
    line: int
    description: str
    evidence: str
    remediation: str
    cwe: str
    mitre_attack: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CryptoAuditReport:
    target: str
    files_scanned: int = 0
    crypto_score: int = 100
    risk_grade: str = "A"
    findings: List[CryptoFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "crypto_score": self.crypto_score,
            "risk_grade": self.risk_grade,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


def _compute_score_and_grade(findings: Sequence[CryptoFinding]) -> Tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _b64url_decode_json(segment: str) -> Dict[str, Any]:
    padded = segment + "=" * (-len(segment) % 4)
    raw = base64.urlsafe_b64decode(padded.encode("ascii"))
    obj = json.loads(raw.decode("utf-8"))
    if not isinstance(obj, dict):
        raise ValueError("JWT segment is not a JSON object")
    return obj


def audit_jwt_token(token: str, source: str = "<jwt>") -> List[CryptoFinding]:
    """Structurally inspect a JWT string without executing or trusting its signature."""
    findings: List[CryptoFinding] = []
    parts = (token or "").strip().split(".")
    if len(parts) != 3:
        return findings

    try:
        header = _b64url_decode_json(parts[0])
        payload = _b64url_decode_json(parts[1])
    except Exception:
        return findings

    alg = str(header.get("alg") or "").strip()
    if alg.lower() == "none" or not alg:
        findings.append(
            CryptoFinding(
                rule_id="CRYPTO-006",
                title="JWT Uses Unsigned 'none' Algorithm",
                severity="CRITICAL",
                category="jwt",
                source=source,
                line=1,
                description="JWT header specifies `alg: none` (or empty), allowing trivial token forgery.",
                evidence=f"header.alg={alg!r}",
                remediation="Reject `alg=none` and enforce an explicit allowlist (e.g. `HS256`/`RS256`/`EdDSA`).",
                cwe="CWE-347",
                mitre_attack="T1550.001",
            )
        )

    kid = str(header.get("kid") or "")
    if kid and ("../" in kid or "..\\" in kid or kid.startswith("/") or "'" in kid or ";" in kid):
        findings.append(
            CryptoFinding(
                rule_id="CRYPTO-006",
                title="Suspicious JWT 'kid' Header Injection/Path Traversal",
                severity="CRITICAL",
                category="jwt",
                source=source,
                line=1,
                description="JWT `kid` header contains path traversal or injection characters.",
                evidence=f"header.kid={kid[:80]!r}",
                remediation="Validate `kid` strictly against an allowlist of known key IDs (never use as file path or SQL input).",
                cwe="CWE-22",
                mitre_attack="T1550.001",
            )
        )

    exp = payload.get("exp")
    iat = payload.get("iat")
    if exp is None:
        findings.append(
            CryptoFinding(
                rule_id="CRYPTO-006",
                title="JWT Missing Expiration ('exp') Claim",
                severity="HIGH",
                category="jwt",
                source=source,
                line=1,
                description="Token has no `exp` claim and remains valid indefinitely if leaked.",
                evidence="payload.exp absent",
                remediation="Always issue short-lived tokens with an `exp` claim and require `exp` verification.",
                cwe="CWE-613",
                mitre_attack="T1550.001",
            )
        )
    elif isinstance(exp, (int, float)) and isinstance(iat, (int, float)) and (exp - iat) > MAX_JWT_TTL_SECONDS:
        findings.append(
            CryptoFinding(
                rule_id="CRYPTO-006",
                title="JWT Has Excessive Lifetime (> 30 Days)",
                severity="MEDIUM",
                category="jwt",
                source=source,
                line=1,
                description=f"Token TTL is {int((exp - iat) // 86400)} days, widening compromise window.",
                evidence=f"exp-iat={int(exp - iat)}s",
                remediation="Use short-lived access tokens (15–60 minutes) with revocable refresh tokens.",
                cwe="CWE-613",
                mitre_attack="T1550.001",
            )
        )

    leaked_keys = sorted(k for k in payload.keys() if str(k).lower() in JWT_SENSITIVE_PAYLOAD_KEYS)
    if leaked_keys:
        findings.append(
            CryptoFinding(
                rule_id="CRYPTO-006",
                title="Sensitive Secret/PII Stored in Unencrypted JWT Payload",
                severity="HIGH",
                category="jwt",
                source=source,
                line=1,
                description="Standard JWS payloads are base64-encoded (not encrypted) and readable by any holder.",
                evidence=f"sensitive_claims={leaked_keys}",
                remediation="Remove secrets/credentials from JWT claims; store only minimal non-sensitive identifiers.",
                cwe="CWE-312",
                mitre_attack="T1552.001",
            )
        )

    return findings


def _dict_has_false_verify(node: ast.AST) -> bool:
    if not isinstance(node, ast.Dict):
        return False
    for k, v in zip(node.keys, node.values):
        if isinstance(k, ast.Constant) and str(k.value).lower() in ("verify_signature", "verify_exp"):
            if isinstance(v, ast.Constant) and v.value is False:
                return True
    return False


def _name_matches(node: ast.AST, hints: Tuple[str, ...]) -> bool:
    if isinstance(node, ast.Name):
        low = node.id.lower()
        return any(h in low for h in hints)
    if isinstance(node, ast.Attribute):
        low = node.attr.lower()
        return any(h in low for h in hints)
    return False


def audit_python_crypto_source(code: str, source: str = "<python>") -> List[CryptoFinding]:
    """Analyze Python source code via AST for JWT, hashing, cipher, PRNG, and timing weaknesses."""
    findings: List[CryptoFinding] = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        tree = None

    if tree is not None:
        # Check assignment targets for insecure random.* used to build secrets/tokens
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                target_sensitive = any(_name_matches(t, SECRET_VAR_HINTS) for t in node.targets)
                if target_sensitive:
                    for sub in ast.walk(node.value):
                        if (
                            isinstance(sub, ast.Call)
                            and isinstance(sub.func, ast.Attribute)
                            and isinstance(sub.func.value, ast.Name)
                            and sub.func.value.id == "random"
                        ):
                            findings.append(
                                CryptoFinding(
                                    rule_id="CRYPTO-003",
                                    title=f"Insecure PRNG random.{sub.func.attr}() Used for Secret/Token",
                                    severity="HIGH",
                                    category="prng",
                                    source=source,
                                    line=getattr(sub, "lineno", 1),
                                    description="Python's `random` module (Mersenne Twister) is predictable and unsafe for security tokens.",
                                    evidence=f"random.{sub.func.attr}() assigned to sensitive variable",
                                    remediation="Use `secrets.token_urlsafe(32)` or `secrets.choice()` instead of `random`.",
                                    cwe="CWE-338",
                                    mitre_attack="T1110",
                                )
                            )
                            break

            # Function call checks (JWT & hashing)
            if isinstance(node, ast.Call):
                func = node.func
                lineno = getattr(node, "lineno", 1)

                # JWT decode / encode checks
                if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) and func.value.id == "jwt":
                    if func.attr == "decode":
                        kw = {k.arg: k.value for k in node.keywords if k.arg}
                        if "verify" in kw and isinstance(kw["verify"], ast.Constant) and kw["verify"].value is False:
                            findings.append(
                                CryptoFinding(
                                    rule_id="CRYPTO-001",
                                    title="JWT Signature Verification Disabled (verify=False)",
                                    severity="CRITICAL",
                                    category="jwt",
                                    source=source,
                                    line=lineno,
                                    description="`jwt.decode(..., verify=False)` accepts forged tokens without cryptographic verification.",
                                    evidence="jwt.decode(..., verify=False)",
                                    remediation="Remove `verify=False` and pass an explicit `algorithms=[...]` allowlist.",
                                    cwe="CWE-347",
                                    mitre_attack="T1550.001",
                                )
                            )
                        if "options" in kw and _dict_has_false_verify(kw["options"]):
                            findings.append(
                                CryptoFinding(
                                    rule_id="CRYPTO-001",
                                    title="JWT Verification Bypassed via options dict",
                                    severity="CRITICAL",
                                    category="jwt",
                                    source=source,
                                    line=lineno,
                                    description="`jwt.decode` disables `verify_signature` or `verify_exp` inside `options`.",
                                    evidence="jwt.decode(..., options={'verify_signature': False})",
                                    remediation="Enable signature and expiration verification on all authenticated endpoints.",
                                    cwe="CWE-347",
                                    mitre_attack="T1550.001",
                                )
                            )
                        if "algorithms" not in kw:
                            findings.append(
                                CryptoFinding(
                                    rule_id="CRYPTO-001",
                                    title="jwt.decode() Called Without Explicit algorithms Allowlist",
                                    severity="HIGH",
                                    category="jwt",
                                    source=source,
                                    line=lineno,
                                    description="Omitting `algorithms=[...]` can expose applications to algorithm confusion attacks.",
                                    evidence="jwt.decode(...) missing algorithms=",
                                    remediation="Pass an explicit single-family allowlist, e.g. `algorithms=['HS256']` or `['RS256']`.",
                                    cwe="CWE-347",
                                    mitre_attack="T1550.001",
                                )
                            )
                        else:
                            alg_val = kw["algorithms"]
                            if isinstance(alg_val, (ast.List, ast.Tuple, ast.Set)):
                                for elt in alg_val.elts:
                                    if isinstance(elt, ast.Constant) and str(elt.value).lower() == "none":
                                        findings.append(
                                            CryptoFinding(
                                                rule_id="CRYPTO-001",
                                                title="jwt.decode() Allows 'none' Algorithm",
                                                severity="CRITICAL",
                                                category="jwt",
                                                source=source,
                                                line=lineno,
                                                description="Including `'none'` in `algorithms` allows unsigned token forgery.",
                                                evidence="algorithms includes 'none'",
                                                remediation="Remove `'none'` from `algorithms` immediately.",
                                                cwe="CWE-347",
                                                mitre_attack="T1550.001",
                                            )
                                        )

                    if func.attr in ("encode", "decode") and len(node.args) >= 2:
                        key_arg = node.args[1]
                        if isinstance(key_arg, ast.Constant) and isinstance(key_arg.value, str):
                            findings.append(
                                CryptoFinding(
                                    rule_id="CRYPTO-004",
                                    title=f"Hardcoded JWT Signing Secret in jwt.{func.attr}()",
                                    severity="CRITICAL" if len(key_arg.value) < 32 else "HIGH",
                                    category="secret",
                                    source=source,
                                    line=lineno,
                                    description="Hardcoding a literal JWT signing key in source code allows offline token forgery.",
                                    evidence=f"jwt.{func.attr}(..., literal_key len={len(key_arg.value)})",
                                    remediation="Load a 256-bit+ signing key from environment variables or a secret vault.",
                                    cwe="CWE-798",
                                    mitre_attack="T1552.001",
                                )
                            )

                # Weak hash functions (hashlib.md5 / hashlib.sha1)
                if (
                    isinstance(func, ast.Attribute)
                    and isinstance(func.value, ast.Name)
                    and func.value.id == "hashlib"
                    and func.attr in WEAK_HASH_FUNCS
                ):
                    kw = {k.arg: k.value for k in node.keywords if k.arg}
                    usedforsec = kw.get("usedforsecurity")
                    if not (isinstance(usedforsec, ast.Constant) and usedforsec.value is False):
                        findings.append(
                            CryptoFinding(
                                rule_id="CRYPTO-002",
                                title=f"Weak Cryptographic Hash Function: hashlib.{func.attr}()",
                                severity="HIGH",
                                category="hash",
                                source=source,
                                line=lineno,
                                description=f"`hashlib.{func.attr}` is collision-prone and unsuitable for security/integrity or password hashing.",
                                evidence=f"hashlib.{func.attr}()",
                                remediation="Use SHA-256/SHA-3 for integrity, or Argon2id/bcrypt/scrypt for passwords (or set usedforsecurity=False for non-security checksums).",
                                cwe="CWE-327",
                                mitre_attack="T1110",
                            )
                        )

            # Non-constant-time comparisons on timing-sensitive variables
            if isinstance(node, ast.Compare) and len(node.ops) == 1 and isinstance(node.ops[0], (ast.Eq, ast.NotEq)):
                left_sens = _name_matches(node.left, TIMING_SENSITIVE_NAMES)
                right_sens = _name_matches(node.comparators[0], TIMING_SENSITIVE_NAMES)
                right_is_none = isinstance(node.comparators[0], ast.Constant) and node.comparators[0].value is None
                if (left_sens or right_sens) and not right_is_none:
                    findings.append(
                        CryptoFinding(
                            rule_id="CRYPTO-005",
                            title="Non-Constant-Time Secret/Signature Comparison",
                            severity="MEDIUM",
                            category="timing",
                            source=source,
                            line=getattr(node, "lineno", 1),
                            description="Using `==`/`!=` to compare signatures, digests, API keys, or tokens may leak bytes via timing side-channels.",
                            evidence="direct equality comparison on secret/signature variable",
                            remediation="Use `hmac.compare_digest(a, b)` for constant-time comparison.",
                            cwe="CWE-208",
                            mitre_attack="T1110",
                        )
                    )

    # Weak cipher regex check (ECB, DES, ARC4, Blowfish)
    for line_no, line in enumerate(code.splitlines(), start=1):
        m = WEAK_CIPHER_RE.search(line)
        if m:
            findings.append(
                CryptoFinding(
                    rule_id="CRYPTO-002",
                    title=f"Weak Cipher or Insecure Mode Detected: {m.group(0)}",
                    severity="HIGH",
                    category="cipher",
                    source=source,
                    line=line_no,
                    description="ECB mode and legacy ciphers (DES/3DES/RC4/Blowfish) leak plaintext patterns or are cryptographically broken.",
                    evidence=line.strip()[:140],
                    remediation="Use authenticated encryption such as AES-256-GCM or ChaCha20-Poly1305.",
                    cwe="CWE-327",
                    mitre_attack="T1557",
                )
            )

    return findings


def audit_crypto_path(
    target_path: str | Path,
    allowed_extensions: Iterable[str] = (".py",),
) -> CryptoAuditReport:
    """Scan a Python file or directory for cryptography, JWT, and auth implementation flaws."""
    root = Path(target_path).resolve()
    report = CryptoAuditReport(target=str(root))
    exts = {e.lower() for e in allowed_extensions}

    if not root.exists():
        report.errors.append(f"Target path does not exist: {root}")
        return report

    files: List[Path] = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in exts
    )

    for file_path in files:
        try:
            raw = file_path.read_bytes()
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError(f"File exceeds {MAX_FILE_BYTES} byte limit")
            text = raw.decode("utf-8", errors="replace")
        except Exception as exc:
            report.errors.append(f"{file_path.name}: {exc}")
            continue

        report.files_scanned += 1
        report.findings.extend(audit_python_crypto_source(text, source=str(file_path)))

    report.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
    report.crypto_score, report.risk_grade = _compute_score_and_grade(report.findings)
    return report
