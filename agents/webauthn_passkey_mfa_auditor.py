"""RT-92: WebAuthn, FIDO2, Passkey & MFA Recovery Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for WebAuthn/FIDO2 relying party
implementations, Passkey attestation/origin verification, TOTP/OTP replay and
brute-force protections, and MFA backup/recovery flows.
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
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".go",
        ".rs",
        ".java",
        ".kt",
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

_SECRET_REDACT_RE = re.compile(
    r"(?i)(\b(?:totp_?secret|mfa_?secret|otp_?secret|mfa_?bypass_?code|"
    r"backup_?code|recovery_?code|webauthn_?challenge|static_?otp)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class WebAuthnMfaRule:
    """Declarative rule definition for WebAuthn/FIDO2, Passkey & MFA auditing."""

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
class WebAuthnMfaFinding:
    """Single deduplicated security finding emitted by WebAuthnPasskeyMfaAuditor."""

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
class WebAuthnMfaAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[WebAuthnMfaFinding] = field(default_factory=list)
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
            "# WebAuthn, FIDO2, Passkey & MFA Recovery Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No WebAuthn, Passkey, or MFA security issues detected.")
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
                            "name": "cyber-audit-agent/WebAuthnPasskeyMfaAuditor",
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


DEFAULT_RULES: tuple[WebAuthnMfaRule, ...] = (
    WebAuthnMfaRule(
        rule_id="MFA-001",
        title="Weak or Disabled WebAuthn User Verification (Single-Factor Passkey)",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre="T1556.006",
        description=(
            "WebAuthn relying party sets userVerification to 'discouraged' or disables "
            "require_user_verification, allowing possession-only authentication without "
            "PIN/biometric verification."
        ),
        remediation=(
            "Set userVerification / require_user_verification to 'required' (or True) "
            "for all passwordless passkey and high-assurance authentication ceremonies."
        ),
        patterns=(
            _compile(r"\buser_?verification\s*[:=]\s*['\"]discouraged['\"]"),
            _compile(r"\brequire_user_verification\s*[:=]\s*false\b"),
            _compile(r"\brequireUserVerification\s*[:=]\s*false\b"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-002",
        title="Wildcard or Disabled WebAuthn Relying Party Origin Verification",
        severity="HIGH",
        cwe="CWE-346",
        mitre="T1185",
        description=(
            "WebAuthn assertion/attestation verification disables origin or RP ID checks "
            "or accepts wildcard origins, exposing passkeys to cross-origin phishing."
        ),
        remediation=(
            "Strictly pin expected_origin and expected_rp_id to exact production HTTPS "
            "origins and never disable origin validation."
        ),
        patterns=(
            _compile(r"\b(?:expected_?origin|expectedOrigin|allowed_?origins)\s*[:=]\s*['\"]?\*['\"]?"),
            _compile(r"\b(?:verify_origin|check_origin|validate_rp_id)\s*[:=]\s*false\b"),
            _compile(r"\bexpected_?rp_?id\s*[:=]\s*['\"]?\*['\"]?"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-003",
        title="Disabled WebAuthn Signature Counter / Cloned Authenticator Detection",
        severity="CRITICAL",
        cwe="CWE-294",
        mitre="T1528",
        description=(
            "WebAuthn verification ignores or disables authenticator signCount rollback "
            "checks, preventing detection of cloned hardware keys or replayed assertions."
        ),
        remediation=(
            "Persist and monotonically verify authenticator sign_count on every assertion; "
            "lock the credential and alert security teams on counter regression."
        ),
        patterns=(
            _compile(r"\b(?:verify_sign_count|check_sign_count|enforce_sign_count)\s*[:=]\s*false\b"),
            _compile(r"\b(?:skip_sign_count|ignore_sign_count|allow_replayed_counter)\s*[:=]\s*true\b"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-004",
        title="Static, Predictable, or Non-Expiring WebAuthn Challenge",
        severity="HIGH",
        cwe="CWE-330",
        mitre="T1539",
        description=(
            "WebAuthn ceremony uses a static hardcoded challenge or disables challenge "
            "expiration/single-use invalidation, enabling replay attacks."
        ),
        remediation=(
            "Generate at least 16–32 cryptographically random bytes per ceremony, bind "
            "the challenge to the user session with a short TTL (<= 5 min), and delete on use."
        ),
        patterns=(
            _compile(r"\bwebauthn_?challenge\s*[:=]\s*['\"][A-Za-z0-9_\-]{6,}['\"]"),
            _compile(r"\bchallenge_ttl(?:_seconds)?\s*[:=]\s*(?:0|none|null|unlimited)\b"),
            _compile(r"\b(?:reuse_challenge|allow_challenge_replay)\s*[:=]\s*true\b"),
        ),
        safe_patterns=(
            _compile(r"(?:secrets\.token|os\.urandom|crypto\.randomBytes|env\.)"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-005",
        title="Non-Constant-Time OTP Comparison or Disabled TOTP Replay Protection",
        severity="HIGH",
        cwe="CWE-287",
        mitre="T1556.006",
        description=(
            "TOTP/OTP verification uses direct string equality (timing side-channel) or "
            "disables last-used-step replay tracking, allowing code reuse within the window."
        ),
        remediation=(
            "Compare OTP codes using hmac.compare_digest / crypto.timingSafeEqual and "
            "reject any TOTP time step already consumed by that user."
        ),
        patterns=(
            _compile(r"\b(?:otp_code|totp_code|submitted_otp)\s*==\s*(?:expected_otp|valid_totp|current_otp)"),
            _compile(r"\b(?:prevent_otp_replay|totp_replay_check)\s*[:=]\s*false\b"),
            _compile(r"\bvalid_window\s*[:=]\s*(?:[6-9]|\d{2,})\b"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-006",
        title="Hardcoded TOTP Seed, MFA Secret, or Static Bypass Code",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "A plaintext TOTP Base32 seed, static MFA bypass code, or backup recovery "
            "secret is hardcoded in source code or configuration."
        ),
        remediation=(
            "Generate unique per-user TOTP seeds stored encrypted in a KMS/vault, remove "
            "all static bypass codes, and rotate any exposed credentials immediately."
        ),
        patterns=(
            _compile(
                r"\b(?:TOTP_SECRET|MFA_SECRET|OTP_SECRET|MFA_BYPASS_CODE|STATIC_OTP)\s*[:=]\s*"
                r"['\"][A-Za-z0-9+/=_\-]{6,}['\"]"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-007",
        title="Missing MFA / OTP Brute-Force Rate Limiting or Lockout",
        severity="CRITICAL",
        cwe="CWE-307",
        mitre="T1110",
        description=(
            "MFA/OTP verification disables rate limiting or allows unlimited attempts, "
            "making 6-digit TOTP codes trivial to brute-force online."
        ),
        remediation=(
            "Enforce strict per-user and per-IP rate limiting (e.g. max 5 attempts per "
            "5–15 minutes) with exponential backoff and lockout alerting."
        ),
        patterns=(
            _compile(r"\b(?:mfa_rate_limit|otp_rate_limit|totp_rate_limit)\s*[:=]\s*(?:false|0|none|null)\b"),
            _compile(r"\bmax_mfa_attempts\s*[:=]\s*(?:0|-1|unlimited|none|null|[5-9]\d|\d{3,})\b"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-008",
        title="Insecure SMS/Email-Only MFA Fallback or Weak SHA-1/MD5 OTP Digest",
        severity="HIGH",
        cwe="CWE-327",
        mitre="T1111",
        description=(
            "Configuration downgrades MFA to phishing-prone SMS/email fallback or selects "
            "weak MD5/SHA-1 digest algorithms where SHA-256/WebAuthn is required."
        ),
        remediation=(
            "Prefer FIDO2/WebAuthn passkeys and SHA-256 TOTP; treat SMS/email as high-risk "
            "factors with step-up verification for sensitive actions."
        ),
        patterns=(
            _compile(r"\b(?:allow_sms_mfa_fallback|allow_email_mfa_fallback)\s*[:=]\s*true\b"),
            _compile(r"\b(?:totp_algorithm|otp_digest|hotp_hash)\s*[:=]\s*['\"]?(?:md5|sha1|sha-1)['\"]?"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-009",
        title="MFA Enforcement Disabled or Bypass Flag Enabled",
        severity="CRITICAL",
        cwe="CWE-288",
        mitre="T1556.006",
        description=(
            "Authentication configuration explicitly disables MFA enforcement or turns on "
            "an MFA bypass flag, allowing single-factor account takeover."
        ),
        remediation=(
            "Remove bypass flags from production code/configs and enforce MFA for all "
            "privileged, administrative, and remote-access accounts."
        ),
        patterns=(
            _compile(r"\b(?:mfa_enabled|require_mfa|enforce_mfa)\s*[:=]\s*false\b"),
            _compile(r"\b(?:skip_mfa|allow_mfa_bypass|disable_mfa_check)\s*[:=]\s*true\b"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-010",
        title="Plaintext MFA Recovery / Backup Codes Stored Unhashed",
        severity="HIGH",
        cwe="CWE-312",
        mitre="T1552",
        description=(
            "Single-use MFA recovery or backup codes are configured to be stored in "
            "plaintext instead of slow salted cryptographic hashes."
        ),
        remediation=(
            "Hash every recovery/backup code using Argon2id, scrypt, or bcrypt before "
            "persistence and invalidate each code atomically upon first use."
        ),
        patterns=(
            _compile(r"\b(?:hash_recovery_codes|hash_backup_codes)\s*[:=]\s*false\b"),
            _compile(r"\b(?:store_plaintext_backup_codes|plaintext_recovery_codes)\s*[:=]\s*true\b"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-011",
        title="Insecure Remember-Device MFA Cookie or Missing Session Regeneration",
        severity="HIGH",
        cwe="CWE-384",
        mitre="T1539",
        description=(
            "MFA trust-device cookie omits Secure/HttpOnly protections or session "
            "regeneration after MFA step-up is disabled, enabling session fixation."
        ),
        remediation=(
            "Regenerate the session identifier immediately after MFA completion and set "
            "remember-device cookies with HttpOnly, Secure, SameSite=Strict/Lax, and short TTL."
        ),
        patterns=(
            _compile(r"\b(?:mfa_cookie_secure|mfa_cookie_httponly|regenerate_session_on_mfa)\s*[:=]\s*false\b"),
            _compile(r"\bmfa_trust_device_days\s*[:=]\s*(?:9\d|\d{3,})\b"),
        ),
    ),
    WebAuthnMfaRule(
        rule_id="MFA-012",
        title="Disabled MFA Failure, Passkey Enrollment, or Recovery Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Audit logging for MFA failures, new passkey enrollments, or recovery-code "
            "usage is disabled, blinding defenders to account-takeover attempts."
        ),
        remediation=(
            "Log all MFA verification outcomes, WebAuthn credential registrations, and "
            "recovery-code redemptions to an append-only, tamper-evident audit log."
        ),
        patterns=(
            _compile(r"\b(?:mfa_audit_log|log_mfa_failures|log_passkey_enrollment|recovery_audit_enabled)\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive MFA secrets or recovery codes in evidence snippets."""
    redacted = _SECRET_REDACT_RE.sub(r"\1[REDACTED]", line.strip())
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


class WebAuthnPasskeyMfaAuditor:
    """Static Red Team auditor for WebAuthn, FIDO2, Passkey & MFA recovery flows."""

    def __init__(
        self,
        rules: Iterable[WebAuthnMfaRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[WebAuthnMfaRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        return path.suffix.lower() in SUPPORTED_EXTENSIONS

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[WebAuthnMfaFinding]:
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
        findings: list[WebAuthnMfaFinding] = []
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
                    finding = WebAuthnMfaFinding(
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

    def audit_directory(self, target_dir: str | Path) -> WebAuthnMfaAuditReport:
        """Recursively audit a directory and produce a scored WebAuthnMfaAuditReport."""
        root = Path(target_dir)
        all_findings: list[WebAuthnMfaFinding] = []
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
        return WebAuthnMfaAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
