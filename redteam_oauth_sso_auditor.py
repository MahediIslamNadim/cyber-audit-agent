"""RT-35: OAuth2, OIDC, SAML & SSO Flow Security Auditor.

Offline, pure-stdlib static security auditor for OAuth 2.0, OpenID Connect (OIDC),
and SAML 2.0 Single Sign-On (SSO) configurations and client/server code.

Rules:
    SSO-001 (High):     Wildcard, insecure HTTP, or unvalidated OAuth2 redirect_uri (CWE-601)
    SSO-002 (High):     OAuth2 CSRF state parameter validation disabled or omitted (CWE-352)
    SSO-003 (Medium):   Deprecated OAuth2 Implicit Flow or PKCE disabled / plain (CWE-287)
    SSO-004 (Critical): SAML 2.0 signature or strict assertion validation disabled (CWE-347)
    SSO-005 (High):     OIDC ID Token nonce/audience/issuer verification bypassed (CWE-345)
    SSO-006 (High):     OAuth2 tokens/secrets exposed in URL query strings or localStorage (CWE-598)
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_FILE_BYTES = 1_000_000  # 1 MB bounded read

SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".xml",
    ".php",
    ".rb",
    ".go",
    ".java",
    ".cs",
    ".properties",
}

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".mypy_cache",
    ".ruff_cache",
}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

# Redact literal secrets/tokens before storing snippets
_SECRET_REDACT_RE = re.compile(
    r"""(?i)((?:client_secret|access_token|refresh_token|id_token)\s*[:=]\s*["']?)([A-Za-z0-9._\-/+]{6,})(["']?)"""
)


def _redact_snippet(line: str, max_len: int = 180) -> str:
    """Trim and redact sensitive token/secret values in code snippets."""
    cleaned = _SECRET_REDACT_RE.sub(r"\1[REDACTED]\3", line.strip())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


@dataclass
class SSOFinding:
    """Represents a single OAuth2/OIDC/SAML security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    snippet: str
    remediation: str
    category: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SSOAuditReport:
    """Aggregated OAuth2, OIDC, and SAML SSO security audit report."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: List[SSOFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            sev = finding.severity.lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHTS.get(f.severity.lower(), 0) for f in self.findings)
        return min(100, total)

    @property
    def grade(self) -> str:
        score = self.risk_score
        if score == 0:
            return "A"
        if score <= 15:
            return "B"
        if score <= 35:
            return "C"
        if score <= 60:
            return "D"
        return "F"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# OAuth2 / OIDC / SAML SSO Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned} (Skipped: {self.files_skipped})",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(Critical: {counts['critical']}, High: {counts['high']}, "
                f"Medium: {counts['medium']}, Low: {counts['low']})"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No OAuth2, OIDC, or SAML SSO misconfigurations detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | Location | Title |",
                "|------|----------|-----|----------|-------|",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | {f.severity.upper()} | {f.cwe} | {loc} | {f.title} |"
            )
        return "\n".join(lines)


# Compiled rule definitions:
# (rule_id, title, severity, cwe, mitre_attack, category, remediation, patterns)
_RULE_DEFINITIONS: List[Tuple[str, str, str, str, str, str, str, List[re.Pattern[str]]]] = [
    (
        "SSO-001",
        "Insecure or Unvalidated OAuth2 redirect_uri",
        "high",
        "CWE-601",
        "T1528",
        "oauth2-redirect",
        (
            "Register exact HTTPS redirect_uri values on the authorization server; "
            "never use wildcards, non-localhost HTTP, or unvalidated user input."
        ),
        [
            # Wildcard redirect_uri / callback_url
            re.compile(
                r"""(?i)["']?(?:redirect_uri|redirect_uris|callback_url|allowed_redirect_uris)["']?\s*[:=]\s*[\[\s]*["'][^"']*\*[^"']*["']"""
            ),
            # Non-localhost cleartext HTTP redirect_uri
            re.compile(
                r"""(?i)["']?(?:redirect_uri|callback_url)["']?\s*[:=]\s*["']http://(?!(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:/|["']))[^"']+["']"""
            ),
            # Dynamic redirect_uri directly taken from HTTP request params
            re.compile(
                r"""(?i)["']?redirect_uri["']?\s*[:=]\s*(?:request\.(?:args|GET|query_params|params)|req\.query)\b"""
            ),
        ],
    ),
    (
        "SSO-002",
        "OAuth2 CSRF State Validation Disabled",
        "high",
        "CWE-352",
        "T1185",
        "oauth2-csrf",
        (
            "Generate a cryptographically random per-session 'state' parameter and "
            "verify it in constant time on the OAuth2 callback."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:verify_state|check_state|validate_state|oauth_state_check|state_validation)["']?\s*[:=]\s*(?:false|0|no|off|none|null|"false"|'false')\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:skip_state_check|disable_state_check|ignore_state)["']?\s*[:=]\s*(?:true|1|yes|on|"true"|'true')\b"""
            ),
            re.compile(
                r"""(?i)(?:authorize_redirect|authorization_url|get_authorization_url)\([^)]*\bstate\s*=\s*None\b"""
            ),
        ],
    ),
    (
        "SSO-003",
        "Deprecated OAuth2 Implicit Flow or Weak/Disabled PKCE",
        "medium",
        "CWE-287",
        "T1528",
        "oauth2-pkce",
        (
            "Use Authorization Code Flow with PKCE (code_challenge_method='S256') "
            "instead of Implicit Flow (response_type=token) or plain PKCE."
        ),
        [
            re.compile(
                r"""(?i)["']?response_type["']?\s*[:=]\s*["'](?:token|id_token\s+token|token\s+id_token)["']"""
            ),
            re.compile(
                r"""(?i)["']?(?:use_pkce|enable_pkce|pkce|require_pkce)["']?\s*[:=]\s*(?:false|0|no|off|"false"|'false')\b"""
            ),
            re.compile(
                r"""(?i)["']?code_challenge_method["']?\s*[:=]\s*["']plain["']"""
            ),
        ],
    ),
    (
        "SSO-004",
        "SAML 2.0 Signature or Assertion Validation Bypassed",
        "critical",
        "CWE-347",
        "T1606.002",
        "saml-signature",
        (
            "Enforce XML digital signature verification on SAML Responses and Assertions "
            "(wantAssertionsSigned=true, wantMessagesSigned=true, strict=true)."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:wantAssertionsSigned|want_assertions_signed|wantMessagesSigned|want_messages_signed|wantResponseSigned|want_response_signed|signMetadata)["']?\s*[:=]\s*(?:false|0|"false"|'false')"""
            ),
            re.compile(
                r"""(?i)["']?(?:allow_unsigned_assertions|skip_saml_signature|disable_saml_validation|ignore_saml_signature)["']?\s*[:=]\s*(?:true|1|yes|"true"|'true')\b"""
            ),
            re.compile(
                r"""(?i)saml[^=\n]{0,40}\b(?:strict|verify_signature|validate_signature)\b\s*[:=]\s*(?:false|0)\b"""
            ),
            re.compile(
                r"""(?i)<\s*(?:md:)?SPSSODescriptor\b[^>]*\bWantAssertionsSigned\s*=\s*["']false["']"""
            ),
        ],
    ),
    (
        "SSO-005",
        "OIDC ID Token Nonce, Audience, or Issuer Verification Disabled",
        "high",
        "CWE-345",
        "T1550.001",
        "oidc-token-validation",
        (
            "Always verify OIDC ID Token 'iss', 'aud', 'exp', 'nonce', and 'at_hash' "
            "claims against expected provider metadata."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:verify_aud|verify_iss|verify_nonce|verify_at_hash|validate_issuer|validate_audience|check_nonce)["']?\s*[:=]\s*(?:false|0|"false"|'false')"""
            ),
            re.compile(
                r"""(?i)["']?(?:skip_nonce_check|ignore_nonce|skip_aud_check|ignoreExpiration|skip_issuer_check)["']?\s*[:=]\s*(?:true|1|"true"|'true')"""
            ),
        ],
    ),
    (
        "SSO-006",
        "OAuth2 Token or Client Secret Exposed in URL Query String or localStorage",
        "high",
        "CWE-598",
        "T1528",
        "oauth2-token-exposure",
        (
            "Transmit OAuth2 tokens in Authorization headers or POST bodies (never URL "
            "query strings), and store session tokens in HttpOnly, Secure cookies rather "
            "than browser localStorage."
        ),
        [
            re.compile(
                r"""(?i)[?&](?:access_token|refresh_token|id_token|client_secret)\s*="""
            ),
            re.compile(
                r"""(?i)\blocalStorage\.setItem\s*\(\s*["'][^"']*(?:access_token|refresh_token|id_token|oauth_token|oidc_token)[^"']*["']"""
            ),
        ],
    ),
]


class OAuthSSOAuditor:
    """Static auditor for OAuth 2.0, OIDC, and SAML 2.0 SSO security posture."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def scan_text(self, content: str, source_name: str = "<memory>") -> List[SSOFinding]:
        """Scan raw text content for OAuth2/OIDC/SAML misconfigurations."""
        findings: List[SSOFinding] = []
        lines = content.splitlines()

        for line_no, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", "<!--")):
                continue

            for (
                rule_id,
                title,
                severity,
                cwe,
                mitre,
                category,
                remediation,
                patterns,
            ) in _RULE_DEFINITIONS:
                for pat in patterns:
                    if pat.search(raw_line):
                        findings.append(
                            SSOFinding(
                                rule_id=rule_id,
                                title=title,
                                severity=severity,
                                cwe=cwe,
                                mitre_attack=mitre,
                                file_path=source_name,
                                line_number=line_no,
                                snippet=_redact_snippet(raw_line),
                                remediation=remediation,
                                category=category,
                            )
                        )
                        break  # Avoid duplicate matches for the same rule on the same line
        return findings

    def scan_file(self, file_path: str | Path) -> SSOAuditReport:
        """Scan a single file and return an SSOAuditReport."""
        path = Path(file_path)
        report = SSOAuditReport(target=str(path))
        if not path.is_file():
            report.files_skipped += 1
            return report

        try:
            if path.stat().st_size > self.max_file_bytes:
                report.files_skipped += 1
                return report
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            report.files_skipped += 1
            return report

        report.files_scanned += 1
        report.findings.extend(self.scan_text(content, source_name=str(path)))
        return report

    def scan_directory(
        self,
        root_dir: str | Path,
        extensions: Optional[Sequence[str]] = None,
    ) -> SSOAuditReport:
        """Recursively scan a directory for OAuth2/OIDC/SAML SSO vulnerabilities."""
        root = Path(root_dir)
        report = SSOAuditReport(target=str(root))
        allowed_exts = (
            {e.lower() for e in extensions} if extensions is not None else SUPPORTED_EXTENSIONS
        )

        if not root.is_dir():
            return report

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                ext = fpath.suffix.lower()
                if ext not in allowed_exts and fname.lower() not in {".env", ".env.example"}:
                    continue
                try:
                    if fpath.stat().st_size > self.max_file_bytes:
                        report.files_skipped += 1
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    report.files_skipped += 1
                    continue

                report.files_scanned += 1
                rel = str(fpath.relative_to(root))
                report.findings.extend(self.scan_text(content, source_name=rel))

        return report


def run_oauth_sso_audit(target: str | Path) -> SSOAuditReport:
    """Convenience entrypoint to audit a file or directory."""
    path = Path(target)
    auditor = OAuthSSOAuditor()
    if path.is_file():
        return auditor.scan_file(path)
    return auditor.scan_directory(path)
