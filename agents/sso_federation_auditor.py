"""RT-57: SSO, SAML 2.0, OAuth 2.0 / OIDC & Federated Identity Security Auditor.

Deterministic static Red Team auditor for SAML 2.0 XML metadata/configs, Keycloak
realm exports, OAuth 2.0 / OIDC provider configs, NextAuth/Passport/Authlib/Dex
manifests, and Shibboleth/ADFS configs. Detects disabled SAML/JWT signature checks,
wildcard redirect_uri, hardcoded client secrets, OAuth state/PKCE bypass, legacy
implicit/ROPC grants, SHA-1 XML signatures, insecure HTTP callbacks, dangerous
email account linking, and replay/XXE risks.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Sequence, Tuple


SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 1,
}

SARIF_LEVELS: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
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
    ".tox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:client_secret|clientSecret|CLIENT_SECRET|signing_key)\s*[:=]\s*["\']?)([A-Za-z0-9._\-+/=]{8,})(["\']?)',
    re.IGNORECASE,
)


@dataclass
class SSORule:
    """Metadata for a single SSO/Federation security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class SSOFinding:
    """A single deduplicated SSO/Federation security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    file_path: str
    line_number: int
    evidence: str
    description: str
    remediation: str
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file_path}|{self.line_number}|{self.evidence[:120]}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class SSOAuditReport:
    """Aggregated report for an RT-57 SSO & Federated Identity Audit."""

    target_dir: str
    scanned_files: int
    findings: List[SSOFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: Dict[str, int] = field(default_factory=dict)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "auditor": "RT-57 SSOFederationAuditor",
            "target_dir": self.target_dir,
            "scanned_files": self.scanned_files,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "generated_at": self.generated_at,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# RT-57 SSO, SAML 2.0, OAuth 2.0 / OIDC & Federated Identity Audit",
            "",
            f"- **Target:** `{self.target_dir}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Findings:** {len(self.findings)} "
            f"(CRITICAL: {self.severity_counts.get('CRITICAL', 0)}, "
            f"HIGH: {self.severity_counts.get('HIGH', 0)}, "
            f"MEDIUM: {self.severity_counts.get('MEDIUM', 0)}, "
            f"LOW: {self.severity_counts.get('LOW', 0)})",
            "",
        ]
        if not self.findings:
            lines.append("No SSO or federated identity security issues detected.")
            return "\n".join(lines)

        lines.append("## Findings")
        for f in self.findings:
            lines.extend(
                [
                    f"### [{f.severity}] {f.rule_id}: {f.title}",
                    f"- **Location:** `{f.file_path}:{f.line_number}`",
                    f"- **Taxonomy:** {f.cwe} | MITRE ATT&CK {f.mitre_attack} | {f.category}",
                    f"- **Evidence:** `{f.evidence}`",
                    f"- **Remediation:** {f.remediation}",
                    "",
                ]
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rules_map: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []
        for f in self.findings:
            if f.rule_id not in rules_map:
                rules_map[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "cwe": f.cwe,
                        "mitre_attack": f.mitre_attack,
                        "category": f.category,
                        "severity": f.severity,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVELS.get(f.severity, "warning"),
                    "message": {"text": f"{f.title}: {f.evidence}"},
                    "fingerprints": {"primaryLocationLineHash": f.fingerprint},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": max(1, f.line_number)},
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
                            "name": "cyber-audit-agent/sso-federation-auditor",
                            "version": "1.0.0",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, SSORule] = {
    "SSO-001": SSORule(
        rule_id="SSO-001",
        title="SAML Assertion or Response Signature Verification Disabled",
        severity="CRITICAL",
        cwe="CWE-347",
        mitre_attack="T1606.002",
        category="SAML Integrity",
        description="SAML assertion or response signature enforcement is disabled, permitting forged assertions and Golden SAML impersonation.",
        remediation="Set WantAssertionsSigned=\"true\", wantMessagesSigned=true, and enforce strict IdP certificate validation.",
    ),
    "SSO-002": SSORule(
        rule_id="SSO-002",
        title="OIDC / JWT ID-Token Signature Verification Disabled or alg:none",
        severity="CRITICAL",
        cwe="CWE-347",
        mitre_attack="T1550.001",
        category="Token Integrity",
        description="JWT or OIDC ID-token signature verification is bypassed or permits the 'none' algorithm, enabling trivial token forgery.",
        remediation="Enforce cryptographic signature verification against pinned JWKS keys and explicitly allowlist strong algorithms (RS256/ES256/EdDSA).",
    ),
    "SSO-003": SSORule(
        rule_id="SSO-003",
        title="Wildcard or Open OAuth redirect_uri Configuration",
        severity="CRITICAL",
        cwe="CWE-601",
        mitre_attack="T1528",
        category="OAuth Redirect Security",
        description="A wildcard redirect_uri ('*' or subdomain wildcard) allows attackers to redirect authorization codes or tokens to attacker-controlled origins.",
        remediation="Register exact, strict HTTPS redirect URIs with no wildcards or open path prefixes.",
    ),
    "SSO-004": SSORule(
        rule_id="SSO-004",
        title="Hardcoded OAuth Client Secret or SAML Signing Private Key",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Credential Hygiene",
        description="An OAuth/OIDC client secret or SAML signing private key is embedded directly in configuration or source code.",
        remediation="Store client secrets and SAML signing keys in a secrets manager or chmod-600 environment variables and rotate immediately.",
    ),
    "SSO-005": SSORule(
        rule_id="SSO-005",
        title="OAuth CSRF state or OIDC nonce Verification Disabled",
        severity="HIGH",
        cwe="CWE-352",
        mitre_attack="T1528",
        category="Login CSRF & Replay",
        description="Disabling OAuth 'state' or OIDC 'nonce' validation exposes the login flow to cross-site request forgery and token replay.",
        remediation="Require cryptographically random, session-bound 'state' and 'nonce' parameters on every authorization request.",
    ),
    "SSO-006": SSORule(
        rule_id="SSO-006",
        title="Legacy OAuth Implicit Flow or ROPC Password Grant Enabled",
        severity="HIGH",
        cwe="CWE-287",
        mitre_attack="T1528",
        category="OAuth Grant Hardening",
        description="Deprecated implicit flow (response_type=token) or Resource Owner Password Credentials (ROPC) exposes tokens in URLs or bypasses MFA.",
        remediation="Disable implicitFlowEnabled and directAccessGrantsEnabled; migrate to Authorization Code Flow with PKCE (S256).",
    ),
    "SSO-007": SSORule(
        rule_id="SSO-007",
        title="OAuth PKCE Disabled or Downgraded to Plain Method",
        severity="HIGH",
        cwe="CWE-287",
        mitre_attack="T1528",
        category="OAuth Grant Hardening",
        description="PKCE is disabled or configured with 'plain' challenge method, leaving authorization codes vulnerable to interception.",
        remediation="Enforce PKCE with code_challenge_method=S256 for all public and confidential OAuth 2.0 clients.",
    ),
    "SSO-008": SSORule(
        rule_id="SSO-008",
        title="Weak SHA-1 XML Signature or Digest Algorithm in SAML",
        severity="HIGH",
        cwe="CWE-327",
        mitre_attack="T1606.002",
        category="SAML Cryptography",
        description="SAML configuration uses deprecated SHA-1 (rsa-sha1 / xmldsig#sha1), which is vulnerable to collision attacks.",
        remediation="Upgrade SAML signature and digest algorithms to RSA-SHA256 (xmldsig-more#rsa-sha256) and SHA-256.",
    ),
    "SSO-009": SSORule(
        rule_id="SSO-009",
        title="Plaintext HTTP Callback, Issuer, or ACS URL in SSO Config",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description="Non-localhost SSO endpoints (ACS, issuer, redirect_uri, token_endpoint) use cleartext HTTP, risking assertion or token interception.",
        remediation="Enforce HTTPS (TLS 1.2+) for all external SAML ACS, OIDC issuer, and OAuth callback URLs.",
    ),
    "SSO-010": SSORule(
        rule_id="SSO-010",
        title="Dangerous Unverified Email Account Linking Enabled",
        severity="HIGH",
        cwe="CWE-287",
        mitre_attack="T1078",
        category="Account Takeover",
        description="Automatic account linking without verified email ownership allows pre-account takeover across federated identity providers.",
        remediation="Disable allowDangerousEmailAccountLinking / trustEmail and require verified email + explicit user confirmation before linking.",
    ),
    "SSO-011": SSORule(
        rule_id="SSO-011",
        title="Refresh Token Rotation Disabled",
        severity="MEDIUM",
        cwe="CWE-613",
        mitre_attack="T1550",
        category="Session Security",
        description="Refresh token rotation/revocation is disabled, allowing stolen refresh tokens to be reused indefinitely.",
        remediation="Enable revokeRefreshToken=true / refresh token rotation with reuse detection and bounded idle timeouts.",
    ),
    "SSO-012": SSORule(
        rule_id="SSO-012",
        title="SAML XML External Entity (XXE) or Replay Protection Disabled",
        severity="MEDIUM",
        cwe="CWE-611",
        mitre_attack="T1592",
        category="SAML Parser Hardening",
        description="SAML XML parser allows external entity resolution or disables assertion replay protection.",
        remediation="Disable DTD/external entity resolution (resolve_entities=False, no_network=True) and enforce assertion ID replay caching.",
    ),
}

PATTERN_SPECS: Sequence[Tuple[str, re.Pattern[str]]] = (
    (
        "SSO-001",
        re.compile(
            r"(?:WantAssertionsSigned\s*=\s*[\"']false[\"']"
            r"|wantAssertionsSigned[\"']?\s*[:=]\s*false\b"
            r"|wantMessagesSigned[\"']?\s*[:=]\s*false\b"
            r"|skip_signature_check\s*[:=]\s*True\b"
            r"|saml\.server\.signature[\"']?\s*[:=]\s*[\"']?false\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-002",
        re.compile(
            r"(?:[\"']verify_signature[\"']\s*:\s*False\b"
            r"|verify_signature\s*=\s*False\b"
            r"|verify_sig\s*=\s*False\b"
            r"|algorithms\s*[:=]\s*\[[^\]]*[\"']none[\"'][^\]]*\])",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-003",
        re.compile(
            r"(?:redirect_?uris?[\"']?\s*[:=]\s*(?:\[\s*)?[\"'](?:\*|https?://\*[^\"']*|https?://[^\"']*\*[^\"']*)[\"'])",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-004",
        re.compile(
            r"(?:(?:client_secret|clientSecret|CLIENT_SECRET)\s*[:=]\s*[\"'](?!\s*(?:\$\{|\{\{|REPLACE|CHANGE_ME|YOUR_|<|env\.))[A-Za-z0-9._\-+/=]{12,}[\"']"
            r"|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----)",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-005",
        re.compile(
            r"(?:(?:verify_state|check_state|validate_state|verify_nonce|check_nonce)\s*[:=]\s*(?:False|false)\b"
            r"|skip_state_check\s*[:=]\s*(?:True|true)\b"
            r"|state[\"']?\s*:\s*false\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-006",
        re.compile(
            r"(?:implicitFlowEnabled[\"']?\s*[:=]\s*true\b"
            r"|directAccessGrantsEnabled[\"']?\s*[:=]\s*true\b"
            r"|response_type[\"']?\s*[:=]\s*[\"']token[\"']"
            r"|grant_type[\"']?\s*[:=]\s*[\"']password[\"'])",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-007",
        re.compile(
            r"(?:(?:use_pkce|pkce|pkceEnabled)[\"']?\s*[:=]\s*(?:False|false)\b"
            r"|code_challenge_method[\"']?\s*[:=]\s*[\"']plain[\"'])",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-008",
        re.compile(
            r"(?:xmldsig#(?:rsa-)?sha1\b"
            r"|signatureAlgorithm[\"']?\s*[:=]\s*[\"']sha1[\"'])",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-009",
        re.compile(
            r"(?:AssertionConsumerService|redirect_?uri|issuer|token_endpoint|authorization_endpoint|callback_url)[^\n]{0,80}http://(?!localhost\b|127\.0\.0\.1\b|\[::1\])",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-010",
        re.compile(
            r"(?:allowDangerousEmailAccountLinking[\"']?\s*[:=]\s*true\b"
            r"|trustEmail[\"']?\s*[:=]\s*true\b"
            r"|verifyEmail[\"']?\s*[:=]\s*false\b"
            r"|skip_email_verification\s*[:=]\s*(?:True|true)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-011",
        re.compile(
            r"(?:revokeRefreshToken[\"']?\s*[:=]\s*false\b"
            r"|refresh_token_rotation[\"']?\s*[:=]\s*(?:False|false)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "SSO-012",
        re.compile(
            r"(?:resolve_entities\s*=\s*True\b"
            r"|disable_replay_check\s*[:=]\s*(?:True|true)\b"
            r"|allow_assertion_replay\s*[:=]\s*(?:True|true)\b)",
            re.IGNORECASE,
        ),
    ),
)

SSO_FILENAME_MARKERS = (
    "saml",
    "sso",
    "oauth",
    "oidc",
    "keycloak",
    "realm",
    "shibboleth",
    "adfs",
    "okta",
    "auth0",
    "dex",
    "authentik",
    "nextauth",
    "passport",
    "auth",
    "federat",
    "idp",
)

SSO_EXTENSIONS = {".xml", ".json", ".yml", ".yaml", ".py", ".js", ".ts", ".conf", ".env", ".toml"}


def _is_sso_candidate_file(path: Path) -> bool:
    if path.suffix.lower() not in SSO_EXTENSIONS:
        return False
    name_low = path.name.lower()
    return any(marker in name_low for marker in SSO_FILENAME_MARKERS)


def _sanitize_evidence(line: str) -> str:
    masked = SECRET_REDACT_REGEX.sub(r"\1***REDACTED***\3", line.strip())
    return masked[:220]


def _compute_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 15:
        return "B"
    if score <= 35:
        return "C"
    if score <= 65:
        return "D"
    return "F"


class SSOFederationAuditor:
    """Offline static Red Team auditor for SAML 2.0, OAuth 2.0, OIDC, and SSO configs."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def discover_files(self, target_dir: str | Path) -> List[Path]:
        root = Path(target_dir)
        if not root.exists():
            return []
        if root.is_file():
            return [root]

        found: List[Path] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if not _is_sso_candidate_file(fpath):
                    continue
                try:
                    if fpath.stat().st_size <= self.max_file_bytes:
                        found.append(fpath)
                except OSError:
                    continue
        return found

    def audit_content(self, file_label: str, content: str) -> List[SSOFinding]:
        findings: List[SSOFinding] = []
        seen_fps: set[str] = set()
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue

            for rule_id, pattern in PATTERN_SPECS:
                if pattern.search(line):
                    rule = RULES[rule_id]
                    finding = SSOFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre_attack=rule.mitre_attack,
                        category=rule.category,
                        file_path=file_label,
                        line_number=idx,
                        evidence=_sanitize_evidence(line),
                        description=rule.description,
                        remediation=rule.remediation,
                    )
                    if finding.fingerprint not in seen_fps:
                        seen_fps.add(finding.fingerprint)
                        findings.append(finding)

        return findings

    def audit_directory(self, target_dir: str | Path) -> SSOAuditReport:
        root = Path(target_dir)
        files = self.discover_files(root)
        all_findings: List[SSOFinding] = []
        seen_global: set[str] = set()

        for fpath in files:
            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(fpath.relative_to(root)) if root.is_dir() else fpath.name
            for finding in self.audit_content(rel, text):
                if finding.fingerprint not in seen_global:
                    seen_global.add(finding.fingerprint)
                    all_findings.append(finding)

        all_findings.sort(
            key=lambda f: (
                -SEVERITY_WEIGHTS.get(f.severity, 0),
                f.file_path,
                f.line_number,
            )
        )

        counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        raw_score = 0
        for f in all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            raw_score += SEVERITY_WEIGHTS.get(f.severity, 0)

        risk_score = min(100, raw_score)
        return SSOAuditReport(
            target_dir=str(target_dir),
            scanned_files=len(files),
            findings=all_findings,
            risk_score=risk_score,
            grade=_compute_grade(risk_score),
            severity_counts=counts,
        )


def run_sso_federation_audit(target_dir: str | Path) -> Dict[str, Any]:
    """Convenience entry point returning a JSON-serializable RT-57 audit dictionary."""
    return SSOFederationAuditor().audit_directory(target_dir).to_dict()
