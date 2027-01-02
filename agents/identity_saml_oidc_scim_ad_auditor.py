"""Enterprise Identity Federation, SAML 2.0, OIDC/OAuth 2.1, SCIM & Active Directory Security Auditor (RT-112).

Pure Python 3 stdlib static security auditor detecting unsigned SAML assertions/XSW
gaps, weak Kerberos RC4/DES or unconstrained delegation, OAuth 2.1 PKCE/wildcard
redirect flaws, hardcoded IdP/SCIM/LDAP secrets, cleartext LDAP/missing channel
binding, ADCS ESC1/ESC8 misconfigurations, SCIM privilege escalation, and JWT/OIDC
claim validation bypasses.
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
    r"""(?i)\b(saml_sp_private_key|oidc_client_secret|scim_bearer_token|ldap_bind_password|kerberos_krbtgt_key|idp_signing_secret|ad_service_password)['"]?\s*[:=]\s*['"]?([^\s'",;}{]+)['"]?"""
)


@dataclass(frozen=True)
class AuditRule:
    """Declarative static security rule for enterprise identity federation & AD."""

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
    """Single deduplicated identity federation / Active Directory security finding."""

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
    """Aggregated enterprise identity federation, SAML, OIDC, SCIM & AD audit report."""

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
            "auditor": "identity_saml_oidc_scim_ad_auditor",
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
            "# Enterprise Identity Federation (SAML/OIDC/SCIM/AD) Security Audit Report",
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
            lines.append("No SAML, OIDC/OAuth, SCIM, or Active Directory security findings detected.")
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
                            "name": "IdentitySAMLOIDCSCIMADAuditor",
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
        rule_id="IDIAM-001",
        title="Disabled SAML 2.0 Assertion Signature Verification or XSW Schema Strictness",
        severity="CRITICAL",
        cwe="CWE-347",
        mitre="T1606.002",
        description=(
            "SAML 2.0 assertion/response signature verification or strict XML schema "
            "validation is disabled, enabling Golden SAML forgery and XML Signature Wrapping (XSW)."
        ),
        remediation=(
            "Require signed SAML responses and assertions validated against pinned IdP "
            "X.509 certificates with strict XML schema enforcement."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:saml_want_assertions_signed|saml_verify_signature|saml_strict_xml_schema)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:saml_allow_unsigned_response)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-002",
        title="Weak Kerberos Encryption (RC4/DES), AS-REP Roasting, or Unconstrained Delegation",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre="T1558",
        description=(
            "Active Directory / Kerberos permits RC4/DES ticket encryption, disables "
            "Kerberos pre-authentication (AS-REP Roasting), or enables unconstrained delegation."
        ),
        remediation=(
            "Enforce AES-256-CTS-HMAC-SHA1-96 Kerberos encryption, require Kerberos "
            "pre-authentication on all accounts, and replace unconstrained delegation with RBCD."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:kerberos_allow_rc4|kerberos_allow_des|ad_unconstrained_delegation)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:kerberos_preauth_required)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-003",
        title="OAuth 2.1 / OIDC Missing PKCE, Wildcard Redirect URI, or Legacy Implicit Flow",
        severity="CRITICAL",
        cwe="CWE-601",
        mitre="T1528",
        description=(
            "OAuth 2.1/OIDC disables PKCE (S256) or state CSRF validation, allows wildcard "
            "redirect_uri matching, or enables the deprecated implicit grant flow."
        ),
        remediation=(
            "Require Authorization Code Flow with PKCE (S256), enforce exact redirect_uri "
            "allowlists and cryptographic state parameters, and disable implicit grants."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:oauth_pkce_required|oidc_state_validation)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:oauth_allow_wildcard_redirect|oauth_implicit_flow_enabled)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-004",
        title="Hardcoded SAML Signing Key, OIDC Client Secret, SCIM Token, or LDAP Bind Password",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Static SAML private keys, OIDC client secrets, SCIM bearer tokens, LDAP "
            "bind passwords, or krbtgt keys are hardcoded in source or configuration."
        ),
        remediation=(
            "Store IdP, SCIM, and directory credentials in an HSM or secrets manager "
            "referenced via environment variables and rotate any exposed secrets."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:saml_sp_private_key|oidc_client_secret|scim_bearer_token|ldap_bind_password|kerberos_krbtgt_key|idp_signing_secret|ad_service_password)['"]?\s*[:=]\s*['"]?[A-Za-z0-9_\-!@#$%^&*]{6,}['"]?"""
            ),
        ),
        safe_patterns=(
            re.compile(r"""(?i)(?:\$\{|os\.environ|getenv|vault:|secret_ref|hsm:|kms:|<redacted>|changeme|placeholder|example)"""),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-005",
        title="Cleartext LDAP Transport or Disabled LDAP Signing / Channel Binding",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Directory authentication uses plaintext ldap://, disables LDAP signing, "
            "or omits EPA channel binding, permitting NTLM relay and credential sniffing."
        ),
        remediation=(
            "Mandate LDAPS (TLS 1.3) or StartTLS with LDAP signing and Extended "
            "Protection for Authentication (channel binding) enabled on all domain controllers."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:ldap_url)['"]?\s*[:=]\s*['"]?ldap://"""
            ),
            re.compile(
                r"""(?i)\b(?:ldap_signing_required|ldap_channel_binding|ad_ldaps_enforced)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-006",
        title="Vulnerable ADCS Certificate Template (ESC1 Enrollee-Supplies-Subject / ESC8 HTTP)",
        severity="HIGH",
        cwe="CWE-269",
        mitre="T1649",
        description=(
            "Active Directory Certificate Services (ADCS) enables CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT "
            "(ESC1), unencrypted HTTP Web Enrollment (ESC8), or SAN impersonation without approval."
        ),
        remediation=(
            "Disable CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT on authentication templates, disable "
            "HTTP ADCS web enrollment (enforce HTTPS + EPA), and require CA manager approval."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:adcs_enrollee_supplies_subject|adcs_http_web_enrollment|adcs_allow_san_impersonation)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:adcs_manager_approval_required)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-007",
        title="Unauthenticated or Over-Privileged SCIM Provisioning Allowing Admin Escalation",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1098",
        description=(
            "SCIM 2.0 provisioning endpoint omits authentication, tenant-scope checks, "
            "IP allowlisting, or permits external IdP sync to grant super-admin privileges."
        ),
        remediation=(
            "Authenticate SCIM endpoints with short-lived OAuth2 tokens, enforce strict "
            "tenant-boundary checks, and block SCIM from directly assigning super-admin roles."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:scim_auth_required|scim_ip_allowlist_enabled|scim_verify_tenant_scope)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:scim_allow_admin_role_sync)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-008",
        title="Missing OIDC ID-Token Nonce, Audience, Issuer, or JWT alg=none Validation",
        severity="HIGH",
        cwe="CWE-347",
        mitre="T1550.001",
        description=(
            "OIDC Relying Party skips nonce, audience (aud), or issuer (iss) validation, "
            "or allows unsigned JWT alg=none tokens, enabling cross-app token confusion."
        ),
        remediation=(
            "Strictly verify JWT signature algorithms against an explicit allowlist and "
            "validate iss, aud, exp, and nonce claims on every OIDC ID token."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:oidc_verify_nonce|oidc_verify_audience|oidc_verify_issuer)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:jwt_allow_alg_none)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-009",
        title="Disabled IdP Federation Audit Logging, Kerberos Audit Events, or SAML Replay Cache",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.001",
        description=(
            "Federation audit logging, SCIM provisioning trails, Kerberos audit events, "
            "or SAML assertion replay-cache tracking are disabled."
        ),
        remediation=(
            "Enable immutable IdP, SCIM, and Kerberos audit logging shipped to SIEM and "
            "enforce a distributed SAML assertion ID replay cache."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:idp_audit_logging|scim_provisioning_audit_log|ad_kerberos_audit_events|saml_replay_cache_enabled)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-010",
        title="Disabled OAuth Refresh Token Rotation, Idle Timeout, or Federated Single Logout",
        severity="MEDIUM",
        cwe="CWE-613",
        mitre="T1550",
        description=(
            "OAuth refresh token rotation with reuse detection, idle session timeouts, "
            "or SAML SLO / OIDC back-channel logout are disabled, prolonging stolen sessions."
        ),
        remediation=(
            "Enable OAuth refresh token rotation with automatic family revocation on reuse, "
            "enforce idle session timeouts, and wire OIDC back-channel logout / SAML SLO."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:oauth_refresh_token_rotation|saml_slo_enabled|idp_session_idle_timeout_enforced|oidc_backchannel_logout)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-011",
        title="Missing IdP Token-Endpoint Rate Limiting or Password-Spray Smart Lockout",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre="T1110",
        description=(
            "Rate limiting on OAuth token/authorize or SCIM endpoints and AD smart lockout "
            "are disabled, leaving identity infrastructure exposed to password spraying."
        ),
        remediation=(
            "Enforce per-IP and per-account rate limiting on token, authorize, and SCIM "
            "endpoints alongside adaptive password-spray smart lockout."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:idp_token_rate_limit|ad_smart_lockout_enabled|scim_api_rate_limit|oauth_authorize_throttling)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="IDIAM-012",
        title="Verbose SAML/OIDC Diagnostics, LDAP Anonymous Bind, or SCIM Hash Exposure",
        severity="LOW",
        cwe="CWE-200",
        mitre="T1087",
        description=(
            "Production IdP dumps raw SAML assertions/verbose OIDC errors, permits LDAP "
            "anonymous binds, or exposes password hashes in SCIM payloads."
        ),
        remediation=(
            "Disable SAML assertion dumping and LDAP anonymous binds, return generic "
            "OIDC error messages, and strip credential attributes from SCIM responses."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:saml_debug_dump_assertions|oidc_verbose_error_details|ldap_anonymous_bind|scim_expose_password_hashes)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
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


class IdentitySAMLOIDCSCIMADAuditor:
    """Static security auditor for SAML 2.0, OIDC/OAuth 2.1, SCIM, and Active Directory."""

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


def audit_identity_saml_oidc_scim_ad(target: str | Path) -> AuditReport:
    """Convenience entry point to audit a file or directory for IDIAM-001..IDIAM-012."""
    return IdentitySAMLOIDCSCIMADAuditor().audit_path(target)


__all__ = [
    "AuditFinding",
    "AuditReport",
    "AuditRule",
    "IdentitySAMLOIDCSCIMADAuditor",
    "RULES",
    "audit_identity_saml_oidc_scim_ad",
]
