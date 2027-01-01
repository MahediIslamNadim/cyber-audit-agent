"""RT-83: Feature Flags, Remote Config & Experimentation Platform Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for detecting security risks across
feature-flag and remote-configuration systems (LaunchDarkly, Unleash, Flagsmith,
Statsig, Split, GrowthBook, Firebase Remote Config, OpenFeature):
- Hardcoded server SDK keys & admin API tokens
- Fail-open security/auth-bypass flag defaults & production kill-switch bypasses
- Client-side flag overrides via query params, headers, or localStorage
- Cleartext HTTP remote config polling & disabled payload signature verification
- Raw PII/secret leakage in targeting contexts
- Dynamic code execution (eval/exec) or SSRF driven by remote config values
- Unauthenticated flag mutation APIs, full-flag bootstrap leaks & disabled audit logs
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

_SDK_KEY_REDACT_RE = re.compile(
    r"(?i)(\b(?:launchdarkly_?sdk_?key|unleash_?api_?token|statsig_?server_?secret|"
    r"flagsmith_?server_?key|split_?api_?key|growthbook_?secret|sdk_?key|api_?token)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)
_PREFIX_TOKEN_REDACT_RE = re.compile(
    r"(?i)\b(?:sdk|secret|server)-[a-z0-9_-]{12,}\b"
)


@dataclass(frozen=True)
class FeatureFlagRule:
    """Declarative rule definition for feature-flag & remote-config security auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class FeatureFlagFinding:
    """Single deduplicated feature-flag or remote-config security finding."""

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
class FeatureFlagAuditReport:
    """Aggregated report returned by FeatureFlagsRemoteConfigAuditor."""

    target: str
    files_scanned: int
    findings: list[FeatureFlagFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "FeatureFlagsRemoteConfigAuditor",
            "rule_pack": "RT-83",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": dict(self.severity_counts),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Feature Flags & Remote Config Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Findings:** {len(self.findings)} "
            f"(CRITICAL: {self.severity_counts['CRITICAL']}, "
            f"HIGH: {self.severity_counts['HIGH']}, "
            f"MEDIUM: {self.severity_counts['MEDIUM']}, "
            f"LOW: {self.severity_counts['LOW']})",
            "",
        ]
        if not self.findings:
            lines.append("No feature-flag or remote-config security issues detected.")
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
                            "name": "cyber-audit-agent/FeatureFlagsRemoteConfigAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


DEFAULT_RULES: tuple[FeatureFlagRule, ...] = (
    FeatureFlagRule(
        rule_id="FF-001",
        title="Hardcoded Feature Flag Server SDK Key or Admin API Token",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "Hardcoded server-side SDK keys or admin tokens for LaunchDarkly, Unleash, "
            "Statsig, Flagsmith, Split, or GrowthBook allow attackers to read targeting "
            "rules or toggle production flags remotely."
        ),
        remediation=(
            "Inject SDK keys strictly via runtime secret managers or environment variables; "
            "never commit server SDK keys or embed them in client-side bundles."
        ),
        pattern=re.compile(
            r"(?i)(?:\b(?:LAUNCHDARKLY_SDK_KEY|UNLEASH_API_TOKEN|STATSIG_SERVER_SECRET|"
            r"FLAGSMITH_SERVER_KEY|SPLIT_API_KEY|GROWTHBOOK_SECRET)\s*[:=]\s*['\"]?[A-Za-z0-9_.:-]{12,}['\"]?|"
            r"['\"](?:sdk|secret|server)-[a-z0-9_-]{16,}['\"])"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-002",
        title="Fail-Open Security or Auth-Bypass Feature Flag Default",
        severity="CRITICAL",
        cwe="CWE-636",
        mitre_attack="T1562.001",
        description=(
            "Evaluating a security-sensitive flag (bypass, admin, auth-skip, disable-mfa, "
            "debug-access) with a fail-open default (True/true) grants unauthorized access "
            "whenever the flag provider is unreachable or misconfigured."
        ),
        remediation=(
            "Always default security-bypass and privileged flags to False (fail-closed) "
            "and enforce authorization independently on the server."
        ),
        pattern=re.compile(
            r"(?i)\b(?:variation|is_enabled|isEnabled|get_boolean_value|getBooleanValue|"
            r"getFlag|useFlag|checkGate)\s*\([^)\n]*['\"][^'\"]*"
            r"(?:bypass|skip_?auth|disable_?mfa|admin_?override|disable_?rbac|allow_?all|debug_?admin)"
            r"[^'\"]*['\"][^)\n]*,\s*(?:True|true)\b"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-003",
        title="Security Control Disabled via Static Feature Flag Configuration",
        severity="CRITICAL",
        cwe="CWE-285",
        mitre_attack="T1548",
        description=(
            "Security-critical kill switches (bypass_auth, disable_mfa, skip_rbac, "
            "disable_csrf, disable_rate_limit) enabled in configuration files weaken "
            "production authentication and access controls."
        ),
        remediation=(
            "Remove permanent auth-bypass flags from production configs and require "
            "dual-approval with time-boxed expiration for emergency kill switches."
        ),
        pattern=re.compile(
            r"(?i)(?:['\"]?(?:bypass_?auth|disable_?mfa|skip_?rbac|disable_?csrf|"
            r"allow_?impersonation|disable_?rate_?limit)['\"]?\s*[:=]\s*true\b)"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-004",
        title="Client-Side Feature Flag Override via Query Params, Headers, or localStorage",
        severity="HIGH",
        cwe="CWE-602",
        mitre_attack="T1078",
        description=(
            "Allowing untrusted clients to override feature flags via URL query parameters, "
            "HTTP headers, or browser localStorage enables trivial privilege escalation "
            "and paywall or security-gate bypasses."
        ),
        remediation=(
            "Disable client-side flag overrides in production and restrict QA overrides "
            "to authenticated internal identities on non-production environments."
        ),
        pattern=re.compile(
            r"(?i)(?:localStorage\.getItem\s*\(\s*['\"](?:ff_|feature_|flag_)[^'\"]*['\"]|"
            r"URLSearchParams\b[^;\n]*(?:ff_|flag_override|feature_override)|"
            r"['\"]X-(?:Feature|Flag)-Override['\"]|"
            r"\ballow_?client_?override\s*[:=]\s*true\b)"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-005",
        title="Cleartext HTTP Remote Config or Feature Flag Relay Endpoint",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1557",
        description=(
            "Fetching feature flags or remote configuration over unencrypted HTTP allows "
            "on-path attackers to tamper with flag states and hijack application behavior."
        ),
        remediation="Enforce HTTPS (TLS 1.3) for all remote config and flag relay endpoints.",
        pattern=re.compile(
            r"(?i)\b(?:unleash|flagsmith|launchdarkly|remote_?config|flag_?server|"
            r"split_?url|growthbook|statsig)[^;\n]{0,40}http://(?!localhost\b|127\.0\.0\.1\b)"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-006",
        title="Raw PII or Secret Attributes Sent in Flag Targeting Context",
        severity="HIGH",
        cwe="CWE-359",
        mitre_attack="T1530",
        description=(
            "Sending raw sensitive attributes (SSN, passwords, credit card numbers, "
            "access tokens) inside feature-flag targeting contexts leaks regulated data "
            "to third-party SaaS analytics and flag providers."
        ),
        remediation=(
            "Pass only opaque pseudonymous user IDs or non-sensitive cohort attributes "
            "in flag targeting contexts and mark private attributes explicitly."
        ),
        pattern=re.compile(
            r"(?i)\b(?:targeting|flag_?context|ld_?context|ld_?user|user_?attrs?|"
            r"custom_?attributes)\b[^;\n]{0,80}\b(?:ssn|password|credit_?card|"
            r"card_?number|secret_?key|access_?token)\b"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-007",
        title="Dynamic Code Execution Driven by Remote Config or Feature Flag Value",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_attack="T1059",
        description=(
            "Passing remote configuration or feature-flag string payloads into eval(), "
            "exec(), or new Function() turns any flag console compromise into immediate RCE."
        ),
        remediation=(
            "Treat remote config values strictly as typed data (booleans, enums, numbers) "
            "and never evaluate them as executable code."
        ),
        pattern=re.compile(
            r"(?i)\b(?:eval|exec|new\s+Function)\s*\([^)\n]*"
            r"(?:remote_?config|flag_?value|get_?string_?value|getStringValue|variation\s*\()"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-008",
        title="Unvalidated Dynamic URL / SSRF Driven by Remote Config or Flag",
        severity="HIGH",
        cwe="CWE-918",
        mitre_attack="T1090",
        description=(
            "Issuing server-side HTTP requests directly to URLs fetched from remote config "
            "or feature flags without host allowlisting enables SSRF and cloud metadata theft."
        ),
        remediation=(
            "Validate remote-config endpoints against a strict HTTPS domain allowlist "
            "and block RFC1918/link-local/metadata IP ranges."
        ),
        pattern=re.compile(
            r"(?i)\b(?:requests\.(?:get|post|put)|urllib\.request\.urlopen|fetch|axios\.(?:get|post))\s*\(\s*"
            r"(?:remote_?config\.|flags?\.|flag_?client\.|ld_?client\.variation|get_?string_?value)"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-009",
        title="Disabled Remote Config Payload Signature or Integrity Verification",
        severity="HIGH",
        cwe="CWE-345",
        mitre_attack="T1565.002",
        description=(
            "Disabling cryptographic signature or payload verification on remote config "
            "bundles allows tampered flags or malicious configuration injection."
        ),
        remediation="Enforce cryptographic signature verification on signed remote-config payloads.",
        pattern=re.compile(
            r"(?i)(?:\bverify_?config_?signature\s*[:=]\s*false\b|"
            r"\bskip_?config_?signature\s*[:=]\s*true\b|"
            r"\ballow_?unsigned_?config\s*[:=]\s*true\b|"
            r"\bvalidate_?flag_?payload\s*[:=]\s*false\b)"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-010",
        title="Client-Side Flag Bootstrap Exposing All Flags or Internal Targeting Rules",
        severity="MEDIUM",
        cwe="CWE-200",
        mitre_attack="T1592",
        description=(
            "Bootstrapping all server-side flags or raw targeting rules to browser clients "
            "leaks unreleased features, internal customer lists, and admin flag names."
        ),
        remediation=(
            "Set client_side_only=True when bootstrapping flags and evaluate sensitive "
            "targeting rules strictly on the server."
        ),
        pattern=re.compile(
            r"(?i)(?:\ball_?flags_?state\s*\([^)\n]*client_?side_?only\s*=\s*False\b|"
            r"\bexpose_?all_?flags\s*[:=]\s*true\b|"
            r"\bsend_?targeting_?rules_?to_?client\s*[:=]\s*true\b|"
            r"\bbootstrap_?all_?flags\s*[:=]\s*true\b)"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-011",
        title="Disabled Feature Flag Change Audit Logging or Webhook HMAC Verification",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.008",
        description=(
            "Turning off change audit logs or webhook HMAC verification blinds incident "
            "responders to unauthorized flag flips and allows spoofed webhook events."
        ),
        remediation=(
            "Stream all flag mutations to an immutable SIEM audit trail and verify "
            "HMAC signatures on incoming flag webhooks."
        ),
        pattern=re.compile(
            r"(?i)(?:\baudit_?flag_?changes\s*[:=]\s*false\b|"
            r"\bflag_?audit_?log\s*[:=]\s*false\b|"
            r"\bwebhook_?verify_?hmac\s*[:=]\s*false\b|"
            r"\bdisable_?change_?audit\s*[:=]\s*true\b)"
        ),
    ),
    FeatureFlagRule(
        rule_id="FF-012",
        title="Unauthenticated Flag Management or Client-Key Write Exposure",
        severity="MEDIUM",
        cwe="CWE-284",
        mitre_attack="T1078",
        description=(
            "Exposing flag management APIs without authentication or allowing client-side "
            "keys to mutate flag state lets external users alter production behavior."
        ),
        remediation=(
            "Enforce RBAC + SSO authentication on all flag management endpoints and "
            "keep client evaluation keys strictly read-only."
        ),
        pattern=re.compile(
            r"(?i)(?:\bflag_?admin_?auth\s*[:=]\s*false\b|"
            r"\brequire_?auth_?for_?flags\s*[:=]\s*false\b|"
            r"\bclient_?key_?can_?write\s*[:=]\s*true\b|"
            r"\ballow_?anonymous_?flag_?mutation\s*[:=]\s*true\b)"
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    redacted = line.strip()
    redacted = _SDK_KEY_REDACT_RE.sub(r"\1'[REDACTED]'", redacted)
    redacted = _PREFIX_TOKEN_REDACT_RE.sub("[REDACTED_SDK_KEY]", redacted)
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


def _score_and_grade(findings: Iterable[FeatureFlagFinding]) -> tuple[int, str, dict[str, int]]:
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
    return score, grade, counts


class FeatureFlagsRemoteConfigAuditor:
    """Static Red Team auditor for feature-flag and remote-config security."""

    def __init__(self, rules: Iterable[FeatureFlagRule] = DEFAULT_RULES) -> None:
        self.rules: tuple[FeatureFlagRule, ...] = tuple(rules)

    def audit_file(self, file_path: str | Path, root: Path | None = None) -> list[FeatureFlagFinding]:
        path = Path(file_path)
        if not path.is_file():
            return []
        ext = path.suffix.lower()
        rel_path = str(path.relative_to(root)) if root else path.name
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        findings: list[FeatureFlagFinding] = []
        seen_fingerprints: set[str] = set()
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            if _is_comment_line(raw_line, ext):
                continue
            for rule in self.rules:
                if rule.pattern.search(raw_line):
                    finding = FeatureFlagFinding(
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

    def audit_path(self, target: str | Path) -> FeatureFlagAuditReport:
        target_path = Path(target)
        findings: list[FeatureFlagFinding] = []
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

        score, grade, counts = _score_and_grade(findings)
        return FeatureFlagAuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=findings,
            risk_score=score,
            grade=grade,
            severity_counts=counts,
        )
