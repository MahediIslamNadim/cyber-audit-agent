"""Red Team Multi-Tenant Isolation, PostgreSQL RLS & BOLA/IDOR Security Auditor (RT-47).

Pure-stdlib static security auditor for multi-tenant SaaS applications, ORMs,
PostgreSQL Row-Level Security (RLS) policies, and RBAC/ABAC authorization logic.

Rules:
- MT-001 (CRITICAL, CWE-639): Direct object lookup without tenant/owner scoping (BOLA/IDOR)
- MT-002 (CRITICAL, CWE-284): PostgreSQL RLS disabled, BYPASSRLS granted, or allow-all policy
- MT-003 (CRITICAL, CWE-284): Client-supplied tenant/org header or query parameter trusted directly
- MT-004 (HIGH,     CWE-915): Mass assignment of model attributes from raw request payloads
- MT-005 (HIGH,     CWE-668): Explicit tenant-isolation bypass or cross-tenant override enabled
- MT-006 (HIGH,     CWE-862): Fail-open RBAC, disabled authorization, or admin default role

100% offline, Docker-free Ubuntu VPS compatible, with automatic credential
redaction in evidence snippets and 1 MB bounded file reads.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_FILE_BYTES: int = 1_048_576  # 1 MB per-file safety limit

SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "coverage",
        ".tox",
        "vendor",
    }
)

SCANNABLE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".sql",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".env",
        ".go",
        ".java",
        ".rb",
        ".php",
        ".cs",
    }
)

SCANNABLE_FILENAMES: frozenset[str] = frozenset(
    {
        ".env",
        ".env.example",
        "schema.sql",
        "policies.sql",
    }
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"(?i)(https?://)([^:@/\s]+):([^@/\s]+)@"),
        r"\1[REDACTED]:[REDACTED]@",
    ),
    (
        re.compile(
            r"(?i)\b(api[_-]?key|secret|token|password|passwd|pwd|auth[_-]?token)"
            r'(\s*[:=]\s*["\']?)([A-Za-z0-9_\-./+=]{6,})(["\']?)'
        ),
        r"\1\2[REDACTED]\4",
    ),
    (
        re.compile(r"\b(sk_(?:live|test)_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16})\b"),
        "[REDACTED]",
    ),
)

# --- Rule Regexes ---

# MT-001: Direct object lookup by raw request/param ID without tenant/owner scope
_MT001_DIRECT_LOOKUP_RE = re.compile(
    r"(?:"
    r"\.objects\.get\s*\(\s*(?:id|pk)\s*=\s*(?:request\.|req\.|params\.|[a-z_]*id\b)"
    r"|\.findById\s*\(\s*req\.(?:params|query|body)\."
    r"|\.findUnique\s*\(\s*\{\s*where\s*:\s*\{\s*id\s*:\s*req\.(?:params|query|body)\."
    r"|\.filter_by\s*\(\s*id\s*=\s*(?:request\.|req\.|[a-z_]*id\b)\s*\)"
    r")",
    re.IGNORECASE,
)
_MT001_TENANT_SCOPE_GUARD_RE = re.compile(
    r"\b(?:tenant_id|tenantId|org_id|orgId|organization_id|owner_id|ownerId|user_id|userId|account_id)\b"
)

# MT-002: PostgreSQL RLS disabled, BYPASSRLS granted, or allow-all policy
_MT002_RLS_BYPASS_RE = re.compile(
    r"(?:"
    r"\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b"
    r"|\bBYPASSRLS\b"
    r"|\bSET\s+(?:LOCAL\s+)?row_security\s*=\s*['\"]?off['\"]?"
    r"|\bCREATE\s+POLICY\b[^\n]*(?:\bUSING\s*\(\s*true\s*\)|\bWITH\s+CHECK\s*\(\s*true\s*\))"
    r")",
    re.IGNORECASE,
)

# MT-003: Client-supplied tenant/org header or query parameter trusted directly
_MT003_CLIENT_TENANT_RE = re.compile(
    r"(?:"
    r"\brequest\.headers\.get\s*\(\s*[\"']x-(?:tenant|org|organization|account)-id[\"']"
    r"|\breq\.headers\s*\[\s*[\"']x-(?:tenant|org|organization|account)-id[\"']\s*\]"
    r"|\brequest\.(?:args|GET|query_params)\.get\s*\(\s*[\"'](?:tenant_id|org_id|organization_id)[\"']"
    r"|\breq\.(?:query|body)\.(?:tenantId|tenant_id|orgId|org_id|organizationId)\b"
    r")",
    re.IGNORECASE,
)

# MT-004: Mass assignment of model attributes from raw request payloads
_MT004_MASS_ASSIGNMENT_RE = re.compile(
    r"(?:"
    r"\b[A-Z][A-Za-z0-9_]*\s*\(\s*\*\*\s*(?:request\.(?:json|data|POST|form)|req\.body|payload)\b"
    r"|\.(?:create|update|findByIdAndUpdate)\s*\(\s*(?:[^,\n]+,\s*)?req\.body\s*\)"
    r"|\bfields\s*=\s*[\"']__all__[\"']"
    r"|\bexclude\s*=\s*\[\s*\]"
    r")",
    re.IGNORECASE,
)

# MT-005: Explicit tenant-isolation bypass or cross-tenant override enabled
_MT005_TENANT_BYPASS_RE = re.compile(
    r"(?:"
    r"[\"']?(?:DISABLE_TENANT_ISOLATION|SKIP_TENANT_CHECK|ALLOW_CROSS_TENANT|BYPASS_RLS)[\"']?"
    r"\s*[:=]\s*[\"']?(?:true|1|yes)[\"']?"
    r"|[\"']?(?:tenant_isolation|enforce_tenant_scope)[\"']?\s*[:=]\s*[\"']?(?:false|0)[\"']?"
    r")",
    re.IGNORECASE,
)

# MT-006: Fail-open RBAC, disabled authorization, or admin default role
_MT006_RBAC_FAIL_OPEN_RE = re.compile(
    r"(?:"
    r"[\"']?(?:rbac_enabled|enforce_rbac|authz_enabled|require_permission)[\"']?\s*[:=]\s*[\"']?(?:false|0)[\"']?"
    r"|[\"']?default_role[\"']?\s*[:=]\s*[\"'](?:admin|administrator|superuser|owner|root)[\"']"
    r"|\bpermission_classes\s*=\s*\[\s*AllowAny\s*\]"
    r"|\bif\s+not\s+(?:role|permission|user_role)\s*:\s*return\s+True\b"
    r")",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    """Mask embedded credentials, API keys, and tokens in evidence snippets."""
    masked = text
    for pattern, replacement in _SECRET_PATTERNS:
        masked = pattern.sub(replacement, masked)
    return masked


def _truncate_snippet(line: str, max_len: int = 180) -> str:
    cleaned = redact_secrets(line.strip())
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max_len - 3] + "..."


@dataclass(frozen=True)
class MultiTenantIDORFinding:
    """Single security finding from the multi-tenant & BOLA/IDOR auditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    evidence: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "mitre_attack": self.mitre_attack,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class MultiTenantIDORAuditReport:
    """Aggregated report for RT-47 multi-tenant isolation & BOLA/IDOR audit."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list[MultiTenantIDORFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "RT-47 Multi-Tenant Isolation, RLS & BOLA/IDOR Security Auditor",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines: list[str] = [
            "# RT-47 Multi-Tenant Isolation, RLS & BOLA/IDOR Security Audit",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned} (Skipped: {self.files_skipped})",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, "
                f"MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No multi-tenant isolation, RLS, or BOLA/IDOR vulnerabilities detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Finding |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| {f.rule_id} | {f.severity} | {f.cwe} | {f.mitre_attack} | {loc} | {f.title} |"
            )

        lines.append("")
        lines.append("## Remediation Details")
        lines.append("")
        for f in self.findings:
            lines.append(f"### {f.rule_id}: {f.title} ({f.severity})")
            lines.append(f"- **Location:** `{f.file_path}:{f.line_number}`")
            lines.append(f"- **Evidence:** `{f.evidence}`")
            lines.append(f"- **Remediation:** {f.remediation}")
            lines.append("")
        return "\n".join(lines)


class MultiTenantIDORSecurityAuditor:
    """Static security auditor for multi-tenant isolation, RLS, and BOLA/IDOR risks."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        if path.name in SCANNABLE_FILENAMES:
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def _has_nearby_tenant_scope(self, lines: list[str], idx: int) -> bool:
        start = max(0, idx - 2)
        end = min(len(lines), idx + 3)
        window = "\n".join(lines[start:end])
        return bool(_MT001_TENANT_SCOPE_GUARD_RE.search(window))

    def scan_text(self, content: str, source_name: str = "<inline>") -> list[MultiTenantIDORFinding]:
        """Scan text content and return all matched multi-tenant/IDOR findings."""
        findings: list[MultiTenantIDORFinding] = []
        lines = content.splitlines()
        seen: set[tuple[str, int]] = set()

        def add_finding(
            rule_id: str,
            title: str,
            severity: str,
            cwe: str,
            mitre_attack: str,
            line_idx: int,
            remediation: str,
        ) -> None:
            key = (rule_id, line_idx + 1)
            if key in seen:
                return
            seen.add(key)
            findings.append(
                MultiTenantIDORFinding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    cwe=cwe,
                    mitre_attack=mitre_attack,
                    file_path=source_name,
                    line_number=line_idx + 1,
                    evidence=_truncate_snippet(lines[line_idx]),
                    remediation=remediation,
                )
            )

        for idx, line in enumerate(lines):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", "--")):
                continue

            # MT-001: Direct object lookup without tenant/owner scoping (BOLA/IDOR)
            if _MT001_DIRECT_LOOKUP_RE.search(line) and not self._has_nearby_tenant_scope(lines, idx):
                add_finding(
                    rule_id="MT-001",
                    title="Direct Object Lookup Without Tenant or Owner Scoping (BOLA/IDOR)",
                    severity="CRITICAL",
                    cwe="CWE-639",
                    mitre_attack="T1078",
                    line_idx=idx,
                    remediation=(
                        "Always scope direct object queries by the authenticated user's tenant_id "
                        "or owner_id (e.g., filter(id=obj_id, tenant_id=current_user.tenant_id)) "
                        "and enforce database-level Row-Level Security."
                    ),
                )

            # MT-002: PostgreSQL RLS disabled, BYPASSRLS granted, or allow-all policy
            if _MT002_RLS_BYPASS_RE.search(line):
                add_finding(
                    rule_id="MT-002",
                    title="PostgreSQL Row-Level Security (RLS) Disabled or Allow-All Policy",
                    severity="CRITICAL",
                    cwe="CWE-284",
                    mitre_attack="T1548",
                    line_idx=idx,
                    remediation=(
                        "Enable and FORCE ROW LEVEL SECURITY on all multi-tenant tables, avoid "
                        "BYPASSRLS for application roles, and restrict USING/WITH CHECK policies "
                        "to tenant_id = current_setting('app.tenant_id', true)::uuid."
                    ),
                )

            # MT-003: Client-supplied tenant/org header or query parameter trusted directly
            if _MT003_CLIENT_TENANT_RE.search(line):
                add_finding(
                    rule_id="MT-003",
                    title="Client-Supplied Tenant/Org Identifier Trusted Directly",
                    severity="CRITICAL",
                    cwe="CWE-284",
                    mitre_attack="T1078",
                    line_idx=idx,
                    remediation=(
                        "Derive tenant_id exclusively from verified server-side session or signed "
                        "JWT claims; if accepting an X-Tenant-ID header for multi-org switching, "
                        "verify explicit membership in the database before setting tenant context."
                    ),
                )

            # MT-004: Mass assignment of model attributes from raw request payloads
            if _MT004_MASS_ASSIGNMENT_RE.search(line):
                add_finding(
                    rule_id="MT-004",
                    title="Mass Assignment From Unfiltered Request Payload",
                    severity="HIGH",
                    cwe="CWE-915",
                    mitre_attack="T1098",
                    line_idx=idx,
                    remediation=(
                        "Explicitly allowlist editable fields via Pydantic/DRF/Zod schemas and "
                        "never pass raw request.json/req.body or fields='__all__' into models."
                    ),
                )

            # MT-005: Explicit tenant-isolation bypass or cross-tenant override enabled
            if _MT005_TENANT_BYPASS_RE.search(line):
                add_finding(
                    rule_id="MT-005",
                    title="Tenant-Isolation Guard Disabled or Cross-Tenant Bypass Enabled",
                    severity="HIGH",
                    cwe="CWE-668",
                    mitre_attack="T1530",
                    line_idx=idx,
                    remediation=(
                        "Remove DISABLE_TENANT_ISOLATION / SKIP_TENANT_CHECK / BYPASS_RLS flags "
                        "from runtime configs and ensure tenant isolation is enforced by default."
                    ),
                )

            # MT-006: Fail-open RBAC, disabled authorization, or admin default role
            if _MT006_RBAC_FAIL_OPEN_RE.search(line):
                add_finding(
                    rule_id="MT-006",
                    title="Fail-Open RBAC, Disabled AuthZ, or Privileged Default Role",
                    severity="HIGH",
                    cwe="CWE-862",
                    mitre_attack="T1078",
                    line_idx=idx,
                    remediation=(
                        "Enforce fail-closed authorization (deny by default when role/permission "
                        "is missing), assign least-privilege default roles, and protect routes with "
                        "explicit authentication and RBAC/ABAC checks."
                    ),
                )

        return findings

    def scan_file(self, file_path: str | Path) -> MultiTenantIDORAuditReport:
        """Scan a single file and return a MultiTenantIDORAuditReport."""
        path = Path(file_path)
        report = MultiTenantIDORAuditReport(target=str(path))
        if not path.is_file():
            report.files_skipped += 1
            return report

        try:
            size = path.stat().st_size
        except OSError:
            report.files_skipped += 1
            return report

        if size > self.max_file_bytes:
            report.files_skipped += 1
            return report

        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            report.files_skipped += 1
            return report

        report.files_scanned = 1
        report.findings.extend(self.scan_text(content, source_name=str(path)))
        return report

    def scan_directory(self, directory: str | Path) -> MultiTenantIDORAuditReport:
        """Recursively scan a directory for multi-tenant isolation & BOLA/IDOR risks."""
        root = Path(directory)
        report = MultiTenantIDORAuditReport(target=str(root))
        if not root.exists():
            return report

        if root.is_file():
            return self.scan_file(root)

        for path in sorted(root.rglob("*")):
            if any(part in SKIP_DIRS for part in path.relative_to(root).parts):
                continue
            if not path.is_file():
                continue
            if not self._is_scannable(path):
                continue

            try:
                size = path.stat().st_size
            except OSError:
                report.files_skipped += 1
                continue

            if size > self.max_file_bytes:
                report.files_skipped += 1
                continue

            try:
                content = path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                report.files_skipped += 1
                continue

            report.files_scanned += 1
            rel_path = str(path.relative_to(root))
            report.findings.extend(self.scan_text(content, source_name=rel_path))

        return report


def run_multitenant_idor_audit(target: str | Path) -> MultiTenantIDORAuditReport:
    """Convenience entrypoint to audit a file or directory for RT-47 issues."""
    auditor = MultiTenantIDORSecurityAuditor()
    return auditor.scan_directory(target)
