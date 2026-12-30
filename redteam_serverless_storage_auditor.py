"""RT-43: Serverless, Edge Function & Cloud Storage (S3/GCS/Blob) Security Auditor.

Offline, pure-stdlib static security auditor for AWS Lambda, Cloudflare Workers,
Vercel/Netlify Edge Functions, and S3 / GCS / R2 / Azure Blob storage code and
configuration manifests.

Rules:
    SRV-001 (Critical): Public S3/GCS/Azure Blob bucket ACL or disabled public-access block (CWE-732)
    SRV-002 (High):     Disabled object-storage encryption or HTTPS-only transport enforcement (CWE-311)
    SRV-003 (High):     Unauthenticated Lambda Function URL or Serverless API Gateway route (CWE-306)
    SRV-004 (High):     Overly long-lived S3/GCS presigned URL expiration (>= 24 hours) (CWE-613)
    SRV-005 (High):     Plaintext secret embedded in serverless/edge config vars block (CWE-798)
    SRV-006 (Medium):   Object-storage versioning or soft-delete disabled (ransomware risk) (CWE-693)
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
    ".mjs",
    ".cjs",
    ".yaml",
    ".yml",
    ".toml",
    ".json",
    ".tf",
    ".hcl",
    ".go",
    ".java",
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
    ".serverless",
    ".vercel",
}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

# Redact literal secret values in snippets
_SECRET_REDACT_RE = re.compile(
    r"""(?i)((?:secret|api_key|apikey|token|password|private_key|webhook_secret|db_pass)\w*["']?\s*[:=]\s*["'])([^"'$\{\}]{6,})(["'])"""
)


def _redact_snippet(line: str, max_len: int = 180) -> str:
    """Trim and redact literal secrets in code snippets."""
    cleaned = _SECRET_REDACT_RE.sub(r"\1[REDACTED]\3", line.strip())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


@dataclass
class ServerlessStorageFinding:
    """Represents a single Serverless, Edge Function, or Cloud Storage finding."""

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
class ServerlessStorageAuditReport:
    """Aggregated Serverless, Edge & Cloud Storage security audit report."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: List[ServerlessStorageFinding] = field(default_factory=list)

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
            "# Serverless, Edge Function & Cloud Storage Security Audit Report",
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
            lines.append("No serverless, edge function, or cloud storage vulnerabilities detected.")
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


# Presigned URL expiration matcher (>= 86400 seconds = 24 hours)
_PRESIGNED_EXPIRES_RE = re.compile(
    r"""(?i)\b(?:ExpiresIn|expires_in|expiresIn)\s*[:=]\s*(\d+)\b"""
)
_PRESIGNED_DAYS_RE = re.compile(
    r"""(?i)generate_signed_url\([^)]*timedelta\s*\(\s*days\s*=\s*([1-9]\d*)"""
)

# Line-level compiled rules
_RULE_DEFINITIONS: List[Tuple[str, str, str, str, str, str, str, List[re.Pattern[str]]]] = [
    (
        "SRV-001",
        "Public Cloud Object-Storage ACL or Disabled Public Access Block",
        "critical",
        "CWE-732",
        "T1530",
        "cloud-storage-public-acl",
        (
            "Enforce private ACLs and enable S3 Block Public Access / GCS uniform "
            "bucket-level access; serve public assets through a scoped CDN origin."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:ACL|acl|canned_acl)["']?\s*[:=]\s*["'](?:public-read|public-read-write|authenticated-read)["']"""
            ),
            re.compile(
                r"""(?i)["']?(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)["']?\s*[:=]\s*(?:false|"false"|'false')\b"""
            ),
            re.compile(
                r"""(?i)\b(?:allUsers|allAuthenticatedUsers)\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:allow_blob_public_access|allow_nested_items_to_be_public)["']?\s*[:=]\s*true\b"""
            ),
        ],
    ),
    (
        "SRV-002",
        "Cloud Object-Storage Encryption or HTTPS-Only Transport Disabled",
        "high",
        "CWE-311",
        "T1530",
        "cloud-storage-encryption",
        (
            "Enable default server-side encryption (AES256/KMS) and enforce "
            "HTTPS-only bucket transport policies."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:ServerSideEncryption|sse_algorithm)["']?\s*[:=]\s*(?:None|null|""|'')"""
            ),
            re.compile(
                r"""(?i)["']?(?:enable_https_traffic_only|supports_https_traffic_only|enforce_ssl|bucket_encryption)["']?\s*[:=]\s*(?:false|0|"false"|'false')\b"""
            ),
        ],
    ),
    (
        "SRV-003",
        "Unauthenticated Serverless Function URL or API Gateway Route",
        "high",
        "CWE-306",
        "T1190",
        "serverless-unauth-endpoint",
        (
            "Configure AWS_IAM, Cognito, JWT, or custom Lambda authorizers on "
            "Function URLs and API Gateway endpoints instead of AuthType=NONE."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:AuthType|authorization_type|authorizationType)["']?\s*[:=]\s*["']?NONE["']?\b"""
            ),
            re.compile(
                r"""(?i)["']?authorizer["']?\s*[:=]\s*(?:none|null|false|"none"|'none')\b"""
            ),
        ],
    ),
    (
        "SRV-005",
        "Plaintext Secret Embedded in Serverless or Edge Config Variables",
        "high",
        "CWE-798",
        "T1552",
        "serverless-plaintext-secret",
        (
            "Store secrets in Cloudflare Workers Secrets (wrangler secret put), "
            "AWS Secrets Manager/SSM Parameter Store, or Vercel Encrypted Env Vars "
            "instead of plaintext config files."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:STRIPE_SECRET|API_SECRET|JWT_SECRET|DATABASE_PASSWORD|DB_PASSWORD|PRIVATE_KEY|WEBHOOK_SECRET|ADMIN_API_KEY)["']?\s*[:=]\s*["'](?!\$\{)(?!\$\()(?![A-Z0-9_]+\})[^"']{8,}["']"""
            ),
        ],
    ),
    (
        "SRV-006",
        "Object-Storage Versioning or Soft-Delete Disabled (Ransomware Risk)",
        "medium",
        "CWE-693",
        "T1485",
        "cloud-storage-resilience",
        (
            "Enable bucket versioning, soft-delete retention, and MFA Delete or "
            "Object Lock to protect against accidental deletion and ransomware."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:versioning_enabled|enable_versioning|mfa_delete)["']?\s*[:=]\s*(?:false|0|"false"|'false')\b"""
            ),
            re.compile(
                r"""(?i)["']?soft_delete_retention_days["']?\s*[:=]\s*0\b"""
            ),
        ],
    ),
]


class ServerlessStorageAuditor:
    """Static security auditor for Serverless, Edge Functions, and Cloud Storage."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def scan_text(
        self, content: str, source_name: str = "<memory>"
    ) -> List[ServerlessStorageFinding]:
        """Scan serverless/edge/storage code or manifest text for security issues."""
        findings: List[ServerlessStorageFinding] = []
        lines = content.splitlines()

        for line_no, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue

            # SRV-004: Overly long-lived presigned URLs (>= 86400s or >= 1 day)
            exp_match = _PRESIGNED_EXPIRES_RE.search(raw_line)
            days_match = _PRESIGNED_DAYS_RE.search(raw_line)
            if (exp_match and int(exp_match.group(1)) >= 86400) or days_match:
                findings.append(
                    ServerlessStorageFinding(
                        rule_id="SRV-004",
                        title="Overly Long-Lived Cloud Storage Presigned URL (>= 24h)",
                        severity="high",
                        cwe="CWE-613",
                        mitre_attack="T1528",
                        file_path=source_name,
                        line_number=line_no,
                        snippet=_redact_snippet(raw_line),
                        remediation=(
                            "Keep S3/GCS presigned URL lifetimes short (e.g., 60–900 seconds) "
                            "to minimize exposure if links leak in logs or browser history."
                        ),
                        category="presigned-url-lifetime",
                    )
                )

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
                            ServerlessStorageFinding(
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
                        break

        return findings

    def scan_file(self, file_path: str | Path) -> ServerlessStorageAuditReport:
        """Scan a single file and return a ServerlessStorageAuditReport."""
        path = Path(file_path)
        report = ServerlessStorageAuditReport(target=str(path))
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
    ) -> ServerlessStorageAuditReport:
        """Recursively scan a directory for Serverless, Edge, and Storage configs."""
        root = Path(root_dir)
        report = ServerlessStorageAuditReport(target=str(root))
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
                if ext not in allowed_exts:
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


def run_serverless_storage_audit(target: str | Path) -> ServerlessStorageAuditReport:
    """Convenience entrypoint to audit a file or directory."""
    path = Path(target)
    auditor = ServerlessStorageAuditor()
    if path.is_file():
        return auditor.scan_file(path)
    return auditor.scan_directory(path)
