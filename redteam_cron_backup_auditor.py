"""RT-42: Linux Cron, Systemd Timer, Shell Script & Backup Automation Security Auditor.

Offline, pure-stdlib static security auditor for Ubuntu/Linux VPS operational
scripts, crontabs, sudoers snippets, and backup/deploy automation pipelines.

Rules:
    OPS-001 (Critical): Unverified remote script execution (curl/wget piped to sh/bash) (CWE-829)
    OPS-002 (Critical): Wildcard tar/rsync injection or dangerous root-risk rm -rf (CWE-78)
    OPS-003 (High):     World-writable permissions (chmod 777/666 or umask 000) (CWE-732)
    OPS-004 (High):     Unrestricted passwordless sudo (NOPASSWD: ALL) or /tmp execution (CWE-250)
    OPS-005 (High):     Plaintext credentials passed on CLI (PGPASSWORD, sshpass -p, mysqldump -p) (CWE-522)
    OPS-006 (Medium):   Disabled TLS or SSH host-key verification in automation scripts (CWE-295)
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
    ".sh",
    ".bash",
    ".zsh",
    ".cron",
    ".crontab",
    ".service",
    ".timer",
    ".sudoers",
    ".conf",
    ".env",
}

SUPPORTED_FILENAMES = {
    "crontab",
    "sudoers",
    "makefile",
    "deploy",
    "backup",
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

# Redact CLI passwords (PGPASSWORD=, MYSQL_PWD=, sshpass -p, mysqldump -p, curl -u)
_SECRET_REDACT_RE = re.compile(
    r"""(?i)\b((?:PGPASSWORD|MYSQL_PWD|RESTIC_PASSWORD|AWS_SECRET_ACCESS_KEY)=["']?)([^\s"']{3,})(["']?)|(\bsshpass\s+-p\s+["']?)([^\s"']{3,})(["']?)|(\bmysqldump\b[^\n]*?\s-p)([^\s"';]{3,})|(\bcurl\b[^\n]*?\s(?:-u|--user)\s+["']?[^:\s"']+:?)([^\s"']{3,})(["']?)"""
)


def _redact_snippet(line: str, max_len: int = 180) -> str:
    """Trim and redact literal CLI passwords/secrets in code snippets."""

    def _repl(match: re.Match[str]) -> str:
        if match.group(1):
            return f"{match.group(1)}[REDACTED]{match.group(3)}"
        if match.group(4):
            return f"{match.group(4)}[REDACTED]{match.group(6)}"
        if match.group(7):
            return f"{match.group(7)}[REDACTED]"
        if match.group(9):
            return f"{match.group(9)}[REDACTED]{match.group(11)}"
        return match.group(0)

    cleaned = _SECRET_REDACT_RE.sub(_repl, line.strip())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


@dataclass
class OpsSecurityFinding:
    """Represents a single Linux Ops / Cron / Backup script security finding."""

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
class OpsAuditReport:
    """Aggregated Linux Cron, Shell Script & Backup Automation audit report."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: List[OpsSecurityFinding] = field(default_factory=list)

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
            "# Linux Cron, Shell Script & Backup Automation Security Audit Report",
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
            lines.append("No cron, shell script, or backup automation vulnerabilities detected.")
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
        "OPS-001",
        "Unverified Remote Script Execution via curl/wget Piped to Shell",
        "critical",
        "CWE-829",
        "T1059.004",
        "remote-pipe-to-shell",
        (
            "Download scripts to a local file, verify SHA-256 checksum or GPG "
            "signature, and inspect before execution instead of piping curl/wget to sh/bash."
        ),
        [
            re.compile(
                r"""(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?)\b"""
            ),
        ],
    ),
    (
        "OPS-002",
        "Shell Wildcard Injection or Unquoted Root-Risk Destructive Command",
        "critical",
        "CWE-78",
        "T1053.003",
        "shell-wildcard-injection",
        (
            "Pass '--' or explicit './' prefixes to tar/rsync (never bare '*' in "
            "writable directories), avoid eval on variables, and guard rm -rf paths "
            "with '${VAR:?}' checks."
        ),
        [
            re.compile(r"""(?i)\btar\b[^\n]*\s\*(?:\s|$|;)"""),
            re.compile(r"""(?i)\brm\s+-[a-z]*r[a-z]*f[a-z]*\s+/\$\{?[A-Za-z_]\w*\}?"""),
            re.compile(r"""(?i)\beval\s+["']?\$[{(]?[A-Za-z_]\w*"""),
        ],
    ),
    (
        "OPS-003",
        "World-Writable File Permissions (chmod 777/666 or umask 000)",
        "high",
        "CWE-732",
        "T1574",
        "weak-file-permissions",
        (
            "Apply least-privilege permissions (0750/0700 for scripts/dirs, 0600 "
            "for secrets/backups) and use umask 027 or 077."
        ),
        [
            re.compile(r"""(?i)\bchmod\b[^\n]*\b(?:0?777|0?666|a\+rwx|o\+w)\b"""),
            re.compile(r"""(?i)\bumask\s+0?000\b"""),
        ],
    ),
    (
        "OPS-004",
        "Unrestricted Passwordless Sudo (NOPASSWD: ALL) or Execution From /tmp",
        "high",
        "CWE-250",
        "T1548.003",
        "sudo-privesc",
        (
            "Scope sudoers entries to exact immutable binary paths with explicit "
            "arguments (never NOPASSWD: ALL), and never execute privileged scripts from /tmp."
        ),
        [
            re.compile(r"""(?i)\bNOPASSWD\s*:\s*ALL\b"""),
            re.compile(r"""(?i)\bsudo\b[^\n]*\s(?:/tmp/|/var/tmp/|/dev/shm/)\S+"""),
        ],
    ),
    (
        "OPS-005",
        "Plaintext Credentials Exposed on CLI Command Line",
        "high",
        "CWE-522",
        "T1552.001",
        "cli-credential-exposure",
        (
            "Use ~/.pgpass, ~/.my.cnf (mode 0600), SSH key auth, or environment "
            "files loaded securely via systemd EnvironmentFile instead of CLI passwords."
        ),
        [
            re.compile(
                r"""(?i)\b(?:PGPASSWORD|MYSQL_PWD|RESTIC_PASSWORD)=["']?[^\s"'$]{3,}"""
            ),
            re.compile(r"""(?i)\bsshpass\s+-p\s+["']?[^\s"']{3,}"""),
            re.compile(r"""(?i)\bmysqldump\b[^\n]*\s-p[^\s"';$]{3,}"""),
            re.compile(r"""(?i)\bcurl\b[^\n]*\s(?:-u|--user)\s+["']?[^:\s"']+:[^\s"'$]{3,}"""),
        ],
    ),
    (
        "OPS-006",
        "TLS Certificate or SSH Host-Key Verification Disabled in Automation",
        "medium",
        "CWE-295",
        "T1557",
        "ops-tls-ssh-bypass",
        (
            "Remove -k/--insecure/--no-check-certificate from curl/wget and use "
            "pinned known_hosts instead of StrictHostKeyChecking=no."
        ),
        [
            re.compile(r"""(?i)\bcurl\b[^\n]*(?:\s-k\b|\s--insecure\b)"""),
            re.compile(r"""(?i)\bwget\b[^\n]*--no-check-certificate\b"""),
            re.compile(r"""(?i)\bStrictHostKeyChecking\s*=\s*no\b"""),
            re.compile(r"""(?i)\bUserKnownHostsFile\s*=\s*/dev/null\b"""),
        ],
    ),
]


class CronBackupOpsAuditor:
    """Static security auditor for Linux cron, shell scripts, and backup pipelines."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def scan_text(self, content: str, source_name: str = "<memory>") -> List[OpsSecurityFinding]:
        """Scan shell/cron/sudoers text content for operational security issues."""
        findings: List[OpsSecurityFinding] = []
        lines = content.splitlines()

        for line_no, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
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
                            OpsSecurityFinding(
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

    def scan_file(self, file_path: str | Path) -> OpsAuditReport:
        """Scan a single script/crontab file and return an OpsAuditReport."""
        path = Path(file_path)
        report = OpsAuditReport(target=str(path))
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
    ) -> OpsAuditReport:
        """Recursively scan a directory for cron, shell, and backup automation files."""
        root = Path(root_dir)
        report = OpsAuditReport(target=str(root))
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
                if ext not in allowed_exts and fname.lower() not in SUPPORTED_FILENAMES:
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


def run_cron_backup_audit(target: str | Path) -> OpsAuditReport:
    """Convenience entrypoint to audit a file or directory."""
    path = Path(target)
    auditor = CronBackupOpsAuditor()
    if path.is_file():
        return auditor.scan_file(path)
    return auditor.scan_directory(path)
