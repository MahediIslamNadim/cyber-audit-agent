"""RT-28: File Upload, Path Traversal & Temporary File Security Auditor.

Offline, Docker-free static security auditor for Python (FastAPI/Flask/Django)
and JavaScript/TypeScript (Express/Multer) file upload, file serving, temp-file,
and filesystem permission implementations.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Dict, Iterable, List, Optional, Sequence

MAX_FILE_BYTES = 512 * 1024

SUPPORTED_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".ts",
        ".jsx",
        ".tsx",
    }
)

IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "dist",
        "build",
        "venv",
        ".venv",
        "__pycache__",
        ".pytest_cache",
    }
)

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 14,
    "MEDIUM": 7,
    "LOW": 2,
}

# UPL-001: Upload handler without allowlist / MIME / size validation
_UPLOAD_HANDLER_RE = re.compile(
    r"(?:\bUploadFile\b|\brequest\.files\b|\bmulter\s*\(|\bformidable\s*\()"
)
_UPLOAD_VALIDATION_RE = re.compile(
    r"(?:ALLOWED_EXTENSIONS|allowed_extensions|content_type|fileFilter|"
    r"MAX_UPLOAD|max_size|MAX_CONTENT_LENGTH|limits\s*:|imghdr|magic\.from_buffer|filetype\.guess)",
    re.IGNORECASE,
)

# UPL-002: Raw user filename in path join / file write / file serve
_UNSAFE_PATH_JOIN_RE = re.compile(
    r"(?:os\.path\.join\s*\([^)]*\.filename\b|Path\s*\([^)]*\)\s*/\s*\w+\.filename\b|"
    r"\b(?:send_file|FileResponse)\s*\(\s*(?!['\"])[^)]*(?:path|file|name|req\.|request\.))"
)
_PATH_CONTAINMENT_RE = re.compile(
    r"(?:secure_filename|os\.path\.basename|\.is_relative_to\s*\(|commonpath\s*\(|safe_join\s*\()"
)

# UPL-003: Dangerous executable/script extensions in upload allowlist
_ALLOWLIST_LINE_RE = re.compile(
    r"\b(?:ALLOWED_EXTENSIONS|ALLOWED_EXTS|UPLOAD_EXTENSIONS|allowedExtensions)\b",
    re.IGNORECASE,
)
_DANGEROUS_EXT_RE = re.compile(
    r"""['"]\.?(?:php|phtml|jsp|asp|aspx|py|sh|bash|exe|bat|cmd|dll|svg|html|htm)['"]""",
    re.IGNORECASE,
)

# UPL-004: Insecure temporary file creation (TOCTOU symlink race)
_INSECURE_TEMP_RE = re.compile(
    r"(?:\btempfile\.mktemp\s*\(|open\s*\(\s*['\"]/tmp/[^'\"]+['\"]\s*,\s*['\"][wa])"
)

# UPL-005: World-writable or overly permissive file mode
_PERMISSIVE_CHMOD_RE = re.compile(
    r"(?:\bos\.chmod\s*\([^)]*(?:0o?777|0o?666|0o?776)\b|\bfs\.chmod(?:Sync)?\s*\([^)]*(?:0o?777|0o?666|'777'|\"777\"))"
)

# UPL-006: Unbounded upload read into memory without size limit
_UNBOUNDED_UPLOAD_READ_RE = re.compile(
    r"(?:\bawait\s+\w+\.read\s*\(\s*\)|\brequest\.files\[[^\]]+\]\.read\s*\(\s*\))"
)
_SIZE_LIMIT_RE = re.compile(
    r"(?:MAX_CONTENT_LENGTH|max_size|MAX_FILE_SIZE|MAX_UPLOAD_BYTES|chunk_size|read\(\s*\d+)",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class UploadPathFinding:
    """Single security finding produced by the upload & path traversal auditor."""

    rule_id: str
    severity: str
    cwe: str
    mitre_technique: str
    file_path: str
    line_number: int
    title: str
    description: str
    snippet: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class UploadPathAuditReport:
    """Aggregated security report for file upload and filesystem handling."""

    target: str
    scanned_files: int = 0
    findings: List[UploadPathFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def posture_score(self) -> int:
        penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def risk_grade(self) -> str:
        score = self.posture_score
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {
            "target": self.target,
            "scanned_files": self.scanned_files,
            "posture_score": self.posture_score,
            "risk_grade": self.risk_grade,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
        }

    def to_markdown(self) -> str:
        counts = self.severity_counts()
        lines = [
            f"# File Upload & Path Security Audit Report ({self.target})",
            f"- **Posture Score:** {self.posture_score}/100 (Grade **{self.risk_grade}**)",
            f"- **Scanned Files:** {self.scanned_files}",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, "
                f"MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
            ),
        ]
        if self.findings:
            lines.append("")
            lines.append("## Findings")
            for f in self.findings:
                lines.append(
                    f"- **[{f.severity}] {f.rule_id}** `{f.file_path}:{f.line_number}` "
                    f"({f.cwe} / {f.mitre_technique}) — {f.title}: {f.remediation}"
                )
        return "\n".join(lines)


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped
        or stripped.startswith("#")
        or stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
    )


def scan_upload_path_source(
    source: str,
    file_path: str = "<memory>",
) -> List[UploadPathFinding]:
    """Scan source code for file upload, path traversal, temp-file, and permission flaws."""
    findings: List[UploadPathFinding] = []
    lines = source.splitlines()

    has_upload_validation = bool(_UPLOAD_VALIDATION_RE.search(source))
    has_path_containment = bool(_PATH_CONTAINMENT_RE.search(source))
    has_size_limit = bool(_SIZE_LIMIT_RE.search(source))

    upload_handler_flagged = False

    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line):
            continue
        snippet = line.strip()[:180]

        # UPL-001: Unrestricted file upload handler
        if (
            not upload_handler_flagged
            and not has_upload_validation
            and _UPLOAD_HANDLER_RE.search(line)
        ):
            upload_handler_flagged = True
            findings.append(
                UploadPathFinding(
                    rule_id="UPL-001",
                    severity="CRITICAL",
                    cwe="CWE-434",
                    mitre_technique="T1190",
                    file_path=file_path,
                    line_number=idx,
                    title="Unrestricted file upload handler without type/size validation",
                    description="Accepting uploaded files without extension/MIME allowlisting and size limits risks RCE or storage exhaustion.",
                    snippet=snippet,
                    remediation="Validate file extensions against a strict allowlist, inspect magic bytes/MIME type, and enforce a max byte size.",
                )
            )

        # UPL-002: Unsafe path join or file serving without containment
        if not has_path_containment and _UNSAFE_PATH_JOIN_RE.search(line):
            findings.append(
                UploadPathFinding(
                    rule_id="UPL-002",
                    severity="CRITICAL",
                    cwe="CWE-22",
                    mitre_technique="T1083",
                    file_path=file_path,
                    line_number=idx,
                    title="Path traversal risk from unsanitized filename or file-serving path",
                    description="Joining user-controlled filenames or serving dynamic paths without canonical root containment enables arbitrary file read/write.",
                    snippet=snippet,
                    remediation="Sanitize filenames with os.path.basename/UUIDs and verify Path.resolve().is_relative_to(base_dir).",
                )
            )

        # UPL-003: Dangerous executable/script extensions in upload allowlist
        if _ALLOWLIST_LINE_RE.search(line) and _DANGEROUS_EXT_RE.search(line):
            findings.append(
                UploadPathFinding(
                    rule_id="UPL-003",
                    severity="HIGH",
                    cwe="CWE-434",
                    mitre_technique="T1190",
                    file_path=file_path,
                    line_number=idx,
                    title="Dangerous executable or active-content extension in upload allowlist",
                    description="Allowing script/HTML/SVG/executable uploads can lead to stored XSS or server-side code execution.",
                    snippet=snippet,
                    remediation="Remove executable/active extensions (.php, .py, .sh, .html, .svg, .exe) and serve uploads from an isolated non-executable origin.",
                )
            )

        # UPL-004: Insecure temporary file creation
        if _INSECURE_TEMP_RE.search(line):
            findings.append(
                UploadPathFinding(
                    rule_id="UPL-004",
                    severity="HIGH",
                    cwe="CWE-377",
                    mitre_technique="T1059",
                    file_path=file_path,
                    line_number=idx,
                    title="Insecure temporary file creation (predictable /tmp path or mktemp)",
                    description="Predictable /tmp paths and tempfile.mktemp() are vulnerable to TOCTOU symlink attacks.",
                    snippet=snippet,
                    remediation="Use tempfile.NamedTemporaryFile() or tempfile.mkstemp() with restricted permissions.",
                )
            )

        # UPL-005: World-writable or overly permissive chmod
        if _PERMISSIVE_CHMOD_RE.search(line):
            findings.append(
                UploadPathFinding(
                    rule_id="UPL-005",
                    severity="HIGH",
                    cwe="CWE-732",
                    mitre_technique="T1222",
                    file_path=file_path,
                    line_number=idx,
                    title="Overly permissive world-writable file permissions (0o777 / 0o666)",
                    description="Granting world-writable permissions allows local users or compromised services to tamper with files.",
                    snippet=snippet,
                    remediation="Apply least-privilege permissions (e.g., 0o600 for private files or 0o640 for group-readable assets).",
                )
            )

        # UPL-006: Unbounded upload read into memory
        if not has_size_limit and _UNBOUNDED_UPLOAD_READ_RE.search(line):
            findings.append(
                UploadPathFinding(
                    rule_id="UPL-006",
                    severity="MEDIUM",
                    cwe="CWE-400",
                    mitre_technique="T1499",
                    file_path=file_path,
                    line_number=idx,
                    title="Unbounded file upload read into memory without size limit",
                    description="Reading an entire uploaded file into RAM without a byte cap enables memory exhaustion (DoS).",
                    snippet=snippet,
                    remediation="Stream uploads in fixed-size chunks and abort with HTTP 413 once MAX_UPLOAD_BYTES is exceeded.",
                )
            )

    return findings


def _iter_target_files(
    root: Path,
    extensions: Iterable[str] = SUPPORTED_EXTENSIONS,
) -> Sequence[Path]:
    ext_set = {e.lower() for e in extensions}
    if root.is_file():
        return [root] if root.suffix.lower() in ext_set else []

    matched: List[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        if any(part in IGNORED_DIRS for part in path.parts):
            continue
        if path.suffix.lower() in ext_set:
            matched.append(path)
    return matched


def audit_upload_path_directory(
    target_path: str | Path,
    max_file_bytes: int = MAX_FILE_BYTES,
    extensions: Optional[Iterable[str]] = None,
) -> UploadPathAuditReport:
    """Recursively audit a file or directory for upload & path security issues."""
    root = Path(target_path)
    report = UploadPathAuditReport(target=str(root))

    if not root.exists():
        report.errors.append(f"Target path does not exist: {root}")
        return report

    for file_path in _iter_target_files(root, extensions or SUPPORTED_EXTENSIONS):
        try:
            size = file_path.stat().st_size
        except OSError as exc:
            report.errors.append(f"Failed to stat {file_path}: {exc}")
            continue

        if size > max_file_bytes:
            report.errors.append(
                f"Skipped oversized file ({size} bytes > {max_file_bytes}): {file_path}"
            )
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            report.errors.append(f"Failed to read {file_path}: {exc}")
            continue

        rel = str(file_path.relative_to(root)) if root.is_dir() else file_path.name
        report.scanned_files += 1
        report.findings.extend(scan_upload_path_source(content, file_path=rel))

    return report
