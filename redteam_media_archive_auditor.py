"""Red Team Media, Archive & Document Processing Security Auditor (RT-44).

Pure-stdlib static security auditor for media transcoding, archive extraction,
image processing, and HTML-to-PDF rendering pipelines. Detects high-impact
vulnerabilities commonly exploited in server-side file processing workers:

- MA-001: Unsafe archive extraction (Zip-Slip / Tar-Slip) without path validation
- MA-002: Decompression bomb & unbounded pixel-limit bypass (Pillow / zlib / gzip)
- MA-003: FFmpeg SSRF, arbitrary file read & unsafe protocol/concat whitelists
- MA-004: ImageMagick / Ghostscript dangerous coder policy or -dNOSAFER invocation
- MA-005: HTML-to-PDF / headless renderer local file access & sandbox bypass
- MA-006: Unstripped media EXIF/GPS metadata retention or unsafe SVG rendering

100% offline, Docker-free Ubuntu VPS compatible, with automatic credential
redaction in evidence snippets and bounded file reads.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

MAX_FILE_BYTES: int = 1_048_576  # 1 MB safety ceiling per scanned file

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
        ".sh",
        ".bash",
        ".zsh",
        ".xml",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".conf",
        ".cfg",
        ".ini",
        ".rb",
        ".go",
        ".java",
        ".php",
        ".html",
        ".htm",
        ".dockerfile",
    }
)

SCANNABLE_FILENAMES: frozenset[str] = frozenset(
    {
        "Dockerfile",
        "policy.xml",
        "Makefile",
    }
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

# Patterns for automatic secret redaction in evidence snippets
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

# MA-001: Unsafe archive extraction (Zip-Slip / Tar-Slip)
_MA001_EXTRACT_RE = re.compile(
    r"(?:"
    r"\b(?:zipfile|tarfile|zf|tf|tar|zip_ref|archive|zfile|tfile)\s*\.\s*extract(?:all)?\s*\("
    r"|\b(?:ZipFile|tarfile\.open)\s*\([^)]*\)\s*\.\s*extract(?:all)?\s*\("
    r"|\bshutil\.unpack_archive\s*\("
    r"|\bunzipper\.Extract\s*\("
    r"|\btar\.x(?:tract)?\s*\("
    r")",
    re.IGNORECASE,
)
_MA001_SAFE_EXTRACT_GUARD_RE = re.compile(
    r"(?:"
    r"filter\s*=\s*[\"'](?:data|tar)[\"']"
    r"|os\.path\.commonpath"
    r"|is_relative_to\s*\("
    r"|startswith\s*\(\s*os\.path\.abspath"
    r"|preservePaths\s*:\s*false"
    r")",
    re.IGNORECASE,
)

# MA-002: Decompression bomb & unbounded pixel-limit bypass
_MA002_PIXEL_BYPASS_RE = re.compile(
    r"\bImage\.MAX_IMAGE_PIXELS\s*=\s*None\b"
)
_MA002_UNBOUNDED_DECOMPRESS_RE = re.compile(
    r"\b(?:zlib|gzip|bz2|lzma)\.decompress\s*\(\s*[^,)]+\s*\)"
)
_MA002_LIMIT_DISABLED_RE = re.compile(
    r"[\"']?(?:max_decompressed_size|decompression_limit|max_archive_size|max_image_pixels)[\"']?"
    r"\s*[:=]\s*(?:None|null|false|0|-1)\b",
    re.IGNORECASE,
)

# MA-003: FFmpeg SSRF, arbitrary file read & unsafe protocol/concat whitelists
_MA003_FFMPEG_PROTOCOL_RE = re.compile(
    r"(?:"
    r"-protocol_whitelist\s+[\"']?(?:all|[^\"'\s]*\bfile\b[^\"'\s]*\bhttps?\b|[^\"'\s]*\bhttps?\b[^\"'\s]*\bfile\b|[^\"'\s]*\bcrypto\b)"
    r"|-allowed_extensions\s+[\"']?ALL[\"']?"
    r"|\bffmpeg\b[^\n]*-f\s+concat[^\n]*-safe\s+0\b"
    r"|-safe\s+[\"']?0[\"']?[^\n]*\bconcat\b"
    r")",
    re.IGNORECASE,
)

# MA-004: ImageMagick / Ghostscript dangerous coder policy or -dNOSAFER
_MA004_POLICY_RE = re.compile(
    r"<policy\b[^>]*domain=[\"']coder[\"'][^>]*rights=[\"'](?:read\|write|write|read)[\"'][^>]*pattern=[\"'](?:\*|PDF|PS|PS2|PS3|EPS|XPS|MVG|MSL|SVG|HTTPS?|URL|EPHEMERAL)[\"']"
    r"|<policy\b[^>]*pattern=[\"'](?:\*|PDF|PS|PS2|PS3|EPS|XPS|MVG|MSL|SVG|HTTPS?|URL|EPHEMERAL)[\"'][^>]*rights=[\"'](?:read\|write|write|read)[\"']",
    re.IGNORECASE,
)
_MA004_GS_NOSAFER_RE = re.compile(
    r"(?:\b(?:gs|ghostscript|convert|magick|mogrify)\b[^\n]*-dNOSAFER\b|-dNOSAFER\b)",
    re.IGNORECASE,
)

# MA-005: HTML-to-PDF / headless renderer local file access & sandbox bypass
_MA005_PDF_LOCAL_FILE_RE = re.compile(
    r"(?:"
    r"--enable-local-file-access\b"
    r"|[\"']enable-local-file-access[\"']\s*[:=]\s*(?:True|true|None|\"\"|''|1)"
    r"|--allow-file-access-from-files\b"
    r"|--disable-web-security\b"
    r"|(?:wkhtmltopdf|wkhtmltoimage|pdfkit|weasyprint|puppeteer|playwright|chromium|chrome)[^\n]*--no-sandbox\b"
    r")",
    re.IGNORECASE,
)

# MA-006: Unstripped media EXIF/GPS metadata or unsafe inline SVG rendering
_MA006_METADATA_KEEP_RE = re.compile(
    r"(?:"
    r"-map_metadata\s+0\b"
    r"|[\"']?(?:strip_metadata|remove_exif|strip_exif)[\"']?\s*[:=]\s*(?:False|false|0)\b"
    r"|[\"']?keep_exif[\"']?\s*[:=]\s*(?:True|true|1)\b"
    r"|\.\s*withMetadata\s*\(\s*\)"
    r"|dangerouslySetInnerHTML[^\n]*svg"
    r")",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    """Mask any credentials, tokens, or URL passwords in an evidence snippet."""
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
class MediaArchiveFinding:
    """Single security finding from the media & archive processing auditor."""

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
class MediaArchiveAuditReport:
    """Aggregated report for RT-44 media, archive & document processing audit."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list[MediaArchiveFinding] = field(default_factory=list)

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
            "auditor": "RT-44 Media, Archive & Document Processing Security Auditor",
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
            "# RT-44 Media, Archive & Document Processing Security Audit",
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
            lines.append("No media, archive, or document processing vulnerabilities detected.")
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


class MediaArchiveSecurityAuditor:
    """Static auditor for media, archive, and document processing pipelines."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        if path.name in SCANNABLE_FILENAMES:
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def _has_nearby_safe_extract_guard(self, lines: list[str], idx: int) -> bool:
        start = max(0, idx - 8)
        end = min(len(lines), idx + 4)
        window = "\n".join(lines[start:end])
        return bool(_MA001_SAFE_EXTRACT_GUARD_RE.search(window))

    def scan_text(self, content: str, source_name: str = "<inline>") -> list[MediaArchiveFinding]:
        """Scan text content and return all matched media/archive findings."""
        findings: list[MediaArchiveFinding] = []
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
                MediaArchiveFinding(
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
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue

            # MA-001: Unsafe archive extraction (Zip-Slip / Tar-Slip)
            if _MA001_EXTRACT_RE.search(line) and not self._has_nearby_safe_extract_guard(lines, idx):
                add_finding(
                    rule_id="MA-001",
                    title="Unsafe Archive Extraction (Zip-Slip / Tar-Slip)",
                    severity="CRITICAL",
                    cwe="CWE-22",
                    mitre_attack="T1190",
                    line_idx=idx,
                    remediation=(
                        "Validate every archive member path with os.path.commonpath / Path.is_relative_to "
                        "before extraction, reject symlinks/absolute paths, or pass filter='data' in Python 3.12+ tarfile."
                    ),
                )

            # MA-002: Decompression bomb & unbounded pixel limit bypass
            if (
                _MA002_PIXEL_BYPASS_RE.search(line)
                or _MA002_UNBOUNDED_DECOMPRESS_RE.search(line)
                or _MA002_LIMIT_DISABLED_RE.search(line)
            ):
                add_finding(
                    rule_id="MA-002",
                    title="Decompression Bomb or Unbounded Image Pixel Limit",
                    severity="HIGH",
                    cwe="CWE-409",
                    mitre_attack="T1499.004",
                    line_idx=idx,
                    remediation=(
                        "Keep Pillow Image.MAX_IMAGE_PIXELS bounded (e.g., <= 50_000_000), enforce "
                        "max_length or streaming chunk caps on zlib/gzip/bz2/lzma decompression, and cap "
                        "total uncompressed archive bytes and compression ratios."
                    ),
                )

            # MA-003: FFmpeg SSRF, arbitrary file read & unsafe protocol whitelist
            if _MA003_FFMPEG_PROTOCOL_RE.search(line):
                add_finding(
                    rule_id="MA-003",
                    title="FFmpeg SSRF / Arbitrary File Read via Unsafe Protocol or Concat Flags",
                    severity="CRITICAL",
                    cwe="CWE-918",
                    mitre_attack="T1059.004",
                    line_idx=idx,
                    remediation=(
                        "Restrict FFmpeg -protocol_whitelist strictly to 'file,pipe' (never 'all' or combined "
                        "'file,http,https'), avoid '-safe 0' and '-allowed_extensions ALL' on untrusted media."
                    ),
                )

            # MA-004: ImageMagick / Ghostscript dangerous coder policy or -dNOSAFER
            if _MA004_POLICY_RE.search(line) or _MA004_GS_NOSAFER_RE.search(line):
                add_finding(
                    rule_id="MA-004",
                    title="ImageMagick / Ghostscript Dangerous Coder Policy or Unsandboxed Execution",
                    severity="HIGH",
                    cwe="CWE-78",
                    mitre_attack="T1190",
                    line_idx=idx,
                    remediation=(
                        "Set rights='none' for PDF, PS, EPS, XPS, MVG, MSL, URL, and HTTPS coders in "
                        "ImageMagick policy.xml and always invoke Ghostscript with -dSAFER (never -dNOSAFER)."
                    ),
                )

            # MA-005: HTML-to-PDF / headless renderer local file access & sandbox bypass
            if _MA005_PDF_LOCAL_FILE_RE.search(line):
                add_finding(
                    rule_id="MA-005",
                    title="HTML-to-PDF / Headless Renderer Local File Access or Sandbox Bypass",
                    severity="HIGH",
                    cwe="CWE-200",
                    mitre_attack="T1005",
                    line_idx=idx,
                    remediation=(
                        "Disable --enable-local-file-access, --allow-file-access-from-files, and "
                        "--disable-web-security; keep Chromium/headless sandbox enabled and block file:// and "
                        "cloud metadata IPs in URL fetchers."
                    ),
                )

            # MA-006: Unstripped media EXIF/GPS metadata or unsafe inline SVG rendering
            if _MA006_METADATA_KEEP_RE.search(line):
                add_finding(
                    rule_id="MA-006",
                    title="Unstripped Media Metadata (EXIF/GPS) or Unsafe Inline SVG Rendering",
                    severity="MEDIUM",
                    cwe="CWE-200",
                    mitre_attack="T1005",
                    line_idx=idx,
                    remediation=(
                        "Strip EXIF/GPS/camera metadata on user uploads (e.g., FFmpeg -map_metadata -1, "
                        "Pillow re-encode without exif, Sharp default strip) and sanitize untrusted SVGs "
                        "with DOMPurify or serve them with Content-Disposition: attachment."
                    ),
                )

        return findings

    def scan_file(self, file_path: str | Path) -> MediaArchiveAuditReport:
        """Scan a single file and return a MediaArchiveAuditReport."""
        path = Path(file_path)
        report = MediaArchiveAuditReport(target=str(path))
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

    def scan_directory(self, directory: str | Path) -> MediaArchiveAuditReport:
        """Recursively scan a directory for media/archive/document processing risks."""
        root = Path(directory)
        report = MediaArchiveAuditReport(target=str(root))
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


def run_media_archive_audit(target: str | Path) -> MediaArchiveAuditReport:
    """Convenience entrypoint to audit a file or directory for RT-44 issues."""
    auditor = MediaArchiveSecurityAuditor()
    return auditor.scan_directory(target)
