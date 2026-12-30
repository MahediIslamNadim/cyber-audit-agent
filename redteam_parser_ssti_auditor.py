"""RT-33: XML/XXE, Server-Side Template Injection (SSTI) & Parser Security Auditor.

Offline, Docker-free static security auditor for Python and JavaScript/TypeScript
applications. Detects XXE-vulnerable XML parsers, SSTI dynamic template rendering,
CSV/spreadsheet formula injection, XPath injection, LDAP injection, and unsafe
XSLT/DTD parser flags.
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

# PRS-001: XXE-vulnerable XML parsing
_XXE_IMPORT_OR_CALL_RE = re.compile(
    r"(?:\bfrom\s+xml\.(?:etree\.ElementTree|dom\.minidom|dom\.pulldom|sax)\s+import\b|"
    r"\bimport\s+xml\.(?:etree\.ElementTree|dom\.minidom|dom\.pulldom|sax)\b|"
    r"\bXMLParser\s*\([^)]*resolve_entities\s*=\s*True|"
    r"\bparseXml(?:String)?\s*\([^)]*noent\s*:\s*true)"
)
_DEFUSEDXML_HINT_RE = re.compile(r"\bdefusedxml\b")

# PRS-002: Server-Side Template Injection (SSTI) dynamic template strings
_SSTI_CALL_RE = re.compile(
    r"(?:\brender_template_string\s*\(\s*(?!['\"][^'\"]*['\"]\s*[,)])|"
    r"\bjinja2\.Template\s*\(\s*(?!['\"][^'\"]*['\"]\s*[,)])|"
    r"\.from_string\s*\(\s*(?!['\"][^'\"]*['\"]\s*[,)])|"
    r"\bmako\.template\.Template\s*\(\s*(?!['\"][^'\"]*['\"]\s*[,)])|"
    r"\b(?:ejs|pug|nunjucks)\.render(?:String)?\s*\(\s*(?!['\"][^'\"]*['\"]\s*[,)]))"
)

# PRS-003: CSV / Spreadsheet Formula Injection risk
_CSV_WRITE_RE = re.compile(
    r"(?:\bcsv\.(?:writer|DictWriter)\s*\(|\.\s*to_csv\s*\()"
)
_CSV_SANITIZE_HINT_RE = re.compile(
    r"(?:sanitize_csv|escape_csv|formula_safe|startswith\s*\(\s*\(\s*['\"]=['\"])",
    re.IGNORECASE,
)

# PRS-004: XPath injection via dynamic string formatting/concatenation
_XPATH_INJECTION_RE = re.compile(
    r"\.xpath\s*\(\s*(?:f['\"]|[^)]*(?:\+|%\s*\(|\.\s*format\s*\())"
)

# PRS-005: LDAP injection via dynamic filter string formatting
_LDAP_SEARCH_INJECTION_RE = re.compile(
    r"\.(?:search_s|search_ext_s|search)\s*\([^)]*(?:f['\"]|%\s*|\+\s*\w+|format\s*\()"
)
_LDAP_ESCAPE_HINT_RE = re.compile(
    r"\b(?:escape_filter_chars|escape_dn_chars|escape_rdn)\b"
)

# PRS-006: Unsafe XSLT / external DTD / huge_tree XML parser flags
_UNSAFE_DTD_XSLT_RE = re.compile(
    r"(?:\bload_dtd\s*=\s*True\b|\bhuge_tree\s*=\s*True\b|\bXSLTAccessControl\.READ_FILE\b)"
)


@dataclass(frozen=True)
class ParserSstiFinding:
    """Single XML/XXE, SSTI, or parser-injection security finding."""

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
class ParserSstiAuditReport:
    """Aggregated security report for XML/XXE, SSTI, and parser injection posture."""

    target: str
    scanned_files: int = 0
    findings: List[ParserSstiFinding] = field(default_factory=list)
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
            f"# XML/XXE, SSTI & Parser Security Audit Report ({self.target})",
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


def scan_parser_ssti_source(
    source: str,
    file_path: str = "<memory>",
) -> List[ParserSstiFinding]:
    """Scan source code for XXE, SSTI, CSV formula, XPath, LDAP, and DTD flaws."""
    findings: List[ParserSstiFinding] = []
    lines = source.splitlines()

    has_defusedxml = bool(_DEFUSEDXML_HINT_RE.search(source))
    has_csv_sanitizer = bool(_CSV_SANITIZE_HINT_RE.search(source))
    has_ldap_escape = bool(_LDAP_ESCAPE_HINT_RE.search(source))
    csv_flagged = False

    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line):
            continue
        snippet = line.strip()[:180]

        # PRS-001: XXE-vulnerable XML parser usage
        if not has_defusedxml and _XXE_IMPORT_OR_CALL_RE.search(line):
            findings.append(
                ParserSstiFinding(
                    rule_id="PRS-001",
                    severity="CRITICAL",
                    cwe="CWE-611",
                    mitre_technique="T1190",
                    file_path=file_path,
                    line_number=idx,
                    title="XXE-vulnerable XML parser or entity resolution enabled",
                    description="Standard XML parsers or resolve_entities=True/noent:true allow external entity expansion and local file read.",
                    snippet=snippet,
                    remediation="Use defusedxml in Python or disable external entities (resolve_entities=False, no_network=True).",
                )
            )

        # PRS-002: Server-Side Template Injection (SSTI)
        if _SSTI_CALL_RE.search(line):
            findings.append(
                ParserSstiFinding(
                    rule_id="PRS-002",
                    severity="CRITICAL",
                    cwe="CWE-1336",
                    mitre_technique="T1190",
                    file_path=file_path,
                    line_number=idx,
                    title="Potential Server-Side Template Injection (SSTI) via dynamic template string",
                    description="Rendering user-influenced template strings enables arbitrary server-side code execution.",
                    snippet=snippet,
                    remediation="Render static template files with context variables instead of building templates from dynamic strings.",
                )
            )

        # PRS-003: CSV / Spreadsheet Formula Injection
        if not csv_flagged and not has_csv_sanitizer and _CSV_WRITE_RE.search(line):
            csv_flagged = True
            findings.append(
                ParserSstiFinding(
                    rule_id="PRS-003",
                    severity="HIGH",
                    cwe="CWE-1236",
                    mitre_technique="T1204.002",
                    file_path=file_path,
                    line_number=idx,
                    title="CSV export missing spreadsheet formula-injection neutralization",
                    description="Unescaped cells starting with '=', '+', '-', or '@' execute formulas when opened in Excel/Calc.",
                    snippet=snippet,
                    remediation="Prefix cell values starting with (=, +, -, @, \\t, \\r) with a single quote before CSV export.",
                )
            )

        # PRS-004: XPath injection
        if _XPATH_INJECTION_RE.search(line):
            findings.append(
                ParserSstiFinding(
                    rule_id="PRS-004",
                    severity="HIGH",
                    cwe="CWE-643",
                    mitre_technique="T1190",
                    file_path=file_path,
                    line_number=idx,
                    title="Potential XPath injection via dynamic query string",
                    description="Interpolating untrusted input into XPath expressions enables authentication bypass and data extraction.",
                    snippet=snippet,
                    remediation="Use parameterized XPath variables (e.g., tree.xpath('//user[name=$u]', u=username)).",
                )
            )

        # PRS-005: LDAP injection
        if not has_ldap_escape and _LDAP_SEARCH_INJECTION_RE.search(line):
            findings.append(
                ParserSstiFinding(
                    rule_id="PRS-005",
                    severity="HIGH",
                    cwe="CWE-90",
                    mitre_technique="T1190",
                    file_path=file_path,
                    line_number=idx,
                    title="Potential LDAP injection via unescaped dynamic search filter",
                    description="Interpolating user input into LDAP filters without escaping allows filter manipulation.",
                    snippet=snippet,
                    remediation="Escape all user-supplied filter values with ldap.filter.escape_filter_chars() or ldap3.utils.conv.escape_filter_chars().",
                )
            )

        # PRS-006: Unsafe DTD / huge_tree / XSLT file-read flags
        if _UNSAFE_DTD_XSLT_RE.search(line):
            findings.append(
                ParserSstiFinding(
                    rule_id="PRS-006",
                    severity="HIGH",
                    cwe="CWE-611",
                    mitre_technique="T1190",
                    file_path=file_path,
                    line_number=idx,
                    title="Unsafe XML DTD loading, huge_tree, or XSLT file-read access enabled",
                    description="Enabling load_dtd=True, huge_tree=True, or XSLT file reads exposes parsers to XXE/SSRF and memory DoS.",
                    snippet=snippet,
                    remediation="Set load_dtd=False, huge_tree=False, and deny filesystem/network access in XSLTAccessControl.",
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


def audit_parser_ssti_directory(
    target_path: str | Path,
    max_file_bytes: int = MAX_FILE_BYTES,
    extensions: Optional[Iterable[str]] = None,
) -> ParserSstiAuditReport:
    """Recursively audit a file or directory for XXE, SSTI & parser injection flaws."""
    root = Path(target_path)
    report = ParserSstiAuditReport(target=str(root))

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
        report.findings.extend(scan_parser_ssti_source(content, file_path=rel))

    return report
