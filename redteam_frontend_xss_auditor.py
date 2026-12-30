"""RT-25: Frontend, JavaScript/TypeScript & Template XSS / DOM-Injection Security Auditor.

Offline, Docker-free static security analyzer for HTML, Jinja2/Nunjucks/EJS/Handlebars
templates, and JavaScript/TypeScript/React/Vue/Svelte source files. Detects DOM XSS
sinks, dynamic JS execution, unsafe template unescaping, DOM open redirects,
insecure postMessage usage, reverse tabnabbing, and sensitive token storage in Web Storage.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

MAX_FILE_BYTES = 512 * 1024

SUPPORTED_EXTENSIONS = frozenset(
    {
        ".html",
        ".htm",
        ".jinja",
        ".jinja2",
        ".j2",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".vue",
        ".svelte",
        ".ejs",
        ".hbs",
    }
)

IGNORED_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        "dist",
        "build",
        ".next",
        ".nuxt",
        "venv",
        ".venv",
        "__pycache__",
        "coverage",
        ".pytest_cache",
    }
)

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 20,
    "HIGH": 12,
    "MEDIUM": 6,
    "LOW": 2,
}


@dataclass(frozen=True)
class FrontendXssFinding:
    """Single security finding produced by the frontend XSS/DOM auditor."""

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
class FrontendXssAuditReport:
    """Aggregated audit report across scanned frontend and template files."""

    target: str
    scanned_files: int = 0
    findings: List[FrontendXssFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def xss_score(self) -> int:
        penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def risk_grade(self) -> str:
        score = self.xss_score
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
            "xss_score": self.xss_score,
            "risk_grade": self.risk_grade,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
        }

    def to_markdown(self) -> str:
        counts = self.severity_counts()
        lines = [
            f"# Frontend XSS & DOM Security Audit Report ({self.target})",
            f"- **Score:** {self.xss_score}/100 (Grade **{self.risk_grade}**)",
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


# Compiled detection patterns
_DOM_SINK_PATTERNS: Tuple[Tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"\.(?:innerHTML|outerHTML)\s*[+]?=(?!\s*['\"`]\s*['\"`]\s*[;\n])"),
        "Unsafe DOM HTML sink assignment (innerHTML/outerHTML)",
        "Use textContent/innerText or sanitize untrusted HTML with DOMPurify before DOM insertion.",
    ),
    (
        re.compile(r"\bdocument\.(?:write|writeln)\s*\("),
        "Unsafe document.write()/writeln() DOM sink",
        "Avoid document.write(); construct DOM nodes safely with createElement() and textContent.",
    ),
    (
        re.compile(r"\.insertAdjacentHTML\s*\("),
        "Unsafe insertAdjacentHTML() DOM sink",
        "Use insertAdjacentText() or sanitize HTML with DOMPurify before calling insertAdjacentHTML().",
    ),
    (
        re.compile(r"\bdangerouslySetInnerHTML\s*=\s*\{\s*\{"),
        "React dangerouslySetInnerHTML usage",
        "Avoid dangerouslySetInnerHTML; if HTML rendering is required, sanitize with DOMPurify first.",
    ),
    (
        re.compile(r"\bv-html\s*=|\[innerHTML\]\s*="),
        "Framework raw HTML binding (v-html / [innerHTML])",
        "Use standard escaped text interpolation or strictly sanitize values with DOMPurify.",
    ),
)

_DYNAMIC_EXEC_PATTERNS: Tuple[Tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"(?<![.\w])eval\s*\("),
        "Dynamic JavaScript execution via eval()",
        "Remove eval() and replace with JSON.parse() or structured logic.",
    ),
    (
        re.compile(r"\bnew\s+Function\s*\("),
        "Dynamic JavaScript execution via new Function()",
        "Avoid new Function(); use pre-defined functions or safe expression parsers.",
    ),
    (
        re.compile(r"\b(?:setTimeout|setInterval)\s*\(\s*(?:['\"`])"),
        "String-evaluated timer callback in setTimeout/setInterval",
        "Pass a function reference instead of a code string to setTimeout/setInterval.",
    ),
)

_TEMPLATE_UNESCAPE_PATTERNS: Tuple[Tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"\{\{[^}]*\|\s*safe\b[^}]*\}\}"),
        "Jinja2/Nunjucks '| safe' filter disables auto-escaping",
        "Remove '| safe' for untrusted variables or sanitize server-side with bleach/nh3 before marking safe.",
    ),
    (
        re.compile(r"\{%\s*autoescape\s+false\s*%\}", re.IGNORECASE),
        "Template auto-escaping explicitly disabled",
        "Keep autoescape enabled globally and never disable it around user-supplied content.",
    ),
    (
        re.compile(r"\{\{\{[^}]+\}\}\}"),
        "Handlebars/Mustache triple-stache unescaped HTML interpolation",
        "Use double-stache {{ ... }} for HTML-escaped output instead of triple-stache {{{ ... }}}.",
    ),
    (
        re.compile(r"<%-\s*[^%]+%>"),
        "EJS unescaped output tag (<%- ... %>)",
        "Use escaped EJS output tags (<%= ... %>) for untrusted values.",
    ),
)

_REDIRECT_JS_URL_PATTERNS: Tuple[Tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(
            r"\b(?:window\.)?location(?:\.href)?\s*=(?!\s*['\"](?:https?://|/[^/]))"
        ),
        "Potential DOM-based open redirect via dynamic location assignment",
        "Validate redirect targets against an allowlist of same-origin paths or trusted hosts.",
    ),
    (
        re.compile(
            r"\blocation\.(?:replace|assign)\s*\((?!\s*['\"](?:https?://|/[^/]))"
        ),
        "Potential DOM-based open redirect via dynamic location.replace/assign",
        "Restrict navigation targets to validated relative paths or an explicit domain allowlist.",
    ),
    (
        re.compile(r"""(?:href|src|action)\s*=\s*['"]\s*javascript:""", re.IGNORECASE),
        "Inline javascript: URI scheme in HTML attribute",
        "Replace javascript: URIs with event listeners attached in external scripts.",
    ),
)

_POSTMESSAGE_WILDCARD_RE = re.compile(r"\.postMessage\s*\([^)]*,\s*['\"]\*['\"]\s*\)")
_MESSAGE_LISTENER_RE = re.compile(
    r"addEventListener\s*\(\s*['\"]message['\"]", re.IGNORECASE
)
_ORIGIN_CHECK_RE = re.compile(r"\.origin\b")

_WEB_STORAGE_SECRET_RE = re.compile(
    r"\b(?:localStorage|sessionStorage)\.setItem\s*\(\s*['\"][^'\"]*"
    r"(?:token|jwt|auth|secret|api[_-]?key|session|password|bearer)[^'\"]*['\"]",
    re.IGNORECASE,
)

_TARGET_BLANK_TAG_RE = re.compile(
    r"<a\b[^>]*\btarget\s*=\s*['\"]_blank['\"][^>]*>", re.IGNORECASE
)
_REL_NOOPENER_RE = re.compile(
    r"\brel\s*=\s*['\"][^'\"]*\b(?:noopener|noreferrer)\b[^'\"]*['\"]", re.IGNORECASE
)


def _is_comment_line(line: str, ext: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if ext in {".js", ".jsx", ".ts", ".tsx"} and (
        stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    ):
        return True
    if stripped.startswith("<!--") and stripped.endswith("-->"):
        return True
    if stripped.startswith("{#") and stripped.endswith("#}"):
        return True
    return False


def _is_template_ext(ext: str) -> bool:
    return ext in {".html", ".htm", ".jinja", ".jinja2", ".j2", ".ejs", ".hbs", ".vue", ".svelte"}


def _is_script_ext(ext: str) -> bool:
    return ext in {".js", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".html", ".htm", ".jinja", ".jinja2", ".j2"}


def scan_frontend_source(
    source: str,
    file_path: str = "<memory>",
) -> List[FrontendXssFinding]:
    """Analyze a single frontend/template source string for XSS and DOM vulnerabilities."""
    findings: List[FrontendXssFinding] = []
    ext = Path(file_path).suffix.lower() if file_path != "<memory>" else ".js"
    lines = source.splitlines()

    has_message_listener = False
    message_listener_line = 0
    has_origin_check = bool(_ORIGIN_CHECK_RE.search(source))

    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line, ext):
            continue
        snippet = line.strip()[:180]

        # XSS-001: Dangerous DOM HTML injection sinks
        if _is_script_ext(ext) or _is_template_ext(ext):
            for pattern, title, remediation in _DOM_SINK_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        FrontendXssFinding(
                            rule_id="XSS-001",
                            severity="CRITICAL",
                            cwe="CWE-79",
                            mitre_technique="T1059.007",
                            file_path=file_path,
                            line_number=idx,
                            title=title,
                            description="Unsanitized HTML insertion into the DOM enables script execution (DOM XSS).",
                            snippet=snippet,
                            remediation=remediation,
                        )
                    )
                    break

        # XSS-002: Dynamic JS code execution
        if _is_script_ext(ext):
            for pattern, title, remediation in _DYNAMIC_EXEC_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        FrontendXssFinding(
                            rule_id="XSS-002",
                            severity="CRITICAL",
                            cwe="CWE-95",
                            mitre_technique="T1059.007",
                            file_path=file_path,
                            line_number=idx,
                            title=title,
                            description="Evaluating strings as JavaScript allows arbitrary client-side code injection.",
                            snippet=snippet,
                            remediation=remediation,
                        )
                    )
                    break

        # XSS-003: Unsafe template unescaping
        if _is_template_ext(ext) or file_path == "<memory>":
            for pattern, title, remediation in _TEMPLATE_UNESCAPE_PATTERNS:
                if pattern.search(line):
                    findings.append(
                        FrontendXssFinding(
                            rule_id="XSS-003",
                            severity="HIGH",
                            cwe="CWE-79",
                            mitre_technique="T1059.007",
                            file_path=file_path,
                            line_number=idx,
                            title=title,
                            description="Disabling template auto-escaping exposes rendered output to reflected or stored XSS.",
                            snippet=snippet,
                            remediation=remediation,
                        )
                    )
                    break

        # XSS-004: DOM-based open redirect & javascript: URI
        for pattern, title, remediation in _REDIRECT_JS_URL_PATTERNS:
            if pattern.search(line):
                findings.append(
                    FrontendXssFinding(
                        rule_id="XSS-004",
                        severity="HIGH",
                        cwe="CWE-601",
                        mitre_technique="T1189",
                        file_path=file_path,
                        line_number=idx,
                        title=title,
                        description="Unvalidated client-side navigation or javascript: URI enables phishing or XSS.",
                        snippet=snippet,
                        remediation=remediation,
                    )
                )
                break

        # XSS-005: Insecure postMessage wildcard target or unverified message listener
        if _POSTMESSAGE_WILDCARD_RE.search(line):
            findings.append(
                FrontendXssFinding(
                    rule_id="XSS-005",
                    severity="HIGH",
                    cwe="CWE-345",
                    mitre_technique="T1189",
                    file_path=file_path,
                    line_number=idx,
                    title="Wildcard targetOrigin ('*') in postMessage()",
                    description="Sending messages with targetOrigin='*' leaks data to any embedded or opener origin.",
                    snippet=snippet,
                    remediation="Specify the exact expected target origin (e.g., 'https://app.example.com') instead of '*'.",
                )
            )
        if not has_message_listener and _MESSAGE_LISTENER_RE.search(line):
            has_message_listener = True
            message_listener_line = idx

        # XSS-006: Sensitive token in Web Storage & reverse tabnabbing
        if _WEB_STORAGE_SECRET_RE.search(line):
            findings.append(
                FrontendXssFinding(
                    rule_id="XSS-006",
                    severity="MEDIUM",
                    cwe="CWE-922",
                    mitre_technique="T1539",
                    file_path=file_path,
                    line_number=idx,
                    title="Sensitive credential/token stored in Web Storage",
                    description="Tokens in localStorage/sessionStorage are directly readable by any XSS payload.",
                    snippet=snippet,
                    remediation="Store session tokens in HttpOnly, Secure, SameSite cookies instead of Web Storage.",
                )
            )

        for match in _TARGET_BLANK_TAG_RE.finditer(line):
            tag = match.group(0)
            if not _REL_NOOPENER_RE.search(tag):
                findings.append(
                    FrontendXssFinding(
                        rule_id="XSS-006",
                        severity="MEDIUM",
                        cwe="CWE-1022",
                        mitre_technique="T1189",
                        file_path=file_path,
                        line_number=idx,
                        title="External target='_blank' link missing rel='noopener noreferrer'",
                        description="Opening links in a new tab without noopener exposes window.opener to reverse tabnabbing.",
                        snippet=tag[:180],
                        remediation="Add rel='noopener noreferrer' to all anchor tags using target='_blank'.",
                    )
                )

    if has_message_listener and not has_origin_check:
        findings.append(
            FrontendXssFinding(
                rule_id="XSS-005",
                severity="HIGH",
                cwe="CWE-346",
                mitre_technique="T1189",
                file_path=file_path,
                line_number=message_listener_line,
                title="window message event listener without origin verification",
                description="Handling postMessage events without validating event.origin allows cross-origin spoofing.",
                snippet=lines[message_listener_line - 1].strip()[:180],
                remediation="Verify event.origin against an explicit allowlist before processing message data.",
            )
        )

    return findings


def _iter_frontend_files(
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


def audit_frontend_directory(
    target_path: str | Path,
    max_file_bytes: int = MAX_FILE_BYTES,
    extensions: Optional[Iterable[str]] = None,
) -> FrontendXssAuditReport:
    """Recursively audit a directory or file for frontend XSS and DOM security issues."""
    root = Path(target_path)
    report = FrontendXssAuditReport(target=str(root))

    if not root.exists():
        report.errors.append(f"Target path does not exist: {root}")
        return report

    files = _iter_frontend_files(root, extensions or SUPPORTED_EXTENSIONS)
    for file_path in files:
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

        rel_path = (
            str(file_path.relative_to(root))
            if root.is_dir()
            else file_path.name
        )
        report.scanned_files += 1
        report.findings.extend(scan_frontend_source(content, file_path=rel_path))

    return report
