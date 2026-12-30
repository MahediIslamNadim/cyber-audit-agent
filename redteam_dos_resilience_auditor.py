"""RT-31: ReDoS, Resource Exhaustion & Timeout Resilience Auditor.

Offline, Docker-free static security & availability auditor for Python and
JavaScript/TypeScript services. Detects catastrophic backtracking (ReDoS)
regexes, outbound HTTP/subprocess calls missing timeouts, decompression bomb
sinks, unbounded worker pools, excessive recursion limits, and busy-spin loops.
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

# DOS-001: Nested quantifier ReDoS pattern inside regex literal/compile
_REGEX_DECL_RE = re.compile(r"(?:re\.compile\s*\(|new\s+RegExp\s*\()")
_REDOS_NESTED_QUANTIFIER_RE = re.compile(
    r"\([^)]*[+*][^)]*\)\s*[+*{]"
)

# DOS-002: Outbound HTTP call missing explicit timeout
_HTTP_CALL_RE = re.compile(
    r"\b(?:requests\.(?:get|post|put|delete|patch|head|request)|"
    r"httpx\.(?:get|post|put|delete|patch|head|request)|"
    r"urllib\.request\.urlopen)\s*\([^)]*\)"
)
_TIMEOUT_ARG_RE = re.compile(r"\btimeout\s*=")

# DOS-003: Unbounded decompression bomb sink (zlib/gzip/bz2/lzma)
_DECOMPRESS_CALL_RE = re.compile(
    r"\b(?:zlib|gzip|bz2|lzma)\.decompress\s*\([^)]*\)"
)
_MAX_LENGTH_RE = re.compile(r"\b(?:max_length|MAX_DECOMPRESSED|decompressobj)\b")

# DOS-004: Unbounded executor pool or subprocess.run without timeout
_UNBOUNDED_POOL_RE = re.compile(
    r"\b(?:ThreadPoolExecutor|ProcessPoolExecutor)\s*\(\s*\)"
)
_SUBPROCESS_RUN_RE = re.compile(
    r"\bsubprocess\.(?:run|call|check_call|check_output)\s*\([^)]*\)"
)

# DOS-005: Dangerous recursion limit override (> 5000)
_RECURSION_LIMIT_RE = re.compile(r"\bsys\.setrecursionlimit\s*\(\s*(\d+)\s*\)")

# DOS-006: Busy-spin while True loop without sleep/await/break in nearby block
_WHILE_TRUE_RE = re.compile(r"^\s*while\s+True\s*:")
_THROTTLE_HINT_RE = re.compile(r"\b(?:sleep|await|break|return|yield|wait)\b")


@dataclass(frozen=True)
class DosResilienceFinding:
    """Single availability or DoS-resilience finding."""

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
class DosResilienceAuditReport:
    """Aggregated report for ReDoS, timeout, and resource-exhaustion resilience."""

    target: str
    scanned_files: int = 0
    findings: List[DosResilienceFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def resilience_score(self) -> int:
        penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def risk_grade(self) -> str:
        score = self.resilience_score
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
            "resilience_score": self.resilience_score,
            "risk_grade": self.risk_grade,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
        }

    def to_markdown(self) -> str:
        counts = self.severity_counts()
        lines = [
            f"# ReDoS & Resource-Exhaustion Resilience Audit Report ({self.target})",
            f"- **Resilience Score:** {self.resilience_score}/100 (Grade **{self.risk_grade}**)",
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


def scan_dos_resilience_source(
    source: str,
    file_path: str = "<memory>",
) -> List[DosResilienceFinding]:
    """Scan source code for ReDoS, missing timeouts, decompression bombs, and DoS risks."""
    findings: List[DosResilienceFinding] = []
    lines = source.splitlines()

    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line):
            continue
        snippet = line.strip()[:180]

        # DOS-001: Catastrophic backtracking (ReDoS) nested quantifier
        if _REGEX_DECL_RE.search(line) and _REDOS_NESTED_QUANTIFIER_RE.search(line):
            findings.append(
                DosResilienceFinding(
                    rule_id="DOS-001",
                    severity="HIGH",
                    cwe="CWE-1333",
                    mitre_technique="T1499.004",
                    file_path=file_path,
                    line_number=idx,
                    title="Potential ReDoS catastrophic backtracking regex (nested quantifiers)",
                    description="Nested quantifiers such as (a+)+ or (.*)* can cause exponential CPU backtracking on crafted input.",
                    snippet=snippet,
                    remediation="Rewrite the regex without nested quantifiers or use bounded repetition / atomic patterns.",
                )
            )

        # DOS-002: Outbound HTTP request without timeout
        http_match = _HTTP_CALL_RE.search(line)
        if http_match and not _TIMEOUT_ARG_RE.search(http_match.group(0)):
            findings.append(
                DosResilienceFinding(
                    rule_id="DOS-002",
                    severity="HIGH",
                    cwe="CWE-400",
                    mitre_technique="T1499",
                    file_path=file_path,
                    line_number=idx,
                    title="Outbound HTTP request missing explicit timeout",
                    description="HTTP calls without a timeout can hang worker threads indefinitely on slow or stalled peers.",
                    snippet=snippet,
                    remediation="Pass an explicit timeout= parameter (e.g., timeout=10) on every outbound HTTP call.",
                )
            )

        # DOS-003: Unbounded decompression call (zip/gzip bomb)
        decomp_match = _DECOMPRESS_CALL_RE.search(line)
        if decomp_match and not _MAX_LENGTH_RE.search(decomp_match.group(0)):
            findings.append(
                DosResilienceFinding(
                    rule_id="DOS-003",
                    severity="HIGH",
                    cwe="CWE-409",
                    mitre_technique="T1499",
                    file_path=file_path,
                    line_number=idx,
                    title="Unbounded decompression call vulnerable to decompression bombs",
                    description="Calling decompress() directly on untrusted compressed bytes can exhaust server RAM.",
                    snippet=snippet,
                    remediation="Stream decompression with a strict byte ceiling (e.g., zlib.decompressobj().decompress(data, max_length)).",
                )
            )

        # DOS-004: Unbounded worker pool or subprocess without timeout
        sub_match = _SUBPROCESS_RUN_RE.search(line)
        if _UNBOUNDED_POOL_RE.search(line) or (
            sub_match and not _TIMEOUT_ARG_RE.search(sub_match.group(0))
        ):
            findings.append(
                DosResilienceFinding(
                    rule_id="DOS-004",
                    severity="HIGH",
                    cwe="CWE-770",
                    mitre_technique="T1499",
                    file_path=file_path,
                    line_number=idx,
                    title="Unbounded executor pool or subprocess execution without timeout",
                    description="Spawning uncapped worker pools or untimed subprocesses can exhaust CPU/PIDs or hang workers.",
                    snippet=snippet,
                    remediation="Set explicit max_workers on executors and pass timeout= on all subprocess calls.",
                )
            )

        # DOS-005: Excessive sys.setrecursionlimit override
        rec_match = _RECURSION_LIMIT_RE.search(line)
        if rec_match and int(rec_match.group(1)) > 5000:
            findings.append(
                DosResilienceFinding(
                    rule_id="DOS-005",
                    severity="MEDIUM",
                    cwe="CWE-674",
                    mitre_technique="T1499",
                    file_path=file_path,
                    line_number=idx,
                    title=f"Excessive recursion limit configured ({rec_match.group(1)} > 5000)",
                    description="Raising sys.setrecursionlimit too high can trigger a C-stack segfault on deeply nested input.",
                    snippet=snippet,
                    remediation="Refactor deep recursion into an iterative loop and keep recursion limits <= 5000.",
                )
            )

        # DOS-006: Busy-spin while True loop without throttle/exit inside its indented body
        if _WHILE_TRUE_RE.search(line):
            base_indent = len(line) - len(line.lstrip())
            body_lines: List[str] = []
            for follow in lines[idx : idx + 12]:
                if not follow.strip():
                    continue
                if len(follow) - len(follow.lstrip()) <= base_indent:
                    break
                body_lines.append(follow)
            if body_lines and not _THROTTLE_HINT_RE.search("\n".join(body_lines)):
                findings.append(
                    DosResilienceFinding(
                        rule_id="DOS-006",
                        severity="MEDIUM",
                        cwe="CWE-835",
                        mitre_technique="T1499",
                        file_path=file_path,
                        line_number=idx,
                        title="Potential busy-spin 'while True' loop without sleep/await/break",
                        description="An unthrottled infinite loop can pin CPU at 100% and starve co-located services.",
                        snippet=snippet,
                        remediation="Add an explicit backoff sleep/await, event wait, or bounded iteration/break guard.",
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


def audit_dos_resilience_directory(
    target_path: str | Path,
    max_file_bytes: int = MAX_FILE_BYTES,
    extensions: Optional[Iterable[str]] = None,
) -> DosResilienceAuditReport:
    """Recursively audit a file or directory for ReDoS and availability risks."""
    root = Path(target_path)
    report = DosResilienceAuditReport(target=str(root))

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
        report.findings.extend(scan_dos_resilience_source(content, file_path=rel))

    return report
