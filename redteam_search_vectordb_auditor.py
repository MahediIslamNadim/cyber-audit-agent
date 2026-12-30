"""Red Team Search Engine & Vector Database Security Auditor (RT-45).

Pure-stdlib static security auditor for full-text search engines and vector
databases commonly deployed alongside AI/RAG and SaaS workloads (Elasticsearch,
OpenSearch, Apache Solr, Meilisearch, Qdrant, Weaviate, ChromaDB, Milvus).

Rules:
- SV-001 (CRITICAL, CWE-306): Authentication disabled or anonymous access enabled
- SV-002 (CRITICAL, CWE-284): Public 0.0.0.0 interface binding on search/vector ports
- SV-003 (HIGH,     CWE-319): Unencrypted transport or disabled TLS verification
- SV-004 (CRITICAL, CWE-94):  Dynamic scripting / remote streaming RCE enabled
- SV-005 (HIGH,     CWE-943): Unparameterized search query / DSL / filter injection
- SV-006 (HIGH,     CWE-200): Wildcard index CORS, destructive reset, or wildcard delete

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
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".conf",
        ".cfg",
        ".ini",
        ".env",
        ".properties",
        ".xml",
        ".sh",
        ".bash",
        ".tf",
        ".tfvars",
        ".go",
        ".java",
        ".rb",
        ".php",
    }
)

SCANNABLE_FILENAMES: frozenset[str] = frozenset(
    {
        "elasticsearch.yml",
        "opensearch.yml",
        "milvus.yaml",
        "solrconfig.xml",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
        ".env",
        ".env.example",
        "Dockerfile",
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
            r"(?i)\b(api[_-]?key|master[_-]?key|secret|token|password|passwd|pwd|auth[_-]?token)"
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

# SV-001: Authentication disabled or anonymous access enabled
_SV001_AUTH_DISABLED_RE = re.compile(
    r"(?:"
    r"[\"']?xpack\.security\.enabled[\"']?\s*[:=]\s*[\"']?false[\"']?"
    r"|[\"']?plugins\.security\.disabled[\"']?\s*[:=]\s*[\"']?true[\"']?"
    r"|[\"']?AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED[\"']?\s*[:=]\s*[\"']?true[\"']?"
    r"|[\"']?authorizationEnabled[\"']?\s*[:=]\s*[\"']?false[\"']?"
    r"|\bMEILI_NO_AUTH\b\s*[:=]\s*[\"']?(?:true|1)[\"']?"
    r"|\bQDRANT__SERVICE__API_KEY\b\s*[:=]\s*(?:[\"']\s*[\"']|\s*$)"
    r"|\bDISABLE_SECURITY_PLUGIN\b\s*[:=]\s*[\"']?true[\"']?"
    r")",
    re.IGNORECASE,
)

# SV-002: Public 0.0.0.0 binding on search/vector cluster interfaces
_SV002_PUBLIC_BIND_RE = re.compile(
    r"(?:"
    r"[\"']?(?:network\.host|http\.host|transport\.host)[\"']?\s*[:=]\s*[\"']?(?:0\.0\.0\.0|_global_)[\"']?"
    r"|\b(?:QDRANT__SERVICE__HOST|CHROMA_SERVER_HOST|MEILI_HTTP_ADDR)\b\s*[:=]\s*[\"']?0\.0\.0\.0(?::\d+)?[\"']?"
    r"|[\"']?0\.0\.0\.0:(?:9200|9300|6333|6334|8080|19530|7700|8983)[\"']?"
    r")",
    re.IGNORECASE,
)

# SV-003: Unencrypted transport or disabled TLS verification
_SV003_TLS_DISABLED_RE = re.compile(
    r"(?:"
    r"[\"']?(?:xpack\.security\.(?:http|transport)\.ssl\.enabled|plugins\.security\.ssl\.(?:http|transport)\.enabled)[\"']?"
    r"\s*[:=]\s*[\"']?false[\"']?"
    r"|\bQDRANT__SERVICE__ENABLE_TLS\b\s*[:=]\s*[\"']?false[\"']?"
    r"|[\"']?verify_certs[\"']?\s*[:=]\s*[\"']?false[\"']?"
    r"|\b(?:Elasticsearch|OpenSearch|QdrantClient|WeaviateClient)\s*\([^\n]*[\"']http://(?!(?:localhost|127\.0\.0\.1|\[::1\]))[^\"'\s]+[\"']"
    r")",
    re.IGNORECASE,
)

# SV-004: Dynamic scripting / remote streaming RCE enabled
_SV004_SCRIPT_RCE_RE = re.compile(
    r"(?:"
    r"[\"']?script\.disable_dynamic[\"']?\s*[:=]\s*[\"']?false[\"']?"
    r"|[\"']?script\.groovy\.sandbox\.enabled[\"']?\s*[:=]\s*[\"']?false[\"']?"
    r"|[\"']?script\.inline[\"']?\s*[:=]\s*[\"']?(?:true|on)[\"']?"
    r"|[\"']?script\.painless\.regex\.enabled[\"']?\s*[:=]\s*[\"']?true[\"']?"
    r"|\benableRemoteStreaming\b\s*[:=]\s*[\"']?true[\"']?"
    r"|\benableStreamBody\b\s*[:=]\s*[\"']?true[\"']?"
    r")",
    re.IGNORECASE,
)

# SV-005: Unparameterized search query / DSL / filter injection
_SV005_QUERY_INJECTION_RE = re.compile(
    r"(?:"
    r"\b(?:query_string|simple_query_string)\b[^\n]*f[\"'][^\"']*\{[^}]+\}"
    r"|\b(?:es|opensearch|solr|client)\.search\s*\([^\n]*(?:q|body|query)\s*=\s*f[\"'][^\"']*\{[^}]+\}"
    r"|[\"']query[\"']\s*:\s*f[\"'][^\"']*\{[^}]+\}"
    r"|\bfilter\s*=\s*f[\"'][^\"']*\{[^}]+\}"
    r")",
    re.IGNORECASE,
)

# SV-006: Wildcard index CORS, destructive reset, or wildcard delete allowed
_SV006_EXPOSURE_DESTRUCTIVE_RE = re.compile(
    r"(?:"
    r"[\"']?http\.cors\.allow-origin[\"']?\s*[:=]\s*[\"']?(?:\*|/\.\*/)[\"']?"
    r"|[\"']?action\.destructive_requires_name[\"']?\s*[:=]\s*[\"']?false[\"']?"
    r"|[\"']?ALLOW_RESET[\"']?\s*[:=]\s*[\"']?true[\"']?"
    r"|[\"']?path\.repo[\"']?\s*[:=]\s*(?:\[\s*)?[\"'](?:/|/tmp|/var/tmp)[\"']"
    r")",
    re.IGNORECASE,
)


def redact_secrets(text: str) -> str:
    """Mask embedded credentials, master keys, and tokens in evidence snippets."""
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
class SearchVectorDBFinding:
    """Single security finding from the search engine & vector DB auditor."""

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
class SearchVectorDBAuditReport:
    """Aggregated report for RT-45 search engine & vector DB security audit."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: list[SearchVectorDBFinding] = field(default_factory=list)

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
            "auditor": "RT-45 Search Engine & Vector Database Security Auditor",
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
            "# RT-45 Search Engine & Vector Database Security Audit",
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
            lines.append("No search engine or vector database security vulnerabilities detected.")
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


class SearchVectorDBSecurityAuditor:
    """Static security auditor for search engines and vector databases."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        if path.name in SCANNABLE_FILENAMES:
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def scan_text(self, content: str, source_name: str = "<inline>") -> list[SearchVectorDBFinding]:
        """Scan text content and return all matched search/vector DB findings."""
        findings: list[SearchVectorDBFinding] = []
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
                SearchVectorDBFinding(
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

            # SV-001: Auth disabled or anonymous access enabled
            if _SV001_AUTH_DISABLED_RE.search(line):
                add_finding(
                    rule_id="SV-001",
                    title="Search/Vector DB Authentication Disabled or Anonymous Access Enabled",
                    severity="CRITICAL",
                    cwe="CWE-306",
                    mitre_attack="T1190",
                    line_idx=idx,
                    remediation=(
                        "Enable authentication and RBAC (xpack.security.enabled: true, "
                        "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=false, strong API/master keys) "
                        "and remove anonymous read/write access."
                    ),
                )

            # SV-002: Public 0.0.0.0 interface binding
            if _SV002_PUBLIC_BIND_RE.search(line):
                add_finding(
                    rule_id="SV-002",
                    title="Search/Vector DB Bound to Public Interface (0.0.0.0)",
                    severity="CRITICAL",
                    cwe="CWE-284",
                    mitre_attack="T1190",
                    line_idx=idx,
                    remediation=(
                        "Bind search and vector database listeners to 127.0.0.1 or a private "
                        "VPC/VLAN interface, and enforce firewall allowlists (UFW/security groups)."
                    ),
                )

            # SV-003: Unencrypted transport or disabled TLS verification
            if _SV003_TLS_DISABLED_RE.search(line):
                add_finding(
                    rule_id="SV-003",
                    title="Unencrypted Search/Vector DB Transport or Disabled TLS Verification",
                    severity="HIGH",
                    cwe="CWE-319",
                    mitre_attack="T1040",
                    line_idx=idx,
                    remediation=(
                        "Enable TLS for both HTTP and node-to-node transport, use https:// for "
                        "non-local endpoints, and keep verify_certs=True with trusted CA bundles."
                    ),
                )

            # SV-004: Dynamic scripting / remote streaming RCE enabled
            if _SV004_SCRIPT_RCE_RE.search(line):
                add_finding(
                    rule_id="SV-004",
                    title="Dynamic Scripting or Remote Streaming Enabled (RCE Risk)",
                    severity="CRITICAL",
                    cwe="CWE-94",
                    mitre_attack="T1059",
                    line_idx=idx,
                    remediation=(
                        "Disable dynamic/inline scripting and Painless regex where unnecessary, "
                        "never disable Groovy/script sandboxes, and set enableRemoteStreaming=false in Solr."
                    ),
                )

            # SV-005: Unparameterized search query / DSL / filter injection
            if _SV005_QUERY_INJECTION_RE.search(line):
                add_finding(
                    rule_id="SV-005",
                    title="Unparameterized Search Query, DSL, or Vector Filter Injection",
                    severity="HIGH",
                    cwe="CWE-943",
                    mitre_attack="T1190",
                    line_idx=idx,
                    remediation=(
                        "Construct search DSL and vector metadata filters as structured dictionaries "
                        "or typed filter objects rather than interpolating user input into query strings."
                    ),
                )

            # SV-006: Wildcard index CORS, destructive reset, or wildcard delete
            if _SV006_EXPOSURE_DESTRUCTIVE_RE.search(line):
                add_finding(
                    rule_id="SV-006",
                    title="Wildcard Search CORS, Unsafe Snapshot Repo, or Destructive Reset Enabled",
                    severity="HIGH",
                    cwe="CWE-200",
                    mitre_attack="T1530",
                    line_idx=idx,
                    remediation=(
                        "Restrict http.cors.allow-origin to explicit trusted origins, set "
                        "action.destructive_requires_name: true, set ALLOW_RESET=false in production, "
                        "and scope path.repo to a dedicated locked-down backup directory."
                    ),
                )

        return findings

    def scan_file(self, file_path: str | Path) -> SearchVectorDBAuditReport:
        """Scan a single file and return a SearchVectorDBAuditReport."""
        path = Path(file_path)
        report = SearchVectorDBAuditReport(target=str(path))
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

    def scan_directory(self, directory: str | Path) -> SearchVectorDBAuditReport:
        """Recursively scan a directory for search engine & vector DB security risks."""
        root = Path(directory)
        report = SearchVectorDBAuditReport(target=str(root))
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


def run_search_vectordb_audit(target: str | Path) -> SearchVectorDBAuditReport:
    """Convenience entrypoint to audit a file or directory for RT-45 issues."""
    auditor = SearchVectorDBSecurityAuditor()
    return auditor.scan_directory(target)
