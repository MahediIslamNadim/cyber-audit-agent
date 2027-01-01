"""RT-87: Search Engine, Vector DB & Full-Text Index Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for Elasticsearch, OpenSearch,
Apache Solr, Qdrant, Pinecone, Milvus, Weaviate, and Meilisearch deployments
and RAG vector-retrieval pipelines.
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
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".properties",
        ".xml",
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

_CRED_REDACT_RE = re.compile(
    r"(?i)(\b(?:elastic_?password|opensearch_?initial_?admin_?password|"
    r"pinecone_?api_?key|qdrant_?api_?key|weaviate_?api_?key|meili_?master_?key|"
    r"milvus_?token)\s*[:=]\s*)(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class SearchVectorRule:
    """Declarative rule definition for search engine & vector DB security auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class SearchVectorFinding:
    """Single deduplicated search engine or vector DB security finding."""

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
class SearchVectorAuditReport:
    """Aggregated report returned by SearchVectorDBAuditor."""

    target: str
    files_scanned: int
    findings: list[SearchVectorFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "SearchVectorDBAuditor",
            "rule_pack": "RT-87",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": dict(self.severity_counts),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Search Engine & Vector Database Security Audit Report",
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
            lines.append("No search engine or vector database security issues detected.")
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
                            "name": "cyber-audit-agent/SearchVectorDBAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


DEFAULT_RULES: tuple[SearchVectorRule, ...] = (
    SearchVectorRule(
        rule_id="VDB-001",
        title="Disabled Search/Vector DB Security or Anonymous Access Enabled",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1530",
        description=(
            "Disabling security plugins (`xpack.security.enabled: false`, `plugins.security.disabled: true`) "
            "or enabling anonymous access in Weaviate/Qdrant/Milvus exposes entire indices and embeddings."
        ),
        remediation="Enable RBAC authentication and disable anonymous access on all search and vector clusters.",
        pattern=re.compile(
            r"(?i)(?:\bxpack\.security\.enabled\s*[:=]\s*false\b|"
            r"\bplugins\.security\.disabled\s*[:=]\s*true\b|"
            r"\bAUTHENTICATION_ANONYMOUS_ACCESS_ENABLED\s*[:=]\s*['\"]?true['\"]?\b|"
            r"\bvector_?auth_?enabled\s*[:=]\s*false\b)"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-002",
        title="Wildcard Network Exposure or Open CORS on Search/Vector Cluster",
        severity="HIGH",
        cwe="CWE-668",
        mitre_attack="T1190",
        description=(
            "Binding Elasticsearch/OpenSearch to `0.0.0.0` or setting `http.cors.allow-origin: '*'` "
            "exposes internal search indices to lateral movement and cross-origin data theft."
        ),
        remediation="Bind search/vector listeners to private loopback/VPC interfaces and restrict CORS origins.",
        pattern=re.compile(
            r"(?i)(?:\bnetwork\.host\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?\b|"
            r"\bhttp\.cors\.allow-origin\s*[:=]\s*['\"]?\*['\"]?|"
            r"\bqdrant_?host\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?\b)"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-003",
        title="Unencrypted Search/Vector HTTP or Cluster Transport",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        description=(
            "Disabling HTTP/transport TLS on Elasticsearch/OpenSearch or connecting to remote "
            "search/vector ports (`:9200`, `:6333`, `:8983/solr`) over cleartext `http://` exposes queries and tokens."
        ),
        remediation="Enforce TLS 1.3 for both client HTTP/gRPC and inter-node cluster transport.",
        pattern=re.compile(
            r"(?i)(?:\bxpack\.security\.(?:http|transport)\.ssl\.enabled\s*[:=]\s*false\b|"
            r"\bplugins\.security\.ssl\.http\.enabled\s*[:=]\s*false\b|"
            r"http://(?!localhost\b|127\.0\.0\.1\b)[^\s'\"]+(?::9200|:6333|:8983/solr|:19530)\b)"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-004",
        title="Hardcoded Search Engine or Vector Database Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "Hardcoded Elasticsearch, OpenSearch, Pinecone, Qdrant, Weaviate, Meilisearch, or "
            "Milvus credentials in source code grant full index read/delete access."
        ),
        remediation="Inject search/vector API keys via secret managers or runtime environment variables.",
        pattern=re.compile(
            r"(?i)\b(?:ELASTIC_PASSWORD|OPENSEARCH_INITIAL_ADMIN_PASSWORD|"
            r"PINECONE_API_KEY|QDRANT_API_KEY|WEAVIATE_API_KEY|MEILI_MASTER_KEY|"
            r"MILVUS_TOKEN)\s*[:=]\s*['\"]?[A-Za-z0-9_.:/-]{10,}['\"]?"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-005",
        title="Dangerous Dynamic Scripting or Solr Remote Streaming Enabled",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_attack="T1059",
        description=(
            "Enabling untrusted inline scripting, Painless regex, or Apache Solr remote streaming "
            "(`enableRemoteStreaming=true`) enables ReDoS, SSRF, and remote code execution."
        ),
        remediation="Disable `enableRemoteStreaming` and restrict Elasticsearch/OpenSearch scripts to vetted stored scripts.",
        pattern=re.compile(
            r"(?i)(?:\bscript\.painless\.regex\.enabled\s*[:=]\s*true\b|"
            r"\benableRemoteStreaming\s*[:=]\s*['\"]?true['\"]?\b|"
            r"\benable\.runtime\.lib\s*[:=]\s*true\b|"
            r"\bscript\.inline\s*[:=]\s*(?:true|on)\b)"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-006",
        title="Missing Multi-Tenant Isolation in RAG / Vector Retrieval",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1530",
        description=(
            "Disabling tenant isolation or allowing cross-tenant vector similarity search "
            "leaks private documents from other customers into LLM RAG context windows."
        ),
        remediation="Enforce mandatory per-tenant namespace/metadata filters on every vector query.",
        pattern=re.compile(
            r"(?i)(?:\btenant_?isolation\s*[:=]\s*false\b|"
            r"\ballow_?cross_?tenant_?search\s*[:=]\s*true\b|"
            r"\bvector_?enforce_?tenant_?filter\s*[:=]\s*false\b)"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-007",
        title="Raw Query DSL / Lucene Injection Risk",
        severity="HIGH",
        cwe="CWE-943",
        mitre_attack="T1190",
        description=(
            "Forwarding unsanitized user query strings or raw Elasticsearch Query DSL directly "
            "to the search engine enables boolean/filter bypasses and data exfiltration."
        ),
        remediation="Use parameterized query builders and escape Lucene special characters before querying.",
        pattern=re.compile(
            r"(?i)(?:\ballow_?raw_?query_?dsl\s*[:=]\s*true\b|"
            r"\bquery_?string\s*[:=]\s*f['\"][^'\"]*\{request\.|"
            r"\bes\.search\s*\([^)\n]*body\s*=\s*request\.)"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-008",
        title="Disabled TLS Certificate Verification in Search/Vector Client",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        description=(
            "Setting `verify_certs=False` or `use_ssl=False` in Elasticsearch/OpenSearch/Qdrant "
            "clients disables server identity checks and exposes traffic to MITM attacks."
        ),
        remediation="Set `verify_certs=True` and configure trusted CA bundles (`ca_certs`).",
        pattern=re.compile(
            r"(?i)(?:\bverify_?certs\s*[:=]\s*False\b|"
            r"\buse_?ssl\s*[:=]\s*False\b|"
            r"\bssl_?assert_?hostname\s*[:=]\s*False\b)"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-009",
        title="Public or Unauthenticated Search/Vector Snapshot Repository",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1530",
        description=(
            "Exposing Elasticsearch/OpenSearch/Qdrant snapshot repositories publicly allows "
            "bulk download of full-text indices and vector embeddings outside API controls."
        ),
        remediation="Restrict snapshot buckets to private KMS-encrypted IAM roles and authenticated admin APIs.",
        pattern=re.compile(
            r"(?i)(?:\bsnapshot_?repo_?public\s*[:=]\s*true\b|"
            r"\ballow_?unauth_?snapshot\s*[:=]\s*true\b|"
            r"\bqdrant_?snapshot_?public\s*[:=]\s*true\b)"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-010",
        title="Unbounded Search Result Window / Deep-Pagination DoS",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre_attack="T1499",
        description=(
            "Setting `index.max_result_window` >= 100,000 or disabling search rate limiting "
            "allows memory-exhaustion DoS via deep pagination or unbounded vector top-k queries."
        ),
        remediation="Keep `index.max_result_window <= 10000`, use `search_after` pagination, and cap vector `top_k`.",
        pattern=re.compile(
            r"(?i)(?:\bindex\.max_result_window\s*[:=]\s*(?:[1-9]\d{5,})\b|"
            r"\bmax_?search_?limit\s*[:=]\s*(?:[5-9]\d{4}|[1-9]\d{5,})\b|"
            r"\bsearch_?rate_?limit\s*[:=]\s*false\b)"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-011",
        title="Unredacted PII or Secrets Indexed into Search / Vector Embeddings",
        severity="HIGH",
        cwe="CWE-359",
        mitre_attack="T1530",
        description=(
            "Indexing raw PII or secrets into full-text or vector embeddings allows semantic "
            "retrieval and embedding-inversion attacks to recover confidential data."
        ),
        remediation="Run PII/secret redaction pipelines before indexing documents or generating embeddings.",
        pattern=re.compile(
            r"(?i)(?:\bindex_?raw_?pii\s*[:=]\s*true\b|"
            r"\bembed_?secrets\s*[:=]\s*true\b|"
            r"\bredact_?before_?embedding\s*[:=]\s*false\b)"
        ),
    ),
    SearchVectorRule(
        rule_id="VDB-012",
        title="Disabled Search Engine or Vector Database Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.008",
        description=(
            "Disabling `xpack.security.audit.enabled` or setting OpenSearch audit type to `noop` "
            "removes visibility into unauthorized index dumps, bulk deletes, and privilege changes."
        ),
        remediation="Enable security audit logging for authentication failures, access denials, and index exports.",
        pattern=re.compile(
            r"(?i)(?:\bxpack\.security\.audit\.enabled\s*[:=]\s*false\b|"
            r"\bplugins\.security\.audit\.type\s*[:=]\s*['\"]?noop['\"]?\b|"
            r"\bvector_?audit_?log\s*[:=]\s*false\b)"
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    redacted = line.strip()
    redacted = _CRED_REDACT_RE.sub(r"\1'[REDACTED]'", redacted)
    if len(redacted) > 160:
        return redacted[:157] + "..."
    return redacted


def _is_comment_line(line: str, ext: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return True
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".java", ".kt", ".rs", ".php"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    if ext in {".py", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".properties", ".rb", ".tf", ".hcl", ".env"}:
        return stripped.startswith("#") or stripped.startswith("//")
    return False


def _score_and_grade(findings: Iterable[SearchVectorFinding]) -> tuple[int, str, dict[str, int]]:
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


class SearchVectorDBAuditor:
    """Static Red Team auditor for search engines and vector databases."""

    def __init__(self, rules: Iterable[SearchVectorRule] = DEFAULT_RULES) -> None:
        self.rules: tuple[SearchVectorRule, ...] = tuple(rules)

    def audit_file(self, file_path: str | Path, root: Path | None = None) -> list[SearchVectorFinding]:
        path = Path(file_path)
        if not path.is_file():
            return []
        ext = path.suffix.lower()
        rel_path = str(path.relative_to(root)) if root else path.name
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        findings: list[SearchVectorFinding] = []
        seen_fingerprints: set[str] = set()
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            if _is_comment_line(raw_line, ext):
                continue
            for rule in self.rules:
                if rule.pattern.search(raw_line):
                    finding = SearchVectorFinding(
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

    def audit_path(self, target: str | Path) -> SearchVectorAuditReport:
        target_path = Path(target)
        findings: list[SearchVectorFinding] = []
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
        return SearchVectorAuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=findings,
            risk_score=score,
            grade=grade,
            severity_counts=counts,
        )
