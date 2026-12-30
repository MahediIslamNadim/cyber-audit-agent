"""RT-27: GraphQL, gRPC & Webhook Security Auditor.

Offline, Docker-free static security auditor for GraphQL schemas/servers,
gRPC client/server implementations, and HTTP webhook handlers across Python,
JavaScript/TypeScript, and `.graphql`/`.gql`/`.proto` files.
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
        ".graphql",
        ".gql",
        ".proto",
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

# GQL-001: Introspection / GraphiQL / Playground enabled
_GQL_INTROSPECTION_RE = re.compile(
    r"\b(?:introspection|graphiql|playground)\s*(?:=|:)\s*(?:True|true)\b"
)

# GQL-002: GraphQL server instantiation without depth/complexity limits
_GQL_SERVER_RE = re.compile(
    r"\b(?:ApolloServer|GraphQLApp|GraphQLRouter|GraphQL|strawberry\.Schema|graphene\.Schema)\s*\("
)
_GQL_LIMIT_RE = re.compile(
    r"\b(?:depth_limit|max_depth|query_depth|complexity_limit|max_complexity|validation_rules|validationRules|DepthLimit)\b",
    re.IGNORECASE,
)

# GQL-003: Unauthenticated GraphQL Mutation block
_GQL_MUTATION_BLOCK_RE = re.compile(
    r"type\s+Mutation\s*\{([^}]*)\}", re.DOTALL
)
_GQL_AUTH_DIRECTIVE_RE = re.compile(
    r"@(?:auth|requiresAuth|authenticated|hasRole|hasScope|protect|private)\b",
    re.IGNORECASE,
)

# WHK-001: Webhook route/handler without signature verification
_WEBHOOK_ROUTE_RE = re.compile(
    r"(?:['\"][^'\"]*webhook[^'\"]*['\"]|\bdef\s+\w*webhook\w*\s*\()",
    re.IGNORECASE,
)
_WEBHOOK_VERIFY_RE = re.compile(
    r"(?:hmac\.compare_digest|timingSafeEqual|verify_signature|construct_event|"
    r"x-hub-signature|stripe-signature|webhook-signature|verifyWebhook)",
    re.IGNORECASE,
)

# WHK-002: Timing-unsafe signature comparison
_TIMING_UNSAFE_SIG_RE = re.compile(
    r"\b\w*(?:sig|signature|hmac|digest)\w*\s*(?:===|==|!==|!=)\s*\w+",
    re.IGNORECASE,
)

# WHK-003: Insecure gRPC transport (plaintext without TLS/mTLS)
_GRPC_INSECURE_RE = re.compile(
    r"(?:\bgrpc\.insecure_channel\s*\(|\badd_insecure_port\s*\(|\bcredentials\.createInsecure\s*\()"
)


@dataclass(frozen=True)
class GraphQLWebhookFinding:
    """Single finding emitted by the GraphQL, gRPC & Webhook auditor."""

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
class GraphQLWebhookAuditReport:
    """Aggregated report for GraphQL, gRPC & Webhook security posture."""

    target: str
    scanned_files: int = 0
    findings: List[GraphQLWebhookFinding] = field(default_factory=list)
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
            f"# GraphQL, gRPC & Webhook Security Audit Report ({self.target})",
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


def scan_graphql_webhook_source(
    source: str,
    file_path: str = "<memory>",
) -> List[GraphQLWebhookFinding]:
    """Scan a single source or schema file for GraphQL, gRPC, and webhook flaws."""
    findings: List[GraphQLWebhookFinding] = []
    ext = Path(file_path).suffix.lower() if file_path != "<memory>" else ".py"
    lines = source.splitlines()

    # GQL-003: Schema-level Mutation auth directive check (.graphql / .gql)
    if ext in {".graphql", ".gql"}:
        for match in _GQL_MUTATION_BLOCK_RE.finditer(source):
            block = match.group(1)
            if block.strip() and not _GQL_AUTH_DIRECTIVE_RE.search(block):
                line_no = source[: match.start()].count("\n") + 1
                findings.append(
                    GraphQLWebhookFinding(
                        rule_id="GQL-003",
                        severity="HIGH",
                        cwe="CWE-862",
                        mitre_technique="T1078",
                        file_path=file_path,
                        line_number=line_no,
                        title="GraphQL Mutation type lacks authorization directives",
                        description="Mutation fields without explicit auth directives risk unauthorized state changes.",
                        snippet="type Mutation { ... }",
                        remediation="Protect mutations with schema directives (e.g., @auth/@hasRole) and resolver-level RBAC.",
                    )
                )
        return findings

    has_gql_limits = bool(_GQL_LIMIT_RE.search(source))
    has_webhook_verify = bool(_WEBHOOK_VERIFY_RE.search(source))
    gql_server_flagged = False
    webhook_flagged = False

    for idx, line in enumerate(lines, start=1):
        if _is_comment_line(line):
            continue
        snippet = line.strip()[:180]

        # GQL-001: Introspection / GraphiQL / Playground enabled
        if _GQL_INTROSPECTION_RE.search(line):
            findings.append(
                GraphQLWebhookFinding(
                    rule_id="GQL-001",
                    severity="HIGH",
                    cwe="CWE-200",
                    mitre_technique="T1592",
                    file_path=file_path,
                    line_number=idx,
                    title="GraphQL introspection or interactive IDE enabled",
                    description="Exposing schema introspection/GraphiQL in production leaks the entire API graph.",
                    snippet=snippet,
                    remediation="Disable introspection, GraphiQL, and Playground outside local development.",
                )
            )

        # GQL-002: GraphQL server without depth/complexity limits
        if not gql_server_flagged and not has_gql_limits and _GQL_SERVER_RE.search(line):
            gql_server_flagged = True
            findings.append(
                GraphQLWebhookFinding(
                    rule_id="GQL-002",
                    severity="HIGH",
                    cwe="CWE-400",
                    mitre_technique="T1499",
                    file_path=file_path,
                    line_number=idx,
                    title="GraphQL server configured without query depth/complexity limits",
                    description="Deeply nested or circular GraphQL queries can exhaust CPU and memory (DoS).",
                    snippet=snippet,
                    remediation="Enforce max query depth, complexity budgets, and batch size limits via validation rules.",
                )
            )

        # WHK-001: Webhook handler missing signature verification
        if not webhook_flagged and not has_webhook_verify and _WEBHOOK_ROUTE_RE.search(line):
            webhook_flagged = True
            findings.append(
                GraphQLWebhookFinding(
                    rule_id="WHK-001",
                    severity="CRITICAL",
                    cwe="CWE-345",
                    mitre_technique="T1190",
                    file_path=file_path,
                    line_number=idx,
                    title="Webhook handler missing HMAC/signature verification",
                    description="Unverified webhook endpoints allow attackers to forge events and trigger actions.",
                    snippet=snippet,
                    remediation="Verify HMAC-SHA256 webhook signatures using hmac.compare_digest() or crypto.timingSafeEqual().",
                )
            )

        # WHK-002: Timing-unsafe signature comparison
        if _TIMING_UNSAFE_SIG_RE.search(line):
            findings.append(
                GraphQLWebhookFinding(
                    rule_id="WHK-002",
                    severity="HIGH",
                    cwe="CWE-208",
                    mitre_technique="T1557",
                    file_path=file_path,
                    line_number=idx,
                    title="Timing-unsafe webhook/HMAC signature comparison",
                    description="Direct string equality (==/!=) on cryptographic signatures leaks timing side-channels.",
                    snippet=snippet,
                    remediation="Use constant-time comparison (hmac.compare_digest in Python or crypto.timingSafeEqual in Node).",
                )
            )

        # WHK-003: Insecure plaintext gRPC transport
        if _GRPC_INSECURE_RE.search(line):
            findings.append(
                GraphQLWebhookFinding(
                    rule_id="WHK-003",
                    severity="HIGH",
                    cwe="CWE-319",
                    mitre_technique="T1040",
                    file_path=file_path,
                    line_number=idx,
                    title="Insecure plaintext gRPC channel or server port",
                    description="gRPC traffic over insecure channels/ports is vulnerable to eavesdropping and MITM tampering.",
                    snippet=snippet,
                    remediation="Use grpc.secure_channel() and add_secure_port() with TLS/mTLS credentials.",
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


def audit_graphql_webhook_directory(
    target_path: str | Path,
    max_file_bytes: int = MAX_FILE_BYTES,
    extensions: Optional[Iterable[str]] = None,
) -> GraphQLWebhookAuditReport:
    """Recursively audit a file or directory for GraphQL, gRPC & webhook issues."""
    root = Path(target_path)
    report = GraphQLWebhookAuditReport(target=str(root))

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
        report.findings.extend(scan_graphql_webhook_source(content, file_path=rel))

    return report
