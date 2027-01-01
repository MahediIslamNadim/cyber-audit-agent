"""RT-78: OpenAPI, Swagger & gRPC Protobuf API Contract Security Auditor.

Deterministic static Red Team auditor for OpenAPI 3.x (`openapi*.yaml`/`.yml`/`.json`),
Swagger 2.0 (`swagger*.yaml`/`.yml`/`.json`), AsyncAPI specs, and gRPC Protocol Buffer
definitions (`*.proto`). Pure Python 3 stdlib (zero external dependencies). Detects:
- API-001: Cleartext `http://` server URL or Swagger `schemes: [http]`
- API-002: Explicitly disabled endpoint authentication (`security: []`)
- API-003: Sensitive credential/API key passed in URL query string (`in: query`)
- API-004: Deprecated/insecure OAuth2 `implicit` or `password` grant flow
- API-005: HTTP Basic Authentication scheme (`scheme: basic` / `type: basic`)
- API-006: Mass assignment risk via `additionalProperties: true`
- API-007: Hardcoded secret/token in OpenAPI `example` or `default` field
- API-008: Sensitive credential/PII field exposed in schema or `.proto` message
- API-009: Internal, debug, or actuator path exposed in API spec (`paths:`)
- API-010: Unrestricted wildcard media type (`*/*`) in request/upload contract
- API-011: Wildcard CORS (`Access-Control-Allow-Origin: *`) in spec headers
- API-012: High-risk gRPC command/eval RPC (`Exec`/`RunCommand`/`Eval`) or legacy `proto2`
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Tuple


SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 1,
}

SARIF_LEVELS: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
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
    "coverage",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:example|default|x-api-key|authorization|token|secret|password)\s*[:=]\s*["\']?(?:Bearer\s+)?)([A-Za-z0-9_\-\.]{12,})(["\']?)',
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = re.compile(
    r"^(?:your[_-]?.*|example[_-]?.*|placeholder.*|changeme.*|dummy.*|sample.*|test[_-]?.*|xxx+|\*+|<[^>]+>|\{[^}]+\}|replace[_-]?me.*)$",
    re.IGNORECASE,
)


@dataclass
class ApiContractRule:
    """Metadata for a single API Contract (OpenAPI / Swagger / gRPC) security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class ApiContractFinding:
    """A single deduplicated API Contract security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    file_path: str
    line_number: int
    evidence: str
    remediation: str
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file_path}|{self.line_number}|{self.evidence}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class ApiContractAuditReport:
    """Aggregated OpenAPI, Swagger & gRPC Protobuf security audit report."""

    target: str
    scanned_files: int
    findings: List[ApiContractFinding]
    risk_score: int
    grade: str
    summary_by_severity: Dict[str, int]
    summary_by_category: Dict[str, int]
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "scanned_files": self.scanned_files,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "summary_by_severity": self.summary_by_severity,
            "summary_by_category": self.summary_by_category,
            "generated_at": self.generated_at,
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# OpenAPI, Swagger & gRPC API Contract Security Audit Report (RT-78)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No API contract security findings detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "## Findings",
                "",
                "| Rule | Severity | CWE | File:Line | Title |",
                "|------|----------|-----|-----------|-------|",
            ]
        )
        for f in self.findings:
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | `{f.file_path}:{f.line_number}` | {f.title} |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rules_meta = []
        seen_rules: set[str] = set()
        for f in self.findings:
            if f.rule_id in seen_rules:
                continue
            seen_rules.add(f.rule_id)
            rule = RULES_BY_ID[f.rule_id]
            rules_meta.append(
                {
                    "id": rule.rule_id,
                    "name": rule.title,
                    "shortDescription": {"text": rule.title},
                    "fullDescription": {"text": rule.description},
                    "help": {"text": rule.remediation},
                    "properties": {
                        "cwe": rule.cwe,
                        "mitre_attack": rule.mitre_attack,
                        "category": rule.category,
                        "security-severity": str(SEVERITY_WEIGHTS.get(rule.severity, 5)),
                    },
                }
            )

        results = []
        for f in self.findings:
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVELS.get(f.severity, "warning"),
                    "message": {
                        "text": f"{f.title}: {f.evidence} (Remediation: {f.remediation})"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/api-contract-openapi-grpc-auditor",
                            "version": "1.0.0",
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: List[ApiContractRule] = [
    ApiContractRule(
        rule_id="API-001",
        title="Insecure Cleartext HTTP Server or Scheme in API Contract",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description=(
            "API specification declares a non-localhost `http://` server URL or Swagger 2.0 "
            "`schemes: [http]`, exposing API tokens and payloads to network interception."
        ),
        remediation=(
            "Enforce `https://` exclusively in `servers` / `schemes` and redirect or reject "
            "cleartext HTTP traffic at the API gateway."
        ),
    ),
    ApiContractRule(
        rule_id="API-002",
        title="Explicitly Unauthenticated API Operation (security: [])",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1190",
        category="Authentication & Access Control",
        description=(
            "API spec explicitly clears authentication requirements (`security: []`), "
            "bypassing global security schemes and exposing operations anonymously."
        ),
        remediation=(
            "Require an explicit `security` scheme (OAuth2, OIDC, JWT Bearer, or mTLS) on "
            "every non-public endpoint."
        ),
    ),
    ApiContractRule(
        rule_id="API-003",
        title="Sensitive Credential or API Key Passed in URL Query Parameter",
        severity="HIGH",
        cwe="CWE-598",
        mitre_attack="T1552.001",
        category="Secrets Exposure",
        description=(
            "API contract accepts an API key, access token, secret, or password via URL "
            "query parameters (`in: query`), leaking credentials into access logs and history."
        ),
        remediation=(
            "Pass authentication credentials exclusively in HTTP headers (`Authorization: Bearer`) "
            "or encrypted request bodies, never in query parameters."
        ),
    ),
    ApiContractRule(
        rule_id="API-004",
        title="Deprecated or Insecure OAuth2 Grant Flow (implicit / password)",
        severity="HIGH",
        cwe="CWE-287",
        mitre_attack="T1528",
        category="Authentication & OAuth2",
        description=(
            "OpenAPI/Swagger security scheme configures the deprecated OAuth2 `implicit` or "
            "`password` (ROPC) grant flow, increasing token leakage and credential-stuffing risk."
        ),
        remediation=(
            "Migrate to OAuth 2.0 Authorization Code Flow with PKCE (`authorizationCode`) or "
            "`clientCredentials` for machine-to-machine APIs."
        ),
    ),
    ApiContractRule(
        rule_id="API-005",
        title="HTTP Basic Authentication Scheme Declared",
        severity="MEDIUM",
        cwe="CWE-522",
        mitre_attack="T1110",
        category="Authentication & OAuth2",
        description=(
            "API contract relies on HTTP Basic Auth (`scheme: basic` / `type: basic`), "
            "sending static credentials on every request without short-lived token rotation."
        ),
        remediation=(
            "Replace HTTP Basic authentication with short-lived OAuth2/OIDC JWT Bearer tokens "
            "or mutual TLS (mTLS)."
        ),
    ),
    ApiContractRule(
        rule_id="API-006",
        title="Mass Assignment Risk via Unrestricted additionalProperties",
        severity="HIGH",
        cwe="CWE-915",
        mitre_attack="T1190",
        category="Schema & Input Validation",
        description=(
            "Schema explicitly sets `additionalProperties: true`, permitting arbitrary "
            "undeclared properties that can trigger mass-assignment vulnerabilities (OWASP API3)."
        ),
        remediation=(
            "Set `additionalProperties: false` on request schemas and strictly allowlist "
            "permitted fields with explicit types and length bounds."
        ),
    ),
    ApiContractRule(
        rule_id="API-007",
        title="Hardcoded Secret or Bearer Token in API Spec Example/Default",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Exposure",
        description=(
            "OpenAPI/Swagger spec embeds a realistic API key, JWT, or Bearer token inside "
            "`example` or `default` values, leaking live credentials in published docs."
        ),
        remediation=(
            "Replace real tokens with obvious synthetic placeholders (e.g., `<YOUR_API_TOKEN>`) "
            "and rotate any exposed credentials immediately."
        ),
    ),
    ApiContractRule(
        rule_id="API-008",
        title="Sensitive Credential or PII Field Exposed in Schema / Protobuf Message",
        severity="HIGH",
        cwe="CWE-200",
        mitre_attack="T1213",
        category="Excessive Data Exposure",
        description=(
            "API response schema or `.proto` message defines sensitive fields such as "
            "`password_hash`, `private_key`, `secret_key`, `ssn`, or `credit_card_number`."
        ),
        remediation=(
            "Remove secret/PII fields from external DTOs and `.proto` response messages, or "
            "mark write-only fields explicitly (`writeOnly: true`) and mask sensitive outputs."
        ),
    ),
    ApiContractRule(
        rule_id="API-009",
        title="Internal, Debug, or Admin Endpoint Exposed in Public API Spec",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1190",
        category="Attack Surface Management",
        description=(
            "API specification exposes sensitive operational paths (`/debug`, `/actuator`, "
            "`/internal/`, `/admin/exec`, `/phpinfo`) in the documented API surface."
        ),
        remediation=(
            "Remove internal/debug endpoints from public API specs and isolate them on a "
            "private management network with strict RBAC."
        ),
    ),
    ApiContractRule(
        rule_id="API-010",
        title="Unrestricted Wildcard Media Type (*/*) in API Contract",
        severity="MEDIUM",
        cwe="CWE-434",
        mitre_attack="T1190",
        category="Schema & Input Validation",
        description=(
            "Endpoint accepts wildcard media type `\"*/*\"`, bypassing strict Content-Type "
            "enforcement and increasing file-upload or parser-confusion risk."
        ),
        remediation=(
            "Restrict `content` / `consumes` to explicit media types (e.g., `application/json`) "
            "and enforce strict payload size and schema limits."
        ),
    ),
    ApiContractRule(
        rule_id="API-011",
        title="Wildcard CORS Header (Access-Control-Allow-Origin: *) in API Spec",
        severity="MEDIUM",
        cwe="CWE-942",
        mitre_attack="T1189",
        category="Cross-Origin Security",
        description=(
            "API spec documents wildcard CORS (`Access-Control-Allow-Origin: *`), allowing "
            "arbitrary origins to read API responses."
        ),
        remediation=(
            "Restrict `Access-Control-Allow-Origin` to an explicit allowlist of trusted "
            "HTTPS origins."
        ),
    ),
    ApiContractRule(
        rule_id="API-012",
        title="High-Risk gRPC Command/Eval RPC or Legacy proto2 Definition",
        severity="HIGH",
        cwe="CWE-78",
        mitre_attack="T1059",
        category="gRPC & Protobuf Hardening",
        description=(
            "Protobuf contract defines a dangerous remote execution RPC (`Exec`, `RunCommand`, "
            "`ExecuteShell`, `Eval`) or uses legacy `syntax = \"proto2\"`."
        ),
        remediation=(
            "Replace generic command/eval RPCs with narrowly scoped declarative operations "
            "and upgrade `.proto` definitions to `proto3` with explicit field validation."
        ),
    ),
]

RULES_BY_ID: Dict[str, ApiContractRule] = {r.rule_id: r for r in RULES}

# Spec detection heuristic
_RE_API_SPEC_HINT = re.compile(
    r"""(?:^\s*['"]?(?:openapi|swagger|asyncapi)['"]?\s*:|^\s*['"]?paths['"]?\s*:)""",
    re.MULTILINE,
)

# Compiled rule regexes
_RE_API_001_URL = re.compile(
    r"""^\s*(?:-\s*)?['"]?url['"]?\s*:\s*['"]?http://(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0)\b)[^\s'"]+""",
    re.IGNORECASE,
)
_RE_API_001_SCHEME = re.compile(
    r"""(?:['"]?schemes['"]?\s*:\s*\[[^\]]*['"]?http['"]?[^\]]*\]|^\s*-\s*['"]?http['"]?\s*$)""",
    re.IGNORECASE,
)
_RE_API_002_NO_AUTH = re.compile(
    r"""^\s*['"]?security['"]?\s*:\s*\[\s*\]""",
    re.IGNORECASE,
)
_RE_API_003_IN_QUERY = re.compile(
    r"""^\s*['"]?in['"]?\s*:\s*['"]?query['"]?\s*,?\s*$""",
    re.IGNORECASE,
)
_RE_API_003_SENSITIVE_NAME = re.compile(
    r"""['"]?name['"]?\s*:\s*['"]?(?:api[_-]?key|access[_-]?token|auth[_-]?token|token|secret|password|passwd|jwt|session[_-]?id)['"]?""",
    re.IGNORECASE,
)
_RE_API_004_OAUTH = re.compile(
    r"""^\s*(?:['"]?(?:implicit|password)['"]?\s*:\s*\{?|['"]?flow['"]?\s*:\s*['"]?(?:implicit|password)['"]?)""",
    re.IGNORECASE,
)
_RE_API_005_BASIC = re.compile(
    r"""^\s*(?:['"]?scheme['"]?\s*:\s*['"]?basic['"]?|['"]?type['"]?\s*:\s*['"]?basic['"]?)\s*,?\s*$""",
    re.IGNORECASE,
)
_RE_API_006_ADDL_PROPS = re.compile(
    r"""^\s*['"]?additionalProperties['"]?\s*:\s*true\b""",
    re.IGNORECASE,
)
_RE_API_007_BEARER_OR_KEY = re.compile(
    r"""(?:['"]?(?:example|default)['"]?\s*:\s*['"](?:Bearer\s+[A-Za-z0-9._\-]{16,}|(?:sk_live|pk_live|ghp|api_live|tok_live)_[A-Za-z0-9_\-]{12,})['"])""",
    re.IGNORECASE,
)
_RE_API_008_SENSITIVE_FIELD = re.compile(
    r"""^\s*(?:['"]?(?:password_hash|hashed_password|private_key|secret_key|credit_card_number|ssn|social_security_number)['"]?\s*:|(?:string|bytes)\s+(?:password_hash|private_key|secret_key|credit_card_number|ssn)\s*=\s*\d+)""",
    re.IGNORECASE,
)
_RE_API_009_INTERNAL_PATH = re.compile(
    r"""^\s*['"]?/(?:debug|actuator|internal|phpinfo|admin/exec|admin/shell)(?:/[^\s:'"]*)?['"]?\s*:""",
    re.IGNORECASE,
)
_RE_API_010_WILDCARD_MEDIA = re.compile(
    r"""^\s*['"]?\*/\*['"]?\s*:""",
    re.IGNORECASE,
)
_RE_API_011_CORS_HEADER = re.compile(
    r"""['"]?Access-Control-Allow-Origin['"]?\s*:""",
    re.IGNORECASE,
)
_RE_API_011_STAR_VAL = re.compile(
    r"""['"]?(?:example|default|const)['"]?\s*:\s*['"]\*['"]""",
    re.IGNORECASE,
)
_RE_API_012_PROTO_RPC = re.compile(
    r"""^\s*rpc\s+(?:Exec|Execute|RunCommand|ExecuteShell|Eval|RunScript|ShellExec)\b""",
    re.IGNORECASE,
)
_RE_API_012_PROTO2 = re.compile(
    r"""^\s*syntax\s*=\s*['"]proto2['"]\s*;""",
    re.IGNORECASE,
)


def _redact_evidence(snippet: str) -> str:
    """Redact credential-like tokens before embedding evidence in reports."""

    def _mask(match: re.Match[str]) -> str:
        return f"{match.group(1)}[REDACTED]{match.group(3) or ''}"

    redacted = SECRET_REDACT_REGEX.sub(_mask, snippet.strip())
    if len(redacted) > 220:
        return redacted[:217] + "..."
    return redacted


def _compute_risk_and_grade(findings: List[ApiContractFinding]) -> Tuple[int, str]:
    raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in findings)
    score = min(100, raw_score)
    if score == 0:
        grade = "A"
    elif score <= 15:
        grade = "B"
    elif score <= 35:
        grade = "C"
    elif score <= 60:
        grade = "D"
    else:
        grade = "F"
    return score, grade


class ApiContractOpenApiGrpcAuditor:
    """Static Red Team auditor for OpenAPI, Swagger, AsyncAPI, and gRPC `.proto` files."""

    def is_candidate_file(self, path: Path) -> bool:
        suffix = path.suffix.lower()
        return suffix in {".yaml", ".yml", ".json", ".proto"}

    def audit_content(
        self, content: str, file_path: str
    ) -> List[ApiContractFinding]:
        p = Path(file_path)
        suffix = p.suffix.lower()
        is_proto = suffix == ".proto"
        is_spec = suffix in {".yaml", ".yml", ".json"}

        if not (is_proto or is_spec):
            return []

        if is_spec and not _RE_API_SPEC_HINT.search(content):
            return []

        findings: List[ApiContractFinding] = []
        lines = content.splitlines()

        def add_finding(rule_id: str, line_no: int, line_text: str) -> None:
            rule = RULES_BY_ID[rule_id]
            findings.append(
                ApiContractFinding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    cwe=rule.cwe,
                    mitre_attack=rule.mitre_attack,
                    category=rule.category,
                    file_path=file_path,
                    line_number=line_no,
                    evidence=_redact_evidence(line_text),
                    remediation=rule.remediation,
                )
            )

        in_block_comment = False
        in_schemes_block = False
        in_flows_block = False

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue

            if is_proto:
                if in_block_comment:
                    if "*/" in stripped:
                        in_block_comment = False
                    continue
                if stripped.startswith("//"):
                    continue
                if stripped.startswith("/*"):
                    if "*/" not in stripped:
                        in_block_comment = True
                    continue

                if _RE_API_008_SENSITIVE_FIELD.search(raw_line):
                    add_finding("API-008", idx, raw_line)

                if _RE_API_012_PROTO_RPC.search(raw_line) or _RE_API_012_PROTO2.search(
                    raw_line
                ):
                    add_finding("API-012", idx, raw_line)
                continue

            # YAML/JSON comment skipping
            if stripped.startswith("#"):
                continue

            lower = stripped.lower()
            if re.match(r"^['\"]?schemes['\"]?\s*:", lower):
                in_schemes_block = True
            elif not stripped.startswith("-") and ":" in stripped:
                in_schemes_block = False

            if re.match(r"^['\"]?flows['\"]?\s*:", lower):
                in_flows_block = True
            elif re.match(r"^['\"]?(?:paths|servers|components|info)['\"]?\s*:", lower):
                in_flows_block = False

            # API-001: Cleartext http:// server or Swagger schemes: [http]
            if _RE_API_001_URL.search(raw_line):
                add_finding("API-001", idx, raw_line)
            elif (in_schemes_block or "schemes" in lower) and _RE_API_001_SCHEME.search(
                raw_line
            ):
                add_finding("API-001", idx, raw_line)

            # API-002: Explicitly disabled authentication (security: [])
            if _RE_API_002_NO_AUTH.search(raw_line):
                add_finding("API-002", idx, raw_line)

            # API-003: Sensitive credential passed in URL query string
            if _RE_API_003_IN_QUERY.search(raw_line):
                win_start = max(0, idx - 5)
                win_end = min(len(lines), idx + 4)
                window = "\n".join(lines[win_start:win_end])
                if _RE_API_003_SENSITIVE_NAME.search(window):
                    add_finding("API-003", idx, raw_line)

            # API-004: Deprecated OAuth2 implicit / password flow
            if (in_flows_block or "flow" in lower) and _RE_API_004_OAUTH.search(
                raw_line
            ):
                add_finding("API-004", idx, raw_line)

            # API-005: HTTP Basic Auth
            if _RE_API_005_BASIC.search(raw_line):
                add_finding("API-005", idx, raw_line)

            # API-006: Mass assignment via additionalProperties: true
            if _RE_API_006_ADDL_PROPS.search(raw_line):
                add_finding("API-006", idx, raw_line)

            # API-007: Hardcoded secret/token in example/default
            if _RE_API_007_BEARER_OR_KEY.search(raw_line):
                if not PLACEHOLDER_VALUES.search(raw_line):
                    add_finding("API-007", idx, raw_line)

            # API-008: Sensitive credential/PII field exposed in schema
            if _RE_API_008_SENSITIVE_FIELD.search(raw_line):
                add_finding("API-008", idx, raw_line)

            # API-009: Internal/debug/actuator path exposed
            if _RE_API_009_INTERNAL_PATH.search(raw_line):
                add_finding("API-009", idx, raw_line)

            # API-010: Unrestricted wildcard media type (*/*)
            if _RE_API_010_WILDCARD_MEDIA.search(raw_line):
                add_finding("API-010", idx, raw_line)

            # API-011: Wildcard CORS header in spec
            if _RE_API_011_CORS_HEADER.search(raw_line):
                win_end = min(len(lines), idx + 6)
                window = "\n".join(lines[idx - 1 : win_end])
                if _RE_API_011_STAR_VAL.search(window):
                    add_finding("API-011", idx, raw_line)

        return findings

    def audit_file(
        self, path: Path, base_dir: Path | None = None
    ) -> List[ApiContractFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> ApiContractAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[ApiContractFinding] = []
        seen_fingerprints: set[str] = set()
        scanned_files = 0

        if root.is_file():
            scanned_files = 1
            for finding in self.audit_file(root, root.parent):
                if finding.fingerprint not in seen_fingerprints:
                    seen_fingerprints.add(finding.fingerprint)
                    all_findings.append(finding)
        else:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if not self.is_candidate_file(fpath):
                        continue
                    scanned_files += 1
                    for finding in self.audit_file(fpath, root):
                        if finding.fingerprint not in seen_fingerprints:
                            seen_fingerprints.add(finding.fingerprint)
                            all_findings.append(finding)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        all_findings.sort(
            key=lambda f: (
                severity_order.get(f.severity, 5),
                f.rule_id,
                f.file_path,
                f.line_number,
            )
        )

        risk_score, grade = _compute_risk_and_grade(all_findings)
        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in all_findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return ApiContractAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_api_contracts(target_path: str | Path) -> ApiContractAuditReport:
    """Convenience entrypoint for auditing OpenAPI, Swagger, and gRPC `.proto` contracts."""
    return ApiContractOpenApiGrpcAuditor().audit_directory(target_path)
