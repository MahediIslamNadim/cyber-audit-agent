"""RT-91: WebAssembly (WASM), WASI Sandbox & Edge Worker Runtime Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for WebAssembly runtimes (Wasmtime,
Wasmer, Extism, V8 Isolates), WASI capability policies, and Edge Worker platforms
(Cloudflare Workers, Deno Deploy, Fastly Compute).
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
        ".rs",
        ".go",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".html",
        ".htm",
        ".yaml",
        ".yml",
        ".json",
        ".jsonc",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".sh",
        ".wat",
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
        ".wrangler",
    }
)

_SECRET_REDACT_RE = re.compile(
    r"(?i)(\b(?:api_?key|secret_?key|auth_?token|signing_?secret|"
    r"cloudflare_?api_?token|fastly_?api_?key|deno_?deploy_?token|"
    r"database_?url|jwt_?secret|private_?key|webhook_?secret)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)
_URL_CRED_REDACT_RE = re.compile(
    r"((?:https?|postgres(?:ql)?|mysql|redis)://[^:/@\s]+:)([^@\s'\"]+)(@)"
)


@dataclass(frozen=True)
class WasmEdgeRule:
    """Declarative rule definition for WASM, WASI & Edge Worker security auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    description: str
    remediation: str
    patterns: tuple[re.Pattern[str], ...]
    safe_patterns: tuple[re.Pattern[str], ...] = ()


@dataclass
class WasmEdgeFinding:
    """Single deduplicated security finding emitted by WasmEdgeRuntimeAuditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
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

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class WasmEdgeAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[WasmEdgeFinding] = field(default_factory=list)
    risk_score: int = 0
    risk_grade: str = "A"
    summary_by_severity: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "risk_score": self.risk_score,
            "risk_grade": self.risk_grade,
            "summary_by_severity": dict(self.summary_by_severity),
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_markdown(self) -> str:
        lines: list[str] = [
            "# WebAssembly (WASM), WASI Sandbox & Edge Worker Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No WASM, WASI, or Edge Worker security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Title |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | {f.mitre} | {loc} | {f.title} |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> dict[str, Any]:
        """Export findings in SARIF 2.1.0 format for CI/CD code scanning."""
        severity_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        rules_meta: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for f in self.findings:
            if f.rule_id not in rules_meta:
                rules_meta[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "cwe": f.cwe,
                        "mitre": f.mitre,
                        "severity": f.severity,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": severity_map.get(f.severity, "warning"),
                    "message": {
                        "text": f"{f.title} ({f.cwe}, {f.mitre}): {f.evidence}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "fingerprints": {"primaryLocationLineHash": f.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/WasmEdgeRuntimeAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


DEFAULT_RULES: tuple[WasmEdgeRule, ...] = (
    WasmEdgeRule(
        rule_id="WASM-001",
        title="Overly Permissive Deno / WASI Runtime Capabilities",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre="T1068",
        description=(
            "Runtime execution grants unrestricted host capabilities such as Deno "
            "--allow-all / -A, unrestricted --allow-ffi / --allow-run, or WASI root "
            "filesystem/network inheritance, neutralizing the WASM sandbox boundary."
        ),
        remediation=(
            "Apply least-privilege WASI and Deno permissions (--allow-net=<host>, "
            "--allow-read=<dir>); never pass -A, --allow-all, or root preopen dirs."
        ),
        patterns=(
            _compile(r"\bdeno\s+(?:run|serve|task|test)\b[^\n]*(?:--allow-all|\s-A(?:\s|$))"),
            _compile(r"--allow-(?:ffi|run)\b(?!=)"),
            _compile(r"\b(?:wasmtime|wasmer)\b[^\n]*--dir\s*=?\s*/(?:\s|$|\"|')"),
            _compile(r"\bpreopen_dir\s*\(\s*['\"]/(?:['\"]|\s*,)"),
            _compile(r"\ballow_all\s*[:=]\s*true\b"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-002",
        title="Missing WASM Fuel / Epoch Interruption / Memory Ceiling (Execution DoS)",
        severity="HIGH",
        cwe="CWE-400",
        mitre="T1499",
        description=(
            "WASM host runtime disables fuel metering, epoch interruption, or linear "
            "memory limits, allowing untrusted guest modules to trigger infinite loops "
            "or OOM crashes on the host process."
        ),
        remediation=(
            "Enable consume_fuel(true) or epoch_interruption(true) and enforce strict "
            "max_memory_pages and CPU execution budgets for every guest instance."
        ),
        patterns=(
            _compile(r"\bconsume_fuel\s*\(\s*false\s*\)"),
            _compile(r"\bepoch_interruption\s*\(\s*false\s*\)"),
            _compile(r"\b(?:max_memory_pages|memory_limit_mb|wasm_max_memory)\s*[:=]\s*(?:0|none|null|unlimited)\b"),
            _compile(r"\bfuel_limit\s*[:=]\s*(?:0|none|false|unlimited)\b"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-003",
        title="Permissive CSP Combining wasm-unsafe-eval with unsafe-eval or Wildcard Script-Src",
        severity="HIGH",
        cwe="CWE-693",
        mitre="T1059.007",
        description=(
            "Content-Security-Policy combines 'wasm-unsafe-eval' with broad 'unsafe-eval' "
            "or wildcard script-src directives, enabling XSS-to-WASM code execution."
        ),
        remediation=(
            "Remove 'unsafe-eval' and wildcards from script-src; restrict WASM loading "
            "to 'self' or nonce/hash-pinned origins alongside 'wasm-unsafe-eval'."
        ),
        patterns=(
            _compile(r"content-security-policy[^\n]*wasm-unsafe-eval[^\n]*(?:unsafe-eval|\s\*\s|https:)"),
            _compile(r"content-security-policy[^\n]*(?:unsafe-eval|script-src\s+\*)[^\n]*wasm-unsafe-eval"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-004",
        title="Hardcoded Secret in Edge Worker or WASM Runtime Configuration",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext API token, signing secret, or database credential is embedded in "
            "wrangler.toml, fastly.toml, deno.json, or edge worker source files instead "
            "of encrypted secret bindings."
        ),
        remediation=(
            "Store secrets in platform secret managers (wrangler secret put, Deno Deploy "
            "env secrets, Fastly Secret Store) and rotate any committed credentials."
        ),
        patterns=(
            _compile(
                r"\b(?:CLOUDFLARE_API_TOKEN|FASTLY_API_KEY|DENO_DEPLOY_TOKEN|"
                r"SIGNING_SECRET|WEBHOOK_SECRET|JWT_SECRET|API_KEY|AUTH_TOKEN)\s*[:=]\s*"
                r"['\"][A-Za-z0-9_\-./+=]{12,}['\"]"
            ),
            _compile(r"\b(?:postgres(?:ql)?|mysql|redis)://[^:\s'\"]+:[^@\s'\"]{6,}@"),
        ),
        safe_patterns=(
            _compile(r"(?:process\.env|Deno\.env\.get|env\.|secrets\.|REPLACE_ME|changeme|example|<[^>]+>)"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-005",
        title="Unvalidated Edge Worker Proxy / SSRF via Dynamic fetch() Forwarding",
        severity="HIGH",
        cwe="CWE-918",
        mitre="T1090",
        description=(
            "Edge worker passes user-controlled query parameters or headers directly "
            "into fetch(), enabling SSRF against internal upstreams, metadata services, "
            "or private service bindings."
        ),
        remediation=(
            "Validate target hostnames against an explicit allowlist, block private/link-local "
            "IP ranges, and avoid forwarding untrusted URLs directly to fetch()."
        ),
        patterns=(
            _compile(r"\bfetch\s*\(\s*(?:url\.searchParams\.get|params\.get|req\.headers\.get|request\.headers\.get)\s*\("),
            _compile(r"\bfetch\s*\(\s*new\s+URL\s*\(\s*(?:url\.searchParams\.get|params\.get|req\.query)"),
            _compile(r"\bfetch\s*\(\s*(?:targetUrl|proxyUrl|backendUrl)\s*(?:,|\))\s*//\s*unvalidated"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-006",
        title="Unverified Remote WASM Module Loading or Cleartext HTTP Fetch",
        severity="CRITICAL",
        cwe="CWE-829",
        mitre="T1195.002",
        description=(
            "WASM bytecode is fetched over cleartext HTTP or loaded from a remote source "
            "with signature/hash verification disabled, exposing the runtime to supply-chain "
            "or MITM bytecode tampering."
        ),
        remediation=(
            "Serve WASM artifacts over HTTPS only, verify SHA-256 / cryptographic signatures "
            "before instantiation, and keep verify_signature / integrity checks enabled."
        ),
        patterns=(
            _compile(r"\bWebAssembly\.(?:instantiateStreaming|compileStreaming)\s*\(\s*fetch\s*\(\s*['\"]http://"),
            _compile(r"\b(?:verify_wasm_signature|wasm_verify_hash|verify_signature|sri_check)\s*[:=]\s*false\b"),
            _compile(r"\bskip_wasm_hash_check\s*[:=]\s*true\b"),
            _compile(r"\b(?:wasm_url|plugin_url)\s*[:=]\s*['\"]http://[^\s'\"]+\.wasm"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-007",
        title="Host Environment Variable or Sensitive Filesystem Leakage into WASI Guest",
        severity="HIGH",
        cwe="CWE-200",
        mitre="T1552",
        description=(
            "WASI guest instance inherits all host environment variables or mounts "
            "sensitive host directories (/etc, /root, /proc, /var/run), leaking host "
            "secrets and credentials to untrusted plugins."
        ),
        remediation=(
            "Explicitly pass only non-sensitive guest environment keys via .env(k, v) "
            "and restrict preopened directories to an isolated scratch sandbox."
        ),
        patterns=(
            _compile(r"\.inherit_env\s*\(\s*\)"),
            _compile(r"\b(?:host_env_passthrough|inherit_host_env)\s*[:=]\s*true\b"),
            _compile(r"\bpreopen_dir\s*\(\s*['\"]/(?:etc|root|proc|var/run|home)['\"]"),
            _compile(r"\b--dir\s*=?\s*/(?:etc|root|proc|var/run)\b"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-008",
        title="Unsafe Cross-Origin Isolation / SharedArrayBuffer Policy (COOP/COEP)",
        severity="HIGH",
        cwe="CWE-203",
        mitre="T1005",
        description=(
            "Cross-Origin-Opener-Policy or Cross-Origin-Embedder-Policy is weakened to "
            "'unsafe-none' in a WASM/edge context, undermining Spectre side-channel "
            "isolation when SharedArrayBuffer or multi-threaded WASM is used."
        ),
        remediation=(
            "Set Cross-Origin-Opener-Policy: same-origin and Cross-Origin-Embedder-Policy: "
            "require-corp (or credentialless) for origins serving WASM SharedArrayBuffer workloads."
        ),
        patterns=(
            _compile(r"cross-origin-opener-policy['\"]?\s*[:=]\s*['\"]?unsafe-none"),
            _compile(r"cross-origin-embedder-policy['\"]?\s*[:=]\s*['\"]?unsafe-none"),
            _compile(r"\bshared_array_buffer_isolation\s*[:=]\s*false\b"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-009",
        title="Unsafe Host Function / FFI Bridge Exposing Shell or Dynamic Library Execution",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre="T1055",
        description=(
            "A WASM/Extism/Deno host bridge exposes shell execution, subprocess spawning, "
            "or raw native FFI (Deno.dlopen / ctypes / child_process) directly to guest "
            "modules, allowing full sandbox escape."
        ),
        remediation=(
            "Never expose shell, process execution, or raw dlopen FFI to WASM guests; "
            "expose narrow, strictly typed capability-based host functions instead."
        ),
        patterns=(
            _compile(r"\bDeno\.dlopen\s*\("),
            _compile(r"\b(?:host_fn|export_host_function|wasm_host_call)\b[^\n]*(?:execSync|spawnSync|child_process|os\.system|subprocess\.Popen)"),
            _compile(r"\ballow_host_shell_exec\s*[:=]\s*true\b"),
            _compile(r"\bextism_host_exec\s*[:=]\s*true\b"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-010",
        title="Exposed Edge Worker Debug Route or Public workers.dev Staging Endpoint",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "Edge worker leaves workers_dev = true, debug_mode = true, or unauthenticated "
            "internal inspection routes (/_debug, /__inspect) enabled, bypassing WAF/Access "
            "controls on custom production domains."
        ),
        remediation=(
            "Set workers_dev = false for production deployments, disable debug/inspect "
            "endpoints, and enforce authentication on all administrative edge routes."
        ),
        patterns=(
            _compile(r"\bworkers_dev\s*=\s*true\b"),
            _compile(r"\b(?:edge_debug_mode|worker_debug_routes|auth_disabled)\s*[:=]\s*true\b"),
            _compile(r"['\"]/(?:_debug|__inspect|__wasm_dump)['\"]"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-011",
        title="Cleartext HTTP Upstream Backend or TLS Verification Disabled at Edge",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Edge worker or Fastly/Cloudflare backend configuration disables TLS certificate "
            "verification or connects to upstream origins over cleartext HTTP, allowing "
            "origin-to-edge interception."
        ),
        remediation=(
            "Enforce HTTPS with ssl_check_cert = true / verify_tls = true for all edge "
            "origin backends and pin origin certificates where supported."
        ),
        patterns=(
            _compile(r"\b(?:ssl_check_cert|verify_origin_tls|verify_tls)\s*[:=]\s*false\b"),
            _compile(r"\brejectUnauthorized\s*:\s*false\b"),
            _compile(r"\b(?:origin_url|upstream_backend|backend_url)\s*[:=]\s*['\"]http://(?!localhost|127\.0\.0\.1)"),
        ),
    ),
    WasmEdgeRule(
        rule_id="WASM-012",
        title="Disabled Edge Worker Telemetry, Tail Logging, or WASI Audit Tracing",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Observability, logpush, or WASI host-call audit tracing is explicitly disabled, "
            "leaving edge exploitation, SSRF, or sandbox escape attempts invisible to defenders."
        ),
        remediation=(
            "Enable edge observability/logpush and WASI syscall/host-call audit logging "
            "with centralized tamper-evident log shipping."
        ),
        patterns=(
            _compile(r"\b(?:logpush|wasi_audit_log|edge_observability|wasm_tracing_enabled)\s*[:=]\s*false\b"),
            _compile(r"\bobservability\s*=\s*\{\s*enabled\s*=\s*false\s*\}"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive secrets or embedded URL credentials in evidence snippets."""
    redacted = _SECRET_REDACT_RE.sub(r"\1[REDACTED]", line.strip())
    redacted = _URL_CRED_REDACT_RE.sub(r"\1[REDACTED]\3", redacted)
    if len(redacted) > 220:
        return redacted[:217] + "..."
    return redacted


def _score_to_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 20:
        return "B"
    if score <= 45:
        return "C"
    if score <= 75:
        return "D"
    return "F"


class WasmEdgeRuntimeAuditor:
    """Static Red Team auditor for WebAssembly, WASI & Edge Worker runtimes."""

    def __init__(
        self,
        rules: Iterable[WasmEdgeRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[WasmEdgeRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        lower_name = path.name.lower()
        return lower_name in {
            "wrangler.toml",
            "fastly.toml",
            "deno.json",
            "deno.jsonc",
            "spin.toml",
            "wasmcloud.toml",
        }

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[WasmEdgeFinding]:
        """Audit a single source or configuration file and return deduplicated findings."""
        path = Path(file_path)
        if not path.is_file():
            return []
        try:
            if path.stat().st_size > self.max_file_bytes:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        display_path = str(path.relative_to(base_dir)) if base_dir else str(path)
        findings: list[WasmEdgeFinding] = []
        seen: set[str] = set()

        for line_number, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            for rule in self.rules:
                if rule.safe_patterns and any(sp.search(line) for sp in rule.safe_patterns):
                    continue
                if any(pat.search(line) for pat in rule.patterns):
                    evidence = _redact_evidence(line)
                    finding = WasmEdgeFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre=rule.mitre,
                        file_path=display_path,
                        line_number=line_number,
                        evidence=evidence,
                        description=rule.description,
                        remediation=rule.remediation,
                    )
                    if finding.fingerprint not in seen:
                        seen.add(finding.fingerprint)
                        findings.append(finding)

        return findings

    def audit_directory(self, target_dir: str | Path) -> WasmEdgeAuditReport:
        """Recursively audit a directory and produce a scored WasmEdgeAuditReport."""
        root = Path(target_dir)
        all_findings: list[WasmEdgeFinding] = []
        seen_fingerprints: set[str] = set()
        files_scanned = 0

        if root.is_file():
            files_scanned = 1
            for f in self.audit_file(root):
                if f.fingerprint not in seen_fingerprints:
                    seen_fingerprints.add(f.fingerprint)
                    all_findings.append(f)
        elif root.is_dir():
            for current_root, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
                for filename in sorted(filenames):
                    candidate = Path(current_root) / filename
                    if not self._is_supported_file(candidate):
                        continue
                    files_scanned += 1
                    for f in self.audit_file(candidate, base_dir=root):
                        if f.fingerprint not in seen_fingerprints:
                            seen_fingerprints.add(f.fingerprint)
                            all_findings.append(f)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        all_findings.sort(
            key=lambda f: (
                severity_order.get(f.severity, 99),
                f.file_path,
                f.line_number,
                f.rule_id,
            )
        )

        summary: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        raw_score = 0
        for f in all_findings:
            summary[f.severity] = summary.get(f.severity, 0) + 1
            raw_score += SEVERITY_WEIGHTS.get(f.severity, 5)

        risk_score = min(100, raw_score)
        return WasmEdgeAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
