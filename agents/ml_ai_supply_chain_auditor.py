"""RT-64: ML/AI Model Artifact, Unsafe Deserialization & Agent Tool Security Auditor.

Deterministic static Red Team auditor aligned with MITRE ATLAS & OWASP ML/LLM
Top 10 for PyTorch, HuggingFace Transformers, Keras/TensorFlow, LangChain,
MCP tool configs, Jupyter, MLflow, Ray, Gradio, and Ollama deployments.
Detects unsafe pickle/torch.load deserialization, trust_remote_code=True RCE,
unsandboxed agent code execution, publicly exposed ML UIs/daemons, hardcoded
AI platform tokens, system-prompt injection sinks, unpinned model revisions,
disabled hub TLS verification, wildcard MCP auto-approval, unbounded agent
loops, and unsafe Keras safe_mode=False loading.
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
    ".tox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:OPENAI_API_KEY|GEMINI_API_KEY|ANTHROPIC_API_KEY|HUGGINGFACE_TOKEN|HF_TOKEN|WANDB_API_KEY)\s*[:=]\s*["\']?)([^\s"\';,#]{4,})(["\']?)'
    r'|(hf_[0-9A-Za-z]{16,}|sk-proj-[0-9A-Za-z\-_]{16,}|sk-ant-[0-9A-Za-z\-_]{16,})',
    re.IGNORECASE,
)


@dataclass
class MLSecRule:
    """Metadata for a single ML/AI supply-chain & agent tool security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_atlas: str
    category: str
    description: str
    remediation: str


@dataclass
class MLSecFinding:
    """A single deduplicated ML/AI security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_atlas: str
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
class MLSecAuditReport:
    """Aggregated ML/AI model artifact & agent tool security audit report."""

    target: str
    scanned_files: int
    findings: List[MLSecFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    summary_by_severity: Dict[str, int] = field(default_factory=dict)
    summary_by_category: Dict[str, int] = field(default_factory=dict)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "scanned_files": self.scanned_files,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "summary_by_severity": dict(self.summary_by_severity),
            "summary_by_category": dict(self.summary_by_category),
            "generated_at": self.generated_at,
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines: List[str] = [
            "# ML/AI Model Artifact & Agent Tool Security Audit Report (RT-64)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No ML/AI model artifact or agent tool security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "## Findings",
                "",
                "| Rule | Severity | CWE | MITRE ATLAS | Location | Evidence |",
                "|------|----------|-----|-------------|----------|----------|",
            ]
        )
        for f in self.findings:
            ev = f.evidence.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | {f.mitre_atlas} | "
                f"`{f.file_path}:{f.line_number}` | `{ev}` |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rule_map: Dict[str, MLSecRule] = {r.rule_id: r for r in MLSEC_RULES}
        sarif_rules = []
        seen_rules = set()
        for f in self.findings:
            if f.rule_id in seen_rules:
                continue
            seen_rules.add(f.rule_id)
            meta = rule_map.get(f.rule_id)
            sarif_rules.append(
                {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {
                        "text": meta.description if meta else f.title
                    },
                    "help": {"text": f.remediation},
                    "properties": {
                        "security-severity": _sarif_score(f.severity),
                        "tags": [f.cwe, f.mitre_atlas, f.category],
                    },
                }
            )

        results = [
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVELS.get(f.severity, "warning"),
                "message": {"text": f"{f.title}: {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line_number)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            }
            for f in self.findings
        ]

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent-mlsec-auditor",
                            "version": "1.0.0",
                            "rules": sarif_rules,
                        }
                    },
                    "results": results,
                }
            ],
        }


def _sarif_score(severity: str) -> str:
    return {
        "CRITICAL": "9.5",
        "HIGH": "8.0",
        "MEDIUM": "5.5",
        "LOW": "3.0",
        "INFO": "1.0",
    }.get(severity, "5.0")


MLSEC_RULES: Tuple[MLSecRule, ...] = (
    MLSecRule(
        rule_id="MLSEC-001",
        title="Unsafe Pickle / PyTorch / NumPy Model Deserialization (RCE)",
        severity="CRITICAL",
        cwe="CWE-502",
        mitre_atlas="AML.T0010",
        category="Model Deserialization",
        description=(
            "Loading ML artifacts via torch.load(..., weights_only=False), "
            "pickle.load, joblib.load, or np.load(..., allow_pickle=True) executes "
            "arbitrary Python bytecode embedded in poisoned model checkpoints."
        ),
        remediation=(
            "Use safetensors format or torch.load(..., weights_only=True) and "
            "avoid pickle/joblib for untrusted model weights."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-002",
        title="Arbitrary Code Execution via trust_remote_code=True",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_atlas="AML.T0010",
        category="Model Supply Chain",
        description=(
            "Setting trust_remote_code=True in HuggingFace from_pretrained() or "
            "load_dataset() downloads and executes remote Python modules from the "
            "model repository."
        ),
        remediation=(
            "Set trust_remote_code=False and use native Transformers architectures "
            "or vendor and pin audited modeling code locally."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-003",
        title="Unsandboxed AI Agent Code or Deserialization Execution",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_atlas="AML.T0051",
        category="Agent Execution",
        description=(
            "Enabling allow_dangerous_code=True, allow_dangerous_deserialization=True, "
            "PythonREPLTool, ShellTool, or calling exec()/eval() on LLM output "
            "turns prompt injection directly into host RCE."
        ),
        remediation=(
            "Isolate agent code execution inside an ephemeral microVM/sandbox "
            "with no host credentials and disable dangerous deserialization flags."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-004",
        title="Publicly Exposed ML Serving / Experimentation Interface",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_atlas="AML.T0049",
        category="ML Infrastructure Exposure",
        description=(
            "Exposing Gradio (share=True / 0.0.0.0), unauthenticated Jupyter "
            "(token=''), MLflow, Ray dashboard, or Ollama on 0.0.0.0 allows "
            "unauthenticated model theft and remote code execution."
        ),
        remediation=(
            "Bind ML dashboards/daemons strictly to 127.0.0.1 behind an "
            "authenticated reverse proxy, disable Gradio public share tunnels, "
            "and enforce Jupyter/MLflow authentication."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-005",
        title="Hardcoded AI/ML Platform API Key or Hub Token",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_atlas="AML.T0024",
        category="Secrets Management",
        description=(
            "Hardcoding HuggingFace (hf_*), OpenAI, Anthropic, Gemini, or W&B "
            "API tokens in source or config files risks quota abuse and private "
            "model exfiltration."
        ),
        remediation=(
            "Revoke exposed keys immediately and inject AI provider credentials "
            "via environment variables or a secret manager."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-006",
        title="Untrusted User Input Interpolated into System Prompt",
        severity="HIGH",
        cwe="CWE-74",
        mitre_atlas="AML.T0051",
        category="Prompt Injection",
        description=(
            "Interpolating raw user/request input directly into system_prompt or "
            "system instructions collapses the privilege boundary between system "
            "policy and untrusted user data."
        ),
        remediation=(
            "Keep system prompts static and pass untrusted user/document content "
            "strictly in delimited user/data roles."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-007",
        title="Unpinned Model Revision or Mutable :latest Tag",
        severity="HIGH",
        cwe="CWE-829",
        mitre_atlas="AML.T0010",
        category="Model Supply Chain",
        description=(
            "Loading remote models with from_pretrained() without a pinned commit "
            "SHA (revision=...) or using mutable :latest tags exposes deployments "
            "to silent upstream model poisoning."
        ),
        remediation=(
            "Pin remote HuggingFace models to an immutable 40-char commit SHA via "
            "revision=... and verify artifact SHA-256 digests."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-008",
        title="Disabled TLS Verification in ML Hub or Inference Client",
        severity="HIGH",
        cwe="CWE-295",
        mitre_atlas="AML.T0040",
        category="Transport Security",
        description=(
            "Disabling TLS checks (HF_HUB_DISABLE_SSL_VERIFY=1, CURL_CA_BUNDLE='', "
            "verify=False) allows MITM substitution of downloaded weights or "
            "interception of prompts and API keys."
        ),
        remediation=(
            "Keep TLS certificate verification enabled for all model hub and "
            "inference API calls."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-009",
        title="Over-Privileged MCP / Agent Tool Wildcard Auto-Approval",
        severity="HIGH",
        cwe="CWE-284",
        mitre_atlas="AML.T0054",
        category="Agent Tool Governance",
        description=(
            "Granting wildcard tool auto-approval (alwaysAllow: ['*'], "
            "auto_approve=True, require_confirmation=False) lets indirect prompt "
            "injection execute destructive tools without human review."
        ),
        remediation=(
            "Apply least-privilege tool allowlists and require explicit HITL "
            "confirmation for mutating or external-facing agent tools."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-010",
        title="Unbounded LLM Token Generation or Agent Loop",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_atlas="AML.T0029",
        category="Cost & DoS Resilience",
        description=(
            "Setting max_tokens=None or max_iterations=None removes upper bounds "
            "on generation and tool loops, enabling denial-of-wallet attacks."
        ),
        remediation=(
            "Enforce explicit max_tokens, max_iterations, and per-request cost "
            "and timeout budgets."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-011",
        title="Unredacted Prompt or Telemetry Tracing Enabled",
        severity="MEDIUM",
        cwe="CWE-532",
        mitre_atlas="AML.T0024",
        category="Data Leakage",
        description=(
            "Enabling verbose third-party prompt tracing (LANGCHAIN_TRACING_V2=true) "
            "or logging raw prompts/completions can leak customer PII and secrets "
            "to external telemetry backends."
        ),
        remediation=(
            "Disable third-party prompt tracing in production or apply strict PII "
            "and secret redaction callbacks before export."
        ),
    ),
    MLSecRule(
        rule_id="MLSEC-012",
        title="Unsafe Keras Model Loading (safe_mode=False / Lambda Layer)",
        severity="HIGH",
        cwe="CWE-73",
        mitre_atlas="AML.T0010",
        category="Model Deserialization",
        description=(
            "Loading Keras models with safe_mode=False permits arbitrary Python "
            "lambda deserialization during model load."
        ),
        remediation=(
            "Keep safe_mode=True when loading Keras .keras/.h5 models and replace "
            "arbitrary Lambda layers with registered, audited custom layers."
        ),
    ),
)

_RULE_BY_ID: Dict[str, MLSecRule] = {r.rule_id: r for r in MLSEC_RULES}

_ML_FILENAME_HINTS = (
    "model",
    "train",
    "infer",
    "predict",
    "agent",
    "llm",
    "rag",
    "mcp",
    "prompt",
    "gradio",
    "mlflow",
    "ollama",
    "jupyter",
    "ray",
    "pipeline",
    "serve",
    "embedding",
    "notebook",
)

_ML_EXTENSIONS = {
    ".py",
    ".json",
    ".yml",
    ".yaml",
    ".toml",
    ".env",
    ".sh",
    ".cfg",
    ".ini",
    ".ipynb",
}

_RE_UNSAFE_PICKLE = re.compile(
    r"(?:\btorch\.load\s*\([^\n)]*weights_only\s*=\s*False|"
    r"\bpickle\.loads?\s*\(|\bjoblib\.load\s*\(|"
    r"\bnp\.load\s*\([^\n)]*allow_pickle\s*=\s*True)",
    re.IGNORECASE,
)

_RE_TRUST_REMOTE = re.compile(
    r"\btrust_remote_code\s*=\s*True\b",
    re.IGNORECASE,
)

_RE_DANGEROUS_AGENT_EXEC = re.compile(
    r"(?:\ballow_dangerous_(?:code|deserialization)\s*=\s*True\b|"
    r"\b(?:PythonREPLTool|ShellTool)\s*\(|"
    r"\b(?:exec|eval)\s*\(\s*[a-zA-Z0-9_.]*(?:llm_output|model_output|completion|ai_response|generated_code))",
    re.IGNORECASE,
)

_RE_EXPOSED_ML_UI = re.compile(
    r"(?:\.launch\s*\([^\n)]*(?:share\s*=\s*True|server_name\s*=\s*[\"']0\.0\.0\.0[\"'])|"
    r"--NotebookApp\.token\s*=\s*['\"]?['\"]?(?:\s|$)|"
    r"\bOLLAMA_HOST\s*[:=]\s*[\"']?0\.0\.0\.0|"
    r"--dashboard-host\s*[=\s]\s*0\.0\.0\.0|"
    r"mlflow\s+server[^\n]*--host\s+0\.0\.0\.0)",
    re.IGNORECASE,
)

_RE_AI_SECRETS = re.compile(
    r"(?:hf_[0-9A-Za-z]{20,}|sk-proj-[0-9A-Za-z\-_]{20,}|sk-ant-[0-9A-Za-z\-_]{20,}|"
    r"(?:OPENAI_API_KEY|GEMINI_API_KEY|ANTHROPIC_API_KEY|HUGGINGFACE_TOKEN|WANDB_API_KEY)\s*[:=]\s*[\"'][^\"'\s]{10,}[\"'])",
)

_RE_SYS_PROMPT_INJECTION = re.compile(
    r"\bsystem_prompt\s*=\s*f[\"'][^\"']*\{[^}]*(?:user_input|request|query|prompt|message)[^}]*\}",
    re.IGNORECASE,
)

_RE_UNPINNED_MODEL = re.compile(
    r"\.from_pretrained\s*\(([^)]+)\)",
    re.IGNORECASE,
)

_RE_ML_TLS_SKIP = re.compile(
    r"(?:\bHF_HUB_DISABLE_SSL_VERIFY\s*[:=]\s*[\"']?(?:1|true)[\"']?\b|"
    r"\bCURL_CA_BUNDLE\s*[:=]\s*[\"'][\"']|"
    r"\bverify\s*=\s*False\b)",
    re.IGNORECASE,
)

_RE_MCP_WILDCARD = re.compile(
    r"(?:\"alwaysAllow\"\s*:\s*\[\s*\"\*\"\s*\]|"
    r"\bauto_approve\s*[:=]\s*true\b|"
    r"\brequire_confirmation\s*[:=]\s*false\b|"
    r"\ballowed_tools\s*[:=]\s*\[\s*[\"']\*[\"']\s*\])",
    re.IGNORECASE,
)

_RE_UNBOUNDED_LLM = re.compile(
    r"(?:\bmax_tokens\s*=\s*None\b|\bmax_iterations\s*=\s*None\b)",
    re.IGNORECASE,
)

_RE_PROMPT_TELEMETRY = re.compile(
    r"(?:\bLANGCHAIN_TRACING_V2\s*[:=]\s*[\"']?true[\"']?\b|"
    r"\blogger\.(?:info|debug)\s*\([^\n]*\b(?:raw_prompt|full_prompt|system_prompt)\b)",
    re.IGNORECASE,
)

_RE_KERAS_UNSAFE = re.compile(
    r"\bload_model\s*\([^\n)]*safe_mode\s*=\s*False",
    re.IGNORECASE,
)


def redact_evidence(text: str, max_len: int = 160) -> str:
    """Redact AI platform keys and tokens from evidence lines."""
    def _repl(match: re.Match[str]) -> str:
        if match.group(1):
            return f"{match.group(1)}***REDACTED***{match.group(3)}"
        return "***REDACTED_AI_TOKEN***"

    redacted = SECRET_REDACT_REGEX.sub(_repl, text.strip())
    if len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return not stripped or stripped.startswith("#") or stripped.startswith("//")


def _is_ml_candidate(path: Path) -> bool:
    name_lower = path.name.lower()
    if any(hint in name_lower for hint in _ML_FILENAME_HINTS):
        return path.suffix.lower() in _ML_EXTENSIONS or name_lower.startswith(".env")
    full_lower = str(path).lower()
    if any(seg in full_lower for seg in ("ml", "ai", "models", "agents", "notebooks", "mcp")):
        return path.suffix.lower() in _ML_EXTENSIONS
    return False


def _compute_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 20:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


class MLAISupplyChainAuditor:
    """Static Red Team auditor for ML model artifacts, inference serving, and AI agents."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _make_finding(
        self, rule_id: str, file_path: str, line_number: int, evidence: str
    ) -> MLSecFinding:
        rule = _RULE_BY_ID[rule_id]
        return MLSecFinding(
            rule_id=rule.rule_id,
            title=rule.title,
            severity=rule.severity,
            cwe=rule.cwe,
            mitre_atlas=rule.mitre_atlas,
            category=rule.category,
            file_path=file_path,
            line_number=line_number,
            evidence=redact_evidence(evidence),
            remediation=rule.remediation,
        )

    def audit_content(
        self, content: str, file_path: str = "model_loader.py"
    ) -> List[MLSecFinding]:
        """Audit a single ML/AI source or configuration file."""
        findings: List[MLSecFinding] = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue

            if _RE_UNSAFE_PICKLE.search(line):
                findings.append(self._make_finding("MLSEC-001", file_path, idx, line))

            if _RE_TRUST_REMOTE.search(line):
                findings.append(self._make_finding("MLSEC-002", file_path, idx, line))

            if _RE_DANGEROUS_AGENT_EXEC.search(line):
                findings.append(self._make_finding("MLSEC-003", file_path, idx, line))

            if _RE_EXPOSED_ML_UI.search(line):
                findings.append(self._make_finding("MLSEC-004", file_path, idx, line))

            if _RE_AI_SECRETS.search(line):
                findings.append(self._make_finding("MLSEC-005", file_path, idx, line))

            if _RE_SYS_PROMPT_INJECTION.search(line):
                findings.append(self._make_finding("MLSEC-006", file_path, idx, line))

            if _RE_ML_TLS_SKIP.search(line):
                findings.append(self._make_finding("MLSEC-008", file_path, idx, line))

            if _RE_MCP_WILDCARD.search(line):
                findings.append(self._make_finding("MLSEC-009", file_path, idx, line))

            if _RE_UNBOUNDED_LLM.search(line):
                findings.append(self._make_finding("MLSEC-010", file_path, idx, line))

            if _RE_PROMPT_TELEMETRY.search(line):
                findings.append(self._make_finding("MLSEC-011", file_path, idx, line))

            if _RE_KERAS_UNSAFE.search(line):
                findings.append(self._make_finding("MLSEC-012", file_path, idx, line))

        # Check unpinned HuggingFace from_pretrained calls (missing revision=)
        for match in _RE_UNPINNED_MODEL.finditer(content):
            args = match.group(1)
            if "revision=" not in args and "local_files_only=True" not in args:
                line_num = content.count("\n", 0, match.start()) + 1
                snippet = " ".join(match.group(0).split())[:120]
                findings.append(self._make_finding("MLSEC-007", file_path, line_num, snippet))

        return self._deduplicate(findings)

    def _deduplicate(self, findings: List[MLSecFinding]) -> List[MLSecFinding]:
        seen = set()
        unique: List[MLSecFinding] = []
        for f in findings:
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                unique.append(f)
        return unique

    def audit_directory(self, target_dir: str | os.PathLike[str]) -> MLSecAuditReport:
        """Recursively scan a directory for ML/AI model loaders, agents, and configs."""
        root = Path(target_dir)
        all_findings: List[MLSecFinding] = []
        scanned = 0

        if root.is_file():
            try:
                if root.stat().st_size <= self.max_file_bytes:
                    text = root.read_text(encoding="utf-8", errors="ignore")
                    all_findings.extend(self.audit_content(text, str(root)))
                    scanned = 1
            except OSError:
                pass
        elif root.is_dir():
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if not _is_ml_candidate(fpath):
                        continue
                    try:
                        if fpath.stat().st_size > self.max_file_bytes:
                            continue
                        text = fpath.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    scanned += 1
                    rel = str(fpath.relative_to(root))
                    all_findings.extend(self.audit_content(text, rel))

        return self._build_report(str(target_dir), scanned, all_findings)

    def _build_report(
        self, target: str, scanned_files: int, findings: List[MLSecFinding]
    ) -> MLSecAuditReport:
        unique = self._deduplicate(findings)
        raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in unique)
        risk_score = min(100, raw_score)
        grade = _compute_grade(risk_score)

        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in unique:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return MLSecAuditReport(
            target=target,
            scanned_files=scanned_files,
            findings=unique,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_ml_ai_supply_chain(target: str | os.PathLike[str]) -> MLSecAuditReport:
    """Convenience entrypoint to audit an ML/AI file or directory."""
    return MLAISupplyChainAuditor().audit_directory(target)
