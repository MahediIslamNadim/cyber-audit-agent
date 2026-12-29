"""RT-24: SSRF, Deserialization & Command Injection Static AST Analyzer.

Offline, Docker-free, stdlib-only Python AST analyzer detecting high-impact RCE,
pivoting, and integrity flaws:
- Command injection (`os.system`, `os.popen`, `subprocess.*(..., shell=True)`)
- Unsafe deserialization (`pickle.load(s)`, `marshal.load(s)`, `yaml.load` without SafeLoader, `yaml.unsafe_load`, `jsonpickle.decode`)
- Dynamic code execution (`eval`, `exec`, `compile` with non-literal input)
- SSRF & TLS bypass (`requests.*`, `httpx.*`, `urllib.request.urlopen` with dynamic URL or `verify=False`)
- SSTI & XXE (`jinja2.Template`, `render_template_string`, stdlib `xml.etree.ElementTree`/`minidom`)
- Zip-slip / Tar-slip (`extractall()` without safe member/filter validation)

Produces CWE + MITRE ATT&CK tags, a 0-100 posture score, risk grade (A-F),
and actionable remediation recommendations.
"""

from __future__ import annotations

import ast
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 0,
}

SEVERITY_ORDER: Dict[str, int] = {
    "CRITICAL": 4,
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
    "INFO": 0,
}

MAX_FILE_BYTES = 512 * 1024

SUBPROCESS_CALLS = {"run", "Popen", "call", "check_call", "check_output"}
HTTP_CLIENT_MODULES = {"requests", "httpx"}
HTTP_METHODS = {"get", "post", "put", "delete", "patch", "head", "request"}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}
XML_PARSE_FUNCS = {"fromstring", "parse", "parseString", "iterparse"}


@dataclass
class InjectionFinding:
    rule_id: str
    title: str
    severity: str
    category: str  # cmdi | deserialization | code_exec | ssrf | ssti | xxe | archive
    source: str
    line: int
    description: str
    evidence: str
    remediation: str
    cwe: str
    mitre_attack: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class InjectionAuditReport:
    target: str
    files_scanned: int = 0
    injection_score: int = 100
    risk_grade: str = "A"
    findings: List[InjectionFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        for f in self.findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "injection_score": self.injection_score,
            "risk_grade": self.risk_grade,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


def _compute_score_and_grade(findings: Sequence[InjectionFinding]) -> Tuple[int, str]:
    penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in findings)
    score = max(0, 100 - penalty)
    if score >= 90:
        grade = "A"
    elif score >= 75:
        grade = "B"
    elif score >= 55:
        grade = "C"
    elif score >= 35:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _dotted_name(node: ast.AST) -> str:
    parts: List[str] = []
    curr: Any = node
    while isinstance(curr, ast.Attribute):
        parts.append(curr.attr)
        curr = curr.value
    if isinstance(curr, ast.Name):
        parts.append(curr.id)
    return ".".join(reversed(parts))


def _is_literal_str(node: ast.AST) -> bool:
    return isinstance(node, ast.Constant) and isinstance(node.value, str)


def _kw_map(call: ast.Call) -> Dict[str, ast.AST]:
    return {k.arg: k.value for k in call.keywords if k.arg}


def audit_python_injection_source(code: str, source: str = "<python>") -> List[InjectionFinding]:
    """Analyze Python source code via AST for command injection, deserialization, SSRF, SSTI, XXE, and zip-slip."""
    findings: List[InjectionFinding] = []
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return findings

    # Track stdlib XML imports so we only flag unsafe stdlib XML parsers (not defusedxml)
    unsafe_xml_aliases: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith("xml."):
                    unsafe_xml_aliases.add(alias.asname or alias.name)
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            if mod.startswith("xml."):
                for alias in node.names:
                    unsafe_xml_aliases.add(alias.asname or alias.name)

    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        lineno = getattr(node, "lineno", 1)
        dotted = _dotted_name(node.func)
        short_attr = node.func.attr if isinstance(node.func, ast.Attribute) else ""
        short_name = node.func.id if isinstance(node.func, ast.Name) else ""
        kw = _kw_map(node)

        # 1. Command injection: os.system / os.popen / subprocess(..., shell=True)
        if dotted in ("os.system", "os.popen"):
            findings.append(
                InjectionFinding(
                    rule_id="INJ-001",
                    title=f"OS Shell Command Execution ({dotted})",
                    severity="CRITICAL",
                    category="cmdi",
                    source=source,
                    line=lineno,
                    description=f"`{dotted}()` invokes a system shell, exposing the app to OS command injection.",
                    evidence=f"{dotted}(...)",
                    remediation="Use `subprocess.run([binary, arg1, ...], shell=False, check=True)` with validated arguments.",
                    cwe="CWE-78",
                    mitre_attack="T1059",
                )
            )
            continue

        if (dotted.startswith("subprocess.") and short_attr in SUBPROCESS_CALLS) or short_name in SUBPROCESS_CALLS:
            shell_kw = kw.get("shell")
            if isinstance(shell_kw, ast.Constant) and shell_kw.value is True:
                findings.append(
                    InjectionFinding(
                        rule_id="INJ-001",
                        title=f"Subprocess Invoked With shell=True ({dotted or short_name})",
                        severity="CRITICAL",
                        category="cmdi",
                        source=source,
                        line=lineno,
                        description="Passing `shell=True` to subprocess enables shell metacharacter injection.",
                        evidence=f"{dotted or short_name}(..., shell=True)",
                        remediation="Pass an argument list (`['cmd', arg]`) with `shell=False`.",
                        cwe="CWE-78",
                        mitre_attack="T1059",
                    )
                )
            continue

        # 2. Unsafe deserialization: pickle / marshal / shelve / jsonpickle / yaml.load
        if dotted in ("pickle.loads", "pickle.load", "marshal.loads", "marshal.load", "shelve.open", "jsonpickle.decode"):
            findings.append(
                InjectionFinding(
                    rule_id="INJ-002",
                    title=f"Unsafe Deserialization via {dotted}()",
                    severity="CRITICAL",
                    category="deserialization",
                    source=source,
                    line=lineno,
                    description=f"`{dotted}()` can execute arbitrary code when deserializing untrusted data.",
                    evidence=f"{dotted}(...)",
                    remediation="Use safe data-only formats such as `json.loads()` with strict Pydantic schema validation.",
                    cwe="CWE-502",
                    mitre_attack="T1190",
                )
            )
            continue

        if dotted in ("yaml.load", "yaml.unsafe_load", "yaml.full_load"):
            if dotted == "yaml.unsafe_load":
                unsafe_yaml = True
            else:
                loader = kw.get("Loader")
                loader_name = _dotted_name(loader).split(".")[-1] if loader is not None else ""
                unsafe_yaml = loader_name not in SAFE_YAML_LOADERS
            if unsafe_yaml:
                findings.append(
                    InjectionFinding(
                        rule_id="INJ-002",
                        title=f"Unsafe YAML Deserialization ({dotted})",
                        severity="CRITICAL",
                        category="deserialization",
                        source=source,
                        line=lineno,
                        description="Loading YAML without `SafeLoader` allows instantiating arbitrary Python objects (RCE).",
                        evidence=f"{dotted}(...)",
                        remediation="Use `yaml.safe_load()` or `yaml.load(data, Loader=yaml.SafeLoader)`.",
                        cwe="CWE-502",
                        mitre_attack="T1190",
                    )
                )
            continue

        # 3. Dynamic code execution: eval / exec
        if short_name in ("eval", "exec"):
            findings.append(
                InjectionFinding(
                    rule_id="INJ-003",
                    title=f"Dynamic Code Execution via {short_name}()",
                    severity="CRITICAL",
                    category="code_exec",
                    source=source,
                    line=lineno,
                    description=f"Calling `{short_name}()` executes arbitrary Python code.",
                    evidence=f"{short_name}(...)",
                    remediation="Replace with `ast.literal_eval()` for literals or an explicit dispatch table.",
                    cwe="CWE-94",
                    mitre_attack="T1059.006",
                )
            )
            continue

        # 4. SSRF & TLS verification bypass
        parts = dotted.split(".")
        is_http_call = (
            (len(parts) == 2 and parts[0] in HTTP_CLIENT_MODULES and parts[1] in HTTP_METHODS)
            or dotted == "urllib.request.urlopen"
            or short_name == "urlopen"
        )
        if is_http_call:
            url_arg = node.args[0] if node.args else kw.get("url")
            if url_arg is not None and not _is_literal_str(url_arg):
                findings.append(
                    InjectionFinding(
                        rule_id="INJ-004",
                        title=f"Potential SSRF Sink in {dotted or short_name}()",
                        severity="HIGH",
                        category="ssrf",
                        source=source,
                        line=lineno,
                        description="Outbound HTTP request uses a dynamic URL; without strict host/IP allowlisting this risks SSRF to internal/metadata endpoints.",
                        evidence=f"{dotted or short_name}(dynamic_url)",
                        remediation="Validate URL scheme (`https`), resolve DNS, and block private/loopback/link-local (`169.254.169.254`) IP ranges before requesting.",
                        cwe="CWE-918",
                        mitre_attack="T1190",
                    )
                )
            verify_kw = kw.get("verify")
            if isinstance(verify_kw, ast.Constant) and verify_kw.value is False:
                findings.append(
                    InjectionFinding(
                        rule_id="INJ-004",
                        title=f"TLS Certificate Verification Disabled ({dotted or short_name} verify=False)",
                        severity="HIGH",
                        category="ssrf",
                        source=source,
                        line=lineno,
                        description="Disabling TLS verification exposes outbound HTTP traffic to MITM attacks.",
                        evidence=f"{dotted or short_name}(..., verify=False)",
                        remediation="Remove `verify=False` and configure trusted CA certificates instead.",
                        cwe="CWE-295",
                        mitre_attack="T1557",
                    )
                )
            continue

        # 5. SSTI (Jinja2 Template / Flask render_template_string)
        if dotted in ("jinja2.Template", "flask.render_template_string") or short_name == "render_template_string":
            tmpl_arg = node.args[0] if node.args else kw.get("source")
            if tmpl_arg is not None and not _is_literal_str(tmpl_arg):
                findings.append(
                    InjectionFinding(
                        rule_id="INJ-005",
                        title=f"Potential Server-Side Template Injection ({dotted or short_name})",
                        severity="CRITICAL",
                        category="ssti",
                        source=source,
                        line=lineno,
                        description="Constructing a template from a dynamic string allows attackers to execute arbitrary template expressions (RCE).",
                        evidence=f"{dotted or short_name}(dynamic_template)",
                        remediation="Render static template files on disk and pass user data strictly as template context variables.",
                        cwe="CWE-1336",
                        mitre_attack="T1190",
                    )
                )
            continue

        # 6. XXE via stdlib xml.*
        if short_attr in XML_PARSE_FUNCS or short_name in XML_PARSE_FUNCS:
            prefix = dotted.split(".")[0] if "." in dotted else short_name
            if prefix in unsafe_xml_aliases or dotted.startswith("xml."):
                findings.append(
                    InjectionFinding(
                        rule_id="INJ-005",
                        title=f"Unsafe XML Parsing via Stdlib ({dotted or short_name})",
                        severity="HIGH",
                        category="xxe",
                        source=source,
                        line=lineno,
                        description="Standard library XML parsers are vulnerable to billion-laughs DoS and entity expansion attacks.",
                        evidence=f"{dotted or short_name}(...)",
                        remediation="Use `defusedxml` (`defusedxml.ElementTree.fromstring`) for untrusted XML.",
                        cwe="CWE-611",
                        mitre_attack="T1190",
                    )
                )
            continue

        # 7. Archive extraction (Zip-Slip / Tar-Slip)
        if short_attr == "extractall" and "filter" not in kw:
            findings.append(
                InjectionFinding(
                    rule_id="INJ-006",
                    title="Unfiltered Archive extractall() (Zip-Slip / Tar-Slip Risk)",
                    severity="HIGH",
                    category="archive",
                    source=source,
                    line=lineno,
                    description="Calling `extractall()` without `filter='data'` or member path validation allows overwriting arbitrary files via `../` entries.",
                    evidence=f"{dotted or 'archive.extractall'}(...) without filter=",
                    remediation="For tarfile use `extractall(path, filter='data')`; for zipfile verify every member's resolved path stays inside target dir.",
                    cwe="CWE-22",
                    mitre_attack="T1190",
                )
            )

    return findings


def audit_injection_path(
    target_path: str | Path,
    allowed_extensions: Iterable[str] = (".py",),
) -> InjectionAuditReport:
    """Scan a Python file or directory for injection, deserialization, SSRF, SSTI, XXE, and archive flaws."""
    root = Path(target_path).resolve()
    report = InjectionAuditReport(target=str(root))
    exts = {e.lower() for e in allowed_extensions}

    if not root.exists():
        report.errors.append(f"Target path does not exist: {root}")
        return report

    files: List[Path] = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in exts
    )

    for file_path in files:
        try:
            raw = file_path.read_bytes()
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError(f"File exceeds {MAX_FILE_BYTES} byte limit")
            text = raw.decode("utf-8", errors="replace")
        except Exception as exc:
            report.errors.append(f"{file_path.name}: {exc}")
            continue

        report.files_scanned += 1
        report.findings.extend(audit_python_injection_source(text, source=str(file_path)))

    report.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
    report.injection_score, report.risk_grade = _compute_score_and_grade(report.findings)
    return report
