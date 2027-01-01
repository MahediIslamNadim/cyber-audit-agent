"""RT-81: Native Memory Safety, C/C++, Rust `unsafe`/FFI & Compiler Hardening Auditor.

Deterministic static Red Team auditor for native systems code and build files:
C/C++ (`*.c`, `*.h`, `*.cpp`, `*.cc`, `*.cxx`, `*.hpp`), Rust (`*.rs`, `Cargo.toml`),
and C/C++ build configurations (`CMakeLists.txt`, `*.cmake`). Pure Python 3 stdlib
(zero external dependencies). Detects:
- MEM-001: Unbounded C buffer copy (`strcpy`, `strcat`, `sprintf`, `vsprintf`, `gets`)
- MEM-002: Format string vulnerability (`printf(var)`, `fprintf(fp, var)`, `syslog(prio, var)`)
- MEM-003: OS command injection via C `system()` / `popen()`
- MEM-004: Unbounded `scanf` / `sscanf` / `fscanf` `%s` specifier
- MEM-005: Predictable PRNG (`rand()`, `srand(time(...))`) in native code
- MEM-006: Insecure temporary file race (`mktemp`, `tmpnam`, `tempnam`) or stack `alloca()`
- MEM-007: High-risk Rust `unsafe` memory primitives (`mem::transmute`, `from_raw_parts_mut`, `set_len`)
- MEM-008: Rust shell command invocation (`Command::new("sh"|"bash"|"cmd")`)
- MEM-009: Disabled compiler/linker exploit mitigations (`-fno-stack-protector`, `-z execstack`, `-no-pie`, `overflow-checks = false`)
- MEM-010: Integer overflow risk in allocation (`malloc(atoi(...))` / `calloc(atoi(...))`)
- MEM-011: Hardcoded secret/key in C/C++/Rust native source (`#define`, `const`)
- MEM-012: Unverified dynamic library loading (`dlopen`/`LoadLibrary` with non-absolute path or variable)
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
    "target",
    "third_party",
    "vendor",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

C_EXTENSIONS = {".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh"}
RUST_EXTENSIONS = {".rs"}

SECRET_REDACT_REGEX = re.compile(
    r'((?:SECRET_KEY|API_KEY|PRIVATE_KEY|AUTH_TOKEN|MASTER_KEY|PASSWORD|HMAC_KEY)\s*(?::\s*&str\s*)?[:=\s]\s*["\']?)([^"\'\s,;]{8,})(["\']?)',
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = re.compile(
    r"^(?:your[_-]?.*|example[_-]?.*|placeholder.*|changeme.*|dummy.*|test[_-]?.*|xxx+|\*+|<[^>]+>|replace[_-]?me.*)$",
    re.IGNORECASE,
)


@dataclass
class NativeMemoryRule:
    """Metadata for a single Native Memory Safety security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class NativeMemoryFinding:
    """A single deduplicated Native Memory Safety security finding."""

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
class NativeMemoryAuditReport:
    """Aggregated Native Memory Safety & Compiler Hardening audit report."""

    target: str
    scanned_files: int
    findings: List[NativeMemoryFinding]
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
            "# Native Memory Safety, C/C++ & Rust FFI Security Audit Report (RT-81)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No native memory safety findings detected.")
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
                            "name": "cyber-audit-agent/native-memory-safety-auditor",
                            "version": "1.0.0",
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: List[NativeMemoryRule] = [
    NativeMemoryRule(
        rule_id="MEM-001",
        title="Unbounded C Buffer Copy / Overflow Primitive",
        severity="CRITICAL",
        cwe="CWE-120",
        mitre_attack="T1203",
        category="Buffer Overflow",
        description=(
            "C/C++ code calls an unbounded memory/string copy function (`strcpy`, `strcat`, "
            "`sprintf`, `vsprintf`, or `gets`), risking stack/heap buffer overflow and RCE."
        ),
        remediation=(
            "Replace with bounds-checked alternatives (`snprintf`, `strlcpy`, `strncat`, "
            "`fgets`, or `std::string` in C++) and always validate destination capacities."
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-002",
        title="Uncontrolled Format String Vulnerability",
        severity="CRITICAL",
        cwe="CWE-134",
        mitre_attack="T1203",
        category="Format String Injection",
        description=(
            "Code passes a non-literal variable directly as the format string to `printf`, "
            "`fprintf`, or `syslog`, allowing arbitrary stack reads and memory writes via `%n`."
        ),
        remediation=(
            'Always pass a compile-time constant format string literal (e.g., `printf("%s", msg)`).'
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-003",
        title="Native OS Command Execution via system() / popen()",
        severity="HIGH",
        cwe="CWE-78",
        mitre_attack="T1059.004",
        category="Command Injection",
        description=(
            "C/C++ code invokes `system()` or `popen()`, spawning a shell interpreter that "
            "is vulnerable to metacharacter command injection."
        ),
        remediation=(
            "Replace `system()`/`popen()` with `execve()` or `posix_spawn()` using an "
            "explicit argument vector and validated executable path."
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-004",
        title="Unbounded scanf / sscanf %s Input Specifier",
        severity="HIGH",
        cwe="CWE-120",
        mitre_attack="T1203",
        category="Buffer Overflow",
        description=(
            "`scanf`, `sscanf`, or `fscanf` reads an unbounded `%s` string into a fixed-size "
            "buffer without a maximum field width."
        ),
        remediation=(
            'Specify an explicit maximum width (e.g., `%63s` for a 64-byte buffer) or '
            "read input with `fgets()` and parse safely."
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-005",
        title="Weak / Predictable Native PRNG (rand / srand)",
        severity="MEDIUM",
        cwe="CWE-338",
        mitre_attack="T1552",
        category="Cryptography & Randomness",
        description=(
            "Native code uses `rand()` or `srand(time(...))`, which produces predictable "
            "outputs unsuitable for tokens, nonces, or keys."
        ),
        remediation=(
            "Use `getrandom(2)`, `arc4random_buf()`, OpenSSL `RAND_bytes()`, or `rand::rngs::OsRng` "
            "for security-sensitive randomness."
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-006",
        title="Insecure Temp File Race (mktemp/tmpnam) or Unbounded Stack alloca()",
        severity="HIGH",
        cwe="CWE-377",
        mitre_attack="T1068",
        category="Race Condition & Stack Safety",
        description=(
            "Code calls `mktemp()`/`tmpnam()`/`tempnam()` (TOCTOU symlink hijack) or "
            "`alloca()` (unbounded stack overflow)."
        ),
        remediation=(
            "Use `mkstemp()` with `0600` permissions for temporary files and bounded heap "
            "or fixed-size stack buffers instead of `alloca()`."
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-007",
        title="High-Risk Rust unsafe Memory Primitive (transmute / raw slice / set_len)",
        severity="HIGH",
        cwe="CWE-704",
        mitre_attack="T1203",
        category="Rust Unsafe & FFI Safety",
        description=(
            "Rust code invokes `std::mem::transmute`, `from_raw_parts_mut`, or `Vec::set_len`, "
            "bypassing Rust's borrow checker and risking undefined behavior or memory corruption."
        ),
        remediation=(
            "Use safe conversions (`TryFrom`, `bytemuck`, `zerocopy`), document strict "
            "`// SAFETY:` invariants, and audit all FFI pointer bounds."
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-008",
        title="Rust Shell Subprocess Invocation (Command::new sh/bash/cmd)",
        severity="HIGH",
        cwe="CWE-78",
        mitre_attack="T1059.004",
        category="Command Injection",
        description=(
            "Rust `std::process::Command::new` launches a shell (`sh`, `bash`, `cmd`, "
            "`powershell`), creating a command injection vector if arguments include user input."
        ),
        remediation=(
            "Invoke the target binary directly via `Command::new(\"/usr/bin/tool\").arg(...)` "
            "without an intermediate shell."
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-009",
        title="Compiler or Linker Exploit Mitigations Disabled",
        severity="HIGH",
        cwe="CWE-693",
        mitre_attack="T1203",
        category="Binary Hardening",
        description=(
            "Build configuration disables binary protections (`-fno-stack-protector`, "
            "`-z execstack`, `-no-pie`, `-D_FORTIFY_SOURCE=0`, or Rust `overflow-checks = false`)."
        ),
        remediation=(
            "Enable `-fstack-protector-strong`, `-D_FORTIFY_SOURCE=2`, `-fPIE -pie`, "
            "`-Wl,-z,relro,-z,now`, and `overflow-checks = true` in release builds."
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-010",
        title="Unchecked Integer Conversion in Heap Allocation (malloc/calloc + atoi)",
        severity="HIGH",
        cwe="CWE-190",
        mitre_attack="T1203",
        category="Integer Overflow",
        description=(
            "Heap allocation (`malloc`, `calloc`, `realloc`) derives its size directly "
            "from `atoi()`/`atol()`, risking negative-to-unsigned wraparound and undersized buffers."
        ),
        remediation=(
            "Parse sizes with `strtoul()` with explicit range/overflow checks before allocation."
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-011",
        title="Hardcoded Secret or Cryptographic Key in Native Binary Source",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Native C/C++/Rust source embeds a hardcoded secret key or password string "
            "that is trivially extracted from compiled binaries via `strings` or reverse engineering."
        ),
        remediation=(
            "Load secrets at runtime from environment variables, OS keyrings, or a KMS/Vault."
        ),
    ),
    NativeMemoryRule(
        rule_id="MEM-012",
        title="Unverified Dynamic Library Loading (dlopen / LoadLibrary)",
        severity="MEDIUM",
        cwe="CWE-426",
        mitre_attack="T1574.001",
        category="Dynamic Linker Security",
        description=(
            "Code calls `dlopen()` or `LoadLibrary()` with a relative path or variable, "
            "risking shared-library / DLL search-order hijacking."
        ),
        remediation=(
            "Load shared libraries only from verified absolute system paths with restricted "
            "permissions and validate code signatures where supported."
        ),
    ),
]

RULES_BY_ID: Dict[str, NativeMemoryRule] = {r.rule_id: r for r in RULES}

# Compiled regexes
_RE_MEM_001 = re.compile(r"\b(?:strcpy|strcat|sprintf|vsprintf|gets)\s*\(")
_RE_MEM_002 = re.compile(
    r'\b(?:printf\s*\(\s*(?!["\'])|fprintf\s*\([^,]+,\s*(?!["\'])|syslog\s*\([^,]+,\s*(?!["\']))'
)
_RE_MEM_003 = re.compile(r"\b(?:system|popen)\s*\(")
_RE_MEM_004 = re.compile(r'\b(?:s|f)?scanf\s*\([^;]*%s')
_RE_MEM_005 = re.compile(r"\b(?:rand\s*\(\s*\)|srand\s*\(\s*time\s*\()")
_RE_MEM_006 = re.compile(r"\b(?:mktemp|tmpnam|tempnam|alloca)\s*\(")
_RE_MEM_007 = re.compile(
    r"\b(?:mem::transmute|transmute::<|from_raw_parts_mut|set_len)\s*[<(]"
)
_RE_MEM_008 = re.compile(
    r'Command::new\s*\(\s*["\'](?:sh|bash|/bin/sh|/bin/bash|cmd|cmd\.exe|powershell)["\']\s*\)'
)
_RE_MEM_009 = re.compile(
    r"(?:-fno-stack-protector|-z\s+execstack|-no-pie|-D_FORTIFY_SOURCE=0|overflow-checks\s*=\s*false)",
    re.IGNORECASE,
)
_RE_MEM_010 = re.compile(
    r"\b(?:malloc|calloc|realloc)\s*\([^;]*\b(?:atoi|atol)\s*\("
)
_RE_MEM_011_C = re.compile(
    r"""(?:#define\s+[A-Z0-9_]*(?:SECRET_KEY|API_KEY|PRIVATE_KEY|AUTH_TOKEN|MASTER_KEY|HMAC_KEY|PASSWORD)[A-Z0-9_]*\s+"([^"\s]{10,})"|(?:char\s*\*?|std::string)\s+[A-Za-z0-9_]*(?:secret_key|api_key|private_key|auth_token|master_key|hmac_key|password)[A-Za-z0-9_]*\s*=\s*"([^"\s]{10,})")""",
    re.IGNORECASE,
)
_RE_MEM_011_RS = re.compile(
    r"""\b(?:const|static)\s+[A-Z0-9_]*(?:SECRET_KEY|API_KEY|PRIVATE_KEY|AUTH_TOKEN|MASTER_KEY|HMAC_KEY|PASSWORD)[A-Z0-9_]*\s*:\s*&str\s*=\s*"([^"\s]{10,})" """,
    re.IGNORECASE | re.VERBOSE,
)
_RE_MEM_012 = re.compile(
    r'\b(?:dlopen|LoadLibrary[AW]?)\s*\(\s*(?!"(?:/usr/lib|/lib|C:\\\\Windows))'
)


def _redact_evidence(snippet: str) -> str:
    """Redact credential-like tokens before embedding evidence in reports."""

    def _mask(match: re.Match[str]) -> str:
        return f"{match.group(1)}[REDACTED]{match.group(3) or ''}"

    redacted = SECRET_REDACT_REGEX.sub(_mask, snippet.strip())
    if len(redacted) > 220:
        return redacted[:217] + "..."
    return redacted


def _compute_risk_and_grade(findings: List[NativeMemoryFinding]) -> Tuple[int, str]:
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


class NativeMemorySafetyAuditor:
    """Static Red Team auditor for C/C++, Rust unsafe/FFI, and compiler hardening."""

    def is_candidate_file(self, path: Path) -> bool:
        name = path.name.lower()
        suffix = path.suffix.lower()
        if suffix in C_EXTENSIONS or suffix in RUST_EXTENSIONS:
            return True
        if name in {"cmakelists.txt", "cargo.toml"} or suffix == ".cmake":
            return True
        return False

    def audit_content(
        self, content: str, file_path: str
    ) -> List[NativeMemoryFinding]:
        p = Path(file_path)
        name = p.name.lower()
        suffix = p.suffix.lower()

        is_c = suffix in C_EXTENSIONS
        is_rust = suffix in RUST_EXTENSIONS
        is_build = name in {"cmakelists.txt", "cargo.toml"} or suffix == ".cmake"

        if not (is_c or is_rust or is_build):
            return []

        findings: List[NativeMemoryFinding] = []
        lines = content.splitlines()

        def add_finding(rule_id: str, line_no: int, line_text: str) -> None:
            rule = RULES_BY_ID[rule_id]
            findings.append(
                NativeMemoryFinding(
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

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue

            if is_build:
                if stripped.startswith("#"):
                    continue
                if _RE_MEM_009.search(raw_line):
                    add_finding("MEM-009", idx, raw_line)
                continue

            # C/C++ and Rust comment handling (do NOT skip '#' in C/C++!)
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

            if is_c:
                if _RE_MEM_001.search(raw_line):
                    add_finding("MEM-001", idx, raw_line)
                if _RE_MEM_002.search(raw_line):
                    add_finding("MEM-002", idx, raw_line)
                if _RE_MEM_003.search(raw_line):
                    add_finding("MEM-003", idx, raw_line)
                if _RE_MEM_004.search(raw_line):
                    add_finding("MEM-004", idx, raw_line)
                if _RE_MEM_005.search(raw_line):
                    add_finding("MEM-005", idx, raw_line)
                if _RE_MEM_006.search(raw_line):
                    add_finding("MEM-006", idx, raw_line)
                if _RE_MEM_010.search(raw_line):
                    add_finding("MEM-010", idx, raw_line)
                m_c_sec = _RE_MEM_011_C.search(raw_line)
                if m_c_sec:
                    val = (m_c_sec.group(1) or m_c_sec.group(2) or "").strip()
                    if val and not PLACEHOLDER_VALUES.match(val):
                        add_finding("MEM-011", idx, raw_line)
                if _RE_MEM_012.search(raw_line):
                    add_finding("MEM-012", idx, raw_line)
            elif is_rust:
                if _RE_MEM_007.search(raw_line):
                    add_finding("MEM-007", idx, raw_line)
                if _RE_MEM_008.search(raw_line):
                    add_finding("MEM-008", idx, raw_line)
                m_rs_sec = _RE_MEM_011_RS.search(raw_line)
                if m_rs_sec and not PLACEHOLDER_VALUES.match(m_rs_sec.group(1).strip()):
                    add_finding("MEM-011", idx, raw_line)

        return findings

    def audit_file(
        self, path: Path, base_dir: Path | None = None
    ) -> List[NativeMemoryFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> NativeMemoryAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[NativeMemoryFinding] = []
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

        return NativeMemoryAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_native_memory_safety(
    target_path: str | Path,
) -> NativeMemoryAuditReport:
    """Convenience entrypoint for auditing C/C++, Rust FFI, and compiler hardening."""
    return NativeMemorySafetyAuditor().audit_directory(target_path)
