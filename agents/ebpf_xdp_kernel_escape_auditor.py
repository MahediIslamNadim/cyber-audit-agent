"""RT-93: eBPF, XDP, Kernel Telemetry & Container Runtime Escape Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for eBPF/XDP programs, sysctl kernel
hardening profiles, BPF capability grants, /sys/fs/bpf & debugfs mounts, and
container runtime escape primitives.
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
        ".c",
        ".h",
        ".go",
        ".rs",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".sh",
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

_TOKEN_REDACT_RE = re.compile(
    r"(?i)(\b(?:hubble_?token|falco_?api_?key|cilium_?auth_?token|telemetry_?secret)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class EbpfKernelRule:
    """Declarative rule definition for eBPF, XDP & kernel escape auditing."""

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
class EbpfKernelFinding:
    """Single deduplicated security finding emitted by EbpfXdpKernelEscapeAuditor."""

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
class EbpfKernelAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[EbpfKernelFinding] = field(default_factory=list)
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
            "# eBPF, XDP, Kernel Telemetry & Runtime Escape Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No eBPF, XDP, or kernel escape security issues detected.")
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
                            "name": "cyber-audit-agent/EbpfXdpKernelEscapeAuditor",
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


DEFAULT_RULES: tuple[EbpfKernelRule, ...] = (
    EbpfKernelRule(
        rule_id="EBPF-001",
        title="Unprivileged eBPF Enabled on Linux Kernel",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre="T1068",
        description=(
            "kernel.unprivileged_bpf_disabled is set to 0, permitting unprivileged local "
            "users to load eBPF bytecode and exploit kernel verifier/JIT vulnerabilities."
        ),
        remediation=(
            "Set kernel.unprivileged_bpf_disabled = 1 (or 2) in sysctl configuration "
            "and restrict BPF loading to audited privileged services."
        ),
        patterns=(
            _compile(r"\bkernel\.unprivileged_bpf_disabled\s*=\s*0\b"),
            _compile(r"\bunprivileged_bpf_disabled\s*[:=]\s*(?:0|false)\b"),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-002",
        title="BPF JIT Hardening Disabled (JIT Spraying Risk)",
        severity="HIGH",
        cwe="CWE-693",
        mitre="T1055",
        description=(
            "net.core.bpf_jit_harden is set to 0, leaving JIT-compiled eBPF programs "
            "exposed to constant blinding bypass and kernel JIT-spraying exploits."
        ),
        remediation=(
            "Set net.core.bpf_jit_harden = 2 (or at minimum 1) in production sysctl "
            "hardening profiles."
        ),
        patterns=(
            _compile(r"\bnet\.core\.bpf_jit_harden\s*=\s*0\b"),
            _compile(r"\bbpf_jit_harden\s*[:=]\s*(?:0|false)\b"),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-003",
        title="Over-Privileged BPF / Kernel Telemetry Capabilities Granted",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre="T1611",
        description=(
            "Workload grants CAP_BPF, CAP_PERFMON, or CAP_SYS_ADMIN broadly, enabling "
            "arbitrary kernel tracing, credential theft, or container escape."
        ),
        remediation=(
            "Drop all unnecessary Linux capabilities and confine BPF agents to minimal "
            "dedicated namespaces with signed, pinned eBPF programs."
        ),
        patterns=(
            _compile(r"\bCAP_BPF\b"),
            _compile(r"\bCAP_PERFMON\b"),
            _compile(r"\bCAP_SYS_ADMIN\b"),
        ),
        safe_patterns=(
            _compile(r"drop\s*:\s*\[[^\]]*CAP_"),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-004",
        title="Unsafe eBPF Helper Call (User Memory Write / Return Override)",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre="T1055",
        description=(
            "eBPF program invokes bpf_probe_write_user() or bpf_override_return(), "
            "allowing live tampering with user-space process memory or syscall outcomes."
        ),
        remediation=(
            "Remove bpf_probe_write_user and bpf_override_return from production "
            "observability programs; use read-only tracing helpers instead."
        ),
        patterns=(
            _compile(r"\bbpf_probe_write_user\s*\("),
            _compile(r"\bbpf_override_return\s*\("),
            _compile(r"\bbpf_send_signal\s*\("),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-005",
        title="World-Writable or Unrestricted /sys/fs/bpf Mount Permissions",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1611",
        description=(
            "BPF filesystem (/sys/fs/bpf) is mounted or chmodded world-writable "
            "(0777/0666), enabling tampering with pinned eBPF maps and programs."
        ),
        remediation=(
            "Mount /sys/fs/bpf with restrictive ownership and permissions (0700 or 0750) "
            "accessible only to the authorized eBPF daemon."
        ),
        patterns=(
            _compile(r"chmod\s+(?:0?777|0?666)\s+[^\n]*/sys/fs/bpf"),
            _compile(r"/sys/fs/bpf[^\n]*mode\s*=\s*0?(?:777|666)\b"),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-006",
        title="eBPF Verifier Bypass or Strict Verification Disabled",
        severity="HIGH",
        cwe="CWE-693",
        mitre="T1068",
        description=(
            "Configuration attempts to disable or bypass the eBPF verifier or strict "
            "program signature enforcement, risking kernel memory corruption or rootkits."
        ),
        remediation=(
            "Keep eBPF verifier checks strictly enabled and require cryptographic "
            "signing for all loaded BPF objects."
        ),
        patterns=(
            _compile(r"\b(?:bypass_bpf_verifier|bpf_verify_signature|verify_ebpf_objects)\s*[:=]\s*(?:true|false)\b"),
            _compile(r"\bBPF_F_ANY_ALIGNMENT\b"),
        ),
        safe_patterns=(
            _compile(r"\b(?:bpf_verify_signature|verify_ebpf_objects)\s*[:=]\s*true\b"),
            _compile(r"\bbypass_bpf_verifier\s*[:=]\s*false\b"),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-007",
        title="Kernel Module Loading Enabled in Container / Agent Runtime",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre="T1611",
        description=(
            "Workload grants CAP_SYS_MODULE or executes insmod/modprobe directly, "
            "allowing arbitrary kernel-mode code execution and persistent rootkits."
        ),
        remediation=(
            "Remove CAP_SYS_MODULE, enforce kernel module signing, and prohibit "
            "dynamic module loading from user-space containers or agents."
        ),
        patterns=(
            _compile(r"\bCAP_SYS_MODULE\b"),
            _compile(r"\b(?:insmod|modprobe)\s+[A-Za-z0-9_.\-/]+\.ko\b"),
        ),
        safe_patterns=(
            _compile(r"drop\s*:\s*\[[^\]]*CAP_SYS_MODULE"),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-008",
        title="Kernel Pointer or Perf Event Security Restrictions Weakened",
        severity="HIGH",
        cwe="CWE-200",
        mitre="T1005",
        description=(
            "kernel.kptr_restrict=0 or kernel.perf_event_paranoid=-1 exposes raw kernel "
            "addresses and performance counters, defeating KASLR and easing exploitation."
        ),
        remediation=(
            "Set kernel.kptr_restrict = 2 and kernel.perf_event_paranoid = 2 (or 3) "
            "on hardened Linux servers."
        ),
        patterns=(
            _compile(r"\bkernel\.kptr_restrict\s*=\s*0\b"),
            _compile(r"\bkernel\.perf_event_paranoid\s*=\s*-1\b"),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-009",
        title="Unrestricted Yama ptrace Scope (Cross-Process Memory Inspection)",
        severity="HIGH",
        cwe="CWE-732",
        mitre="T1548",
        description=(
            "kernel.yama.ptrace_scope is set to 0, letting any process owned by the "
            "same user attach to and extract secrets from sibling processes."
        ),
        remediation=(
            "Set kernel.yama.ptrace_scope = 1 (restricted) or 2 (admin-only) in sysctl."
        ),
        patterns=(
            _compile(r"\bkernel\.yama\.ptrace_scope\s*=\s*0\b"),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-010",
        title="Unconfined Seccomp/AppArmor with hostPID or debugfs Mount",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre="T1611",
        description=(
            "Container configuration combines hostPID: true, unconfined seccomp/AppArmor, "
            "or mounts /sys/kernel/debug directly, creating trivial container escape paths."
        ),
        remediation=(
            "Disable hostPID, apply strict seccomp/AppArmor profiles, and avoid "
            "mounting /sys/kernel/debug into workloads."
        ),
        patterns=(
            _compile(r"\bhostPID\s*:\s*true\b"),
            _compile(r"mountPath\s*:\s*['\"]?/sys/kernel/debug['\"]?"),
            _compile(r"apparmor\.security\.beta\.kubernetes\.io/[^\n]*unconfined"),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-011",
        title="Cleartext eBPF / Hubble / Falco Telemetry Export or TLS Disabled",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Kernel telemetry (Cilium Hubble, Falco gRPC, or eBPF collector) disables "
            "TLS encryption or exports over plaintext HTTP, allowing interception/tampering."
        ),
        remediation=(
            "Enable mutual TLS (mTLS) for Hubble Relay, Falco gRPC, and all eBPF "
            "telemetry collectors."
        ),
        patterns=(
            _compile(r"\b(?:hubble_tls_enabled|falco_grpc_tls|ebpf_telemetry_tls)\s*[:=]\s*false\b"),
            _compile(r"\b(?:hubble_endpoint|falco_webhook_url|telemetry_url)\s*[:=]\s*['\"]http://(?!localhost|127\.0\.0\.1)"),
        ),
    ),
    EbpfKernelRule(
        rule_id="EBPF-012",
        title="Disabled Kernel Audit or eBPF Dropped-Event Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Kernel audit subsystem or eBPF/Falco dropped-event logging is disabled, "
            "hiding stealthy runtime tampering or ring-buffer evasion."
        ),
        remediation=(
            "Keep Linux auditd active (audit=1) and enable dropped-event alerts on "
            "eBPF ring-buffer/perf-buffer telemetry consumers."
        ),
        patterns=(
            _compile(r"\b(?:audit_enabled|kernel_audit_enabled|ebpf_audit_log|falco_drop_events_log)\s*[:=]\s*(?:false|0)\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive telemetry tokens in evidence snippets."""
    redacted = _TOKEN_REDACT_RE.sub(r"\1[REDACTED]", line.strip())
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


class EbpfXdpKernelEscapeAuditor:
    """Static Red Team auditor for eBPF, XDP, kernel telemetry & escape risks."""

    def __init__(
        self,
        rules: Iterable[EbpfKernelRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[EbpfKernelRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        return path.suffix.lower() in SUPPORTED_EXTENSIONS

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[EbpfKernelFinding]:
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
        findings: list[EbpfKernelFinding] = []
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
                    finding = EbpfKernelFinding(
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

    def audit_directory(self, target_dir: str | Path) -> EbpfKernelAuditReport:
        """Recursively audit a directory and produce a scored EbpfKernelAuditReport."""
        root = Path(target_dir)
        all_findings: list[EbpfKernelFinding] = []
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
        return EbpfKernelAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
