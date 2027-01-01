"""RT-89: Desktop Electron, Tauri & Cross-Platform App Sandbox Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for Electron, Tauri, and
cross-platform desktop apps covering renderer sandbox escapes, Node integration,
IPC command injection, TLS bypasses, Tauri wildcard scopes/null CSP,
unsigned auto-updaters, and hardcoded code-signing secrets.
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
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".rs",
        ".py",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".html",
        ".env",
        ".sh",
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
    r"(?i)(\b(?:csc_?key_?password|win_?csc_?key_?password|apple_?app_?specific_?password|"
    r"tauri_?private_?key|tauri_?key_?password|apple_?id_?password)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class DesktopSecurityRule:
    """Declarative rule definition for Electron/Tauri desktop security auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]


@dataclass
class DesktopSecurityFinding:
    """Single deduplicated desktop app security finding."""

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
class DesktopAuditReport:
    """Aggregated report returned by ElectronTauriDesktopAuditor."""

    target: str
    files_scanned: int
    findings: list[DesktopSecurityFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: dict[str, int] = field(
        default_factory=lambda: {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "ElectronTauriDesktopAuditor",
            "rule_pack": "RT-89",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": dict(self.severity_counts),
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# Desktop Electron & Tauri Sandbox Security Audit Report",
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
            lines.append("No Electron, Tauri, or desktop app sandbox security issues detected.")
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
                            "name": "cyber-audit-agent/ElectronTauriDesktopAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


DEFAULT_RULES: tuple[DesktopSecurityRule, ...] = (
    DesktopSecurityRule(
        rule_id="DESK-001",
        title="Electron nodeIntegration Enabled in Renderer Process",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_attack="T1059.007",
        description=(
            "Enabling `nodeIntegration`, `nodeIntegrationInWorker`, or `nodeIntegrationInSubFrames` "
            "exposes Node.js APIs (`child_process`, `fs`) directly to web content, turning any XSS into OS RCE."
        ),
        remediation="Set `nodeIntegration: false` and expose minimal vetted APIs via `contextBridge` in a preload script.",
        pattern=re.compile(
            r"(?i)\b(?:nodeIntegration|nodeIntegrationInWorker|nodeIntegrationInSubFrames)\s*:\s*true\b"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-002",
        title="Electron contextIsolation or OS Sandbox Disabled",
        severity="CRITICAL",
        cwe="CWE-693",
        mitre_attack="T1055",
        description=(
            "Disabling `contextIsolation` or `sandbox` lets compromised renderer scripts "
            "tamper with preload globals and escape the Chromium sandbox."
        ),
        remediation="Enforce `contextIsolation: true` and `sandbox: true` on every `BrowserWindow`.",
        pattern=re.compile(
            r"(?i)\b(?:contextIsolation|sandbox)\s*:\s*false\b"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-003",
        title="Electron webSecurity Disabled or Mixed-Content Execution Allowed",
        severity="HIGH",
        cwe="CWE-346",
        mitre_attack="T1557",
        description=(
            "Setting `webSecurity: false` or `allowRunningInsecureContent: true` disables "
            "Same-Origin Policy and permits MITM script injection over HTTP."
        ),
        remediation="Keep `webSecurity: true` and `allowRunningInsecureContent: false` in production.",
        pattern=re.compile(
            r"(?i)(?:\bwebSecurity\s*:\s*false\b|\ballowRunningInsecureContent\s*:\s*true\b)"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-004",
        title="Deprecated Electron enableRemoteModule Enabled",
        severity="HIGH",
        cwe="CWE-250",
        mitre_attack="T1059",
        description=(
            "Enabling `enableRemoteModule: true` exposes main-process objects directly to "
            "renderer contexts and widens the IPC attack surface."
        ),
        remediation="Disable `enableRemoteModule` and migrate to explicit `ipcMain.handle` channels with sender checks.",
        pattern=re.compile(
            r"(?i)\benableRemoteModule\s*:\s*true\b"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-005",
        title="Unsafe shell.openExternal() Invoked with Unvalidated URL/Input",
        severity="CRITICAL",
        cwe="CWE-78",
        mitre_attack="T1204",
        description=(
            "Passing untrusted IPC arguments or dynamic URLs directly into `shell.openExternal()` "
            "allows `file://`, `smb://`, or Windows URI-handler command execution."
        ),
        remediation="Parse URLs with `new URL()` and strictly allow only `https:` (and `mailto:` if needed).",
        pattern=re.compile(
            r"(?i)\bshell\.openExternal\s*\(\s*(?!['\"]https://)[^)\n]+\)"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-006",
        title="Unsafe IPC Handler Executing Shell Commands or Unvalidated Sender",
        severity="CRITICAL",
        cwe="CWE-78",
        mitre_attack="T1059",
        description=(
            "Running `exec()`/`execSync()`/`eval()` inside Electron `ipcMain` handlers or "
            "disabling IPC sender validation allows any compromised frame to execute arbitrary commands."
        ),
        remediation="Validate `event.senderFrame.url` origin and avoid shell execution in IPC handlers.",
        pattern=re.compile(
            r"(?i)(?:\bipcMain\.(?:on|handle)\s*\([^;\n]*(?:execSync|child_process\.exec|eval\s*\()|"
            r"\bipc_?validate_?sender\s*[:=]\s*false\b)"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-007",
        title="Electron TLS Certificate Verification Bypass",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        description=(
            "Ignoring certificate errors (`ignore-certificate-errors` switch or unconditionally "
            "accepting invalid certs in `certificate-error`) enables MITM compromise of desktop traffic."
        ),
        remediation="Remove `ignore-certificate-errors` and enforce strict OS certificate trust verification.",
        pattern=re.compile(
            r"(?i)(?:['\"]ignore-certificate-errors['\"]|"
            r"\bsetCertificateVerifyProc\s*\([^;\n]*callback\s*\(\s*0\s*\)|"
            r"\bon\s*\(\s*['\"]certificate-error['\"][^;\n]*callback\s*\(\s*true\s*\))"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-008",
        title="Tauri Over-Permissive Wildcard Scope or Disabled CSP",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre_attack="T1059",
        description=(
            "Configuring Tauri with `\"csp\": null`, `\"all\": true` on shell/allowlist, or "
            "wildcard filesystem scope `\"**\"` exposes full host filesystem and shell access to webviews."
        ),
        remediation="Define a strict Content Security Policy and least-privilege Tauri capabilities/scopes.",
        pattern=re.compile(
            r"(?i)(?:['\"]csp['\"]\s*:\s*null\b|"
            r"['\"](?:allowlist|shell)['\"]\s*:\s*\{\s*['\"]all['\"]\s*:\s*true\b|"
            r"['\"]scope['\"]\s*:\s*\[\s*['\"]\*\*['\"]\s*\])"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-009",
        title="Unsigned or Cleartext HTTP Desktop Auto-Updater",
        severity="CRITICAL",
        cwe="CWE-494",
        mitre_attack="T1195.002",
        description=(
            "Fetching desktop updates over cleartext `http://` or disabling update signature "
            "verification (`verifyUpdateCodeSignature: false`) allows MITM delivery of trojanized binaries."
        ),
        remediation="Serve updates exclusively over HTTPS and require cryptographic signature verification.",
        pattern=re.compile(
            r"(?i)(?:\bverifyUpdateCodeSignature\s*[:=]\s*false\b|"
            r"\ballow_?unsigned_?updates\s*[:=]\s*true\b|"
            r"\b(?:setFeedURL|update_?url|updater_?endpoint)\b[^;\n]{0,40}http://(?!localhost\b|127\.0\.0\.1\b))"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-010",
        title="Hardcoded Code-Signing or Notarization Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "Hardcoded `CSC_KEY_PASSWORD`, `APPLE_APP_SPECIFIC_PASSWORD`, or `TAURI_PRIVATE_KEY` "
            "in source code allows attackers to sign malicious releases with your developer identity."
        ),
        remediation="Store code-signing keys in CI secret vaults or HSM-backed signing services.",
        pattern=re.compile(
            r"(?i)\b(?:CSC_KEY_PASSWORD|WIN_CSC_KEY_PASSWORD|APPLE_APP_SPECIFIC_PASSWORD|"
            r"TAURI_PRIVATE_KEY|TAURI_KEY_PASSWORD)\s*[:=]\s*['\"]?[A-Za-z0-9_.:/+=-]{10,}['\"]?"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-011",
        title="Unrestricted Webview Navigation / Popups or Deep-Link Forwarding",
        severity="MEDIUM",
        cwe="CWE-601",
        mitre_attack="T1189",
        description=(
            "Enabling `<webview allowpopups>` or unrestricted navigation/deep-link forwarding "
            "allows untrusted external pages to inherit privileged desktop contexts."
        ),
        remediation="Block untrusted origins in `will-navigate` and `setWindowOpenHandler`, and sanitize deep links.",
        pattern=re.compile(
            r"(?i)(?:\ballowpopups\b|\ballow_?arbitrary_?navigation\s*[:=]\s*true\b|"
            r"\ballow_?arbitrary_?deep_?links\s*[:=]\s*true\b)"
        ),
    ),
    DesktopSecurityRule(
        rule_id="DESK-012",
        title="Electron DevTools or Remote Debugging Port Exposed in Production",
        severity="MEDIUM",
        cwe="CWE-489",
        mitre_attack="T1210",
        description=(
            "Leaving `remote-debugging-port` or `devTools: true` forced in production builds "
            "lets local processes attach to the renderer and inspect session tokens or execute JS."
        ),
        remediation="Disable `remote-debugging-port` and restrict `devTools` to development builds only.",
        pattern=re.compile(
            r"(?i)(?:['\"]remote-debugging-port['\"]|--remote-debugging-port=\d+|"
            r"\bforce_?devtools_?prod\s*[:=]\s*true\b)"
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
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".rs"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    if ext in {".py", ".yaml", ".yml", ".toml", ".env", ".sh"}:
        return stripped.startswith("#") or stripped.startswith("//")
    return False


def _score_and_grade(findings: Iterable[DesktopSecurityFinding]) -> tuple[int, str, dict[str, int]]:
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


class ElectronTauriDesktopAuditor:
    """Static Red Team auditor for Electron, Tauri, and cross-platform desktop apps."""

    def __init__(self, rules: Iterable[DesktopSecurityRule] = DEFAULT_RULES) -> None:
        self.rules: tuple[DesktopSecurityRule, ...] = tuple(rules)

    def audit_file(self, file_path: str | Path, root: Path | None = None) -> list[DesktopSecurityFinding]:
        path = Path(file_path)
        if not path.is_file():
            return []
        ext = path.suffix.lower()
        rel_path = str(path.relative_to(root)) if root else path.name
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        findings: list[DesktopSecurityFinding] = []
        seen_fingerprints: set[str] = set()
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            if _is_comment_line(raw_line, ext):
                continue
            for rule in self.rules:
                if rule.pattern.search(raw_line):
                    finding = DesktopSecurityFinding(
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

    def audit_path(self, target: str | Path) -> DesktopAuditReport:
        target_path = Path(target)
        findings: list[DesktopSecurityFinding] = []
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
        return DesktopAuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=findings,
            risk_score=score,
            grade=grade,
            severity_counts=counts,
        )
