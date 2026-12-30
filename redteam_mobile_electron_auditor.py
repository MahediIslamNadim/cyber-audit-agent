"""RT-37: Mobile, Electron & Cross-Platform App Security Auditor.

Offline, pure-stdlib static security auditor for Electron desktop apps, Android
(Manifest/Kotlin/Java), iOS (Info.plist/Swift), and React Native / Capacitor /
Flutter hybrid mobile codebases.

Rules:
    MOB-001 (Critical): Electron RCE risk — nodeIntegration / disabled contextIsolation/sandbox (CWE-94)
    MOB-002 (High):     Cleartext traffic / ATS bypass / Electron webSecurity disabled (CWE-319)
    MOB-003 (High):     Android debuggable or full backup enabled in manifest (CWE-489)
    MOB-004 (High):     Insecure Mobile WebView universal file access or mixed content (CWE-749)
    MOB-005 (High):     Exported Android service/receiver/provider without permission guard (CWE-926)
    MOB-006 (Medium):   Plaintext sensitive data stored in AsyncStorage/SharedPreferences/UserDefaults (CWE-312)
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_FILE_BYTES = 1_000_000  # 1 MB bounded read

SUPPORTED_EXTENSIONS = {
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".mjs",
    ".cjs",
    ".xml",
    ".plist",
    ".java",
    ".kt",
    ".kts",
    ".swift",
    ".m",
    ".mm",
    ".dart",
    ".json",
    ".yaml",
    ".yml",
    ".gradle",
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
    "Pods",
    ".gradle",
    "DerivedData",
}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

# Redact literal secret/token/password values in snippets
_SECRET_REDACT_RE = re.compile(
    r"""(?i)((?:password|passwd|secret|api_key|token|jwt|private_key)["']?\s*[,:=]\s*["'])([^"']{4,})(["'])"""
)


def _redact_snippet(line: str, max_len: int = 180) -> str:
    """Trim and redact literal secrets in code snippets."""
    cleaned = _SECRET_REDACT_RE.sub(r"\1[REDACTED]\3", line.strip())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


@dataclass
class MobileElectronFinding:
    """Represents a single Mobile or Electron security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    snippet: str
    remediation: str
    category: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class MobileElectronAuditReport:
    """Aggregated Mobile, Electron & Cross-Platform App security audit report."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: List[MobileElectronFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            sev = finding.severity.lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHTS.get(f.severity.lower(), 0) for f in self.findings)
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

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# Mobile, Electron & Cross-Platform App Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned} (Skipped: {self.files_skipped})",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(Critical: {counts['critical']}, High: {counts['high']}, "
                f"Medium: {counts['medium']}, Low: {counts['low']})"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No Mobile or Electron security misconfigurations detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | Location | Title |",
                "|------|----------|-----|----------|-------|",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | {f.severity.upper()} | {f.cwe} | {loc} | {f.title} |"
            )
        return "\n".join(lines)


# Compiled rule definitions:
# (rule_id, title, severity, cwe, mitre_attack, category, remediation, patterns)
_RULE_DEFINITIONS: List[Tuple[str, str, str, str, str, str, str, List[re.Pattern[str]]]] = [
    (
        "MOB-001",
        "Electron BrowserWindow Isolation or Sandbox Disabled (RCE Risk)",
        "critical",
        "CWE-94",
        "T1059",
        "electron-isolation",
        (
            "Enable contextIsolation: true and sandbox: true, and disable "
            "nodeIntegration and enableRemoteModule in Electron webPreferences; "
            "expose only minimal APIs via contextBridge in preload scripts."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:nodeIntegration|nodeIntegrationInWorker|nodeIntegrationInSubFrames|enableRemoteModule)["']?\s*[:=]\s*true\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:contextIsolation|sandbox)["']?\s*[:=]\s*false\b"""
            ),
        ],
    ),
    (
        "MOB-002",
        "Cleartext Traffic, ATS Bypass, or Electron webSecurity Disabled",
        "high",
        "CWE-319",
        "T1557",
        "mobile-transport-tls",
        (
            "Keep Electron webSecurity: true, enforce HTTPS with Android "
            "usesCleartextTraffic='false', and disable NSAllowsArbitraryLoads in iOS ATS."
        ),
        [
            re.compile(
                r"""(?i)["']?webSecurity["']?\s*[:=]\s*false\b"""
            ),
            re.compile(
                r"""(?i)["']?allowRunningInsecureContent["']?\s*[:=]\s*true\b"""
            ),
            re.compile(
                r"""(?i)\b(?:android:usesCleartextTraffic|cleartextTrafficPermitted)\s*=\s*["']true["']"""
            ),
            re.compile(
                r"""(?i)ignore-certificate-errors"""
            ),
        ],
    ),
    (
        "MOB-003",
        "Android Debuggable or Unencrypted Backup Enabled in Manifest",
        "high",
        "CWE-489",
        "T1407",
        "android-manifest-hardening",
        (
            "Set android:debuggable='false' and android:allowBackup='false' "
            "(or configure strict fullBackupContent exclusions) for release builds."
        ),
        [
            re.compile(
                r"""(?i)\bandroid:debuggable\s*=\s*["']true["']"""
            ),
            re.compile(
                r"""(?i)\bandroid:allowBackup\s*=\s*["']true["']"""
            ),
        ],
    ),
    (
        "MOB-004",
        "Insecure Mobile WebView Universal File Access or Mixed Content",
        "high",
        "CWE-749",
        "T1635",
        "mobile-webview",
        (
            "Disable universal/file URL access in WebViews, avoid mixedContentMode='always', "
            "and restrict JavaScript bridges to trusted origins."
        ),
        [
            re.compile(
                r"""(?i)\b(?:setAllowUniversalAccessFromFileURLs|setAllowFileAccessFromFileURLs)\s*\(\s*true\s*\)"""
            ),
            re.compile(
                r"""(?i)\ballowUniversalAccessFromFileURLs\s*[:=]\s*\{?\s*true\b"""
            ),
            re.compile(
                r"""(?i)\bmixedContentMode\s*[:=]\s*["']always["']"""
            ),
        ],
    ),
    (
        "MOB-005",
        "Exported Android Service, Receiver, or Provider Without Permission Guard",
        "high",
        "CWE-926",
        "T1409",
        "android-ipc-exposure",
        (
            "Set android:exported='false' for internal components, or require a "
            "signature-level android:permission on intentionally exported IPC components."
        ),
        [
            re.compile(
                r"""(?i)<\s*(?:service|receiver|provider)\b(?![^>]*\bandroid:permission\s*=)[^>]*\bandroid:exported\s*=\s*["']true["']"""
            ),
        ],
    ),
    (
        "MOB-006",
        "Plaintext Sensitive Credentials Stored in Unencrypted Mobile Storage",
        "medium",
        "CWE-312",
        "T1409",
        "mobile-insecure-storage",
        (
            "Store tokens, secrets, and passwords in hardware-backed secure storage "
            "(iOS Keychain, Android EncryptedSharedPreferences/Keystore, or Expo SecureStore) "
            "instead of AsyncStorage, SharedPreferences, or UserDefaults."
        ),
        [
            re.compile(
                r"""(?i)\b(?:AsyncStorage\.setItem|UserDefaults\.standard\.set|SharedPreferences[^\n]{0,30}\.putString)\s*\([^)]*["'][^"']*(?:token|password|passwd|secret|api_key|jwt|private_key)[^"']*["']"""
            ),
        ],
    ),
]

# Multi-line plist pattern for iOS NSAllowsArbitraryLoads -> <true/>
_IOS_ATS_RE = re.compile(
    r"""<key>\s*NSAllowsArbitraryLoads\s*</key>\s*<true\s*/>""",
    re.IGNORECASE,
)


class MobileElectronAuditor:
    """Static auditor for Mobile (Android/iOS/React Native) and Electron apps."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def scan_text(self, content: str, source_name: str = "<memory>") -> List[MobileElectronFinding]:
        """Scan raw text content for Mobile and Electron security misconfigurations."""
        findings: List[MobileElectronFinding] = []
        lines = content.splitlines()

        for line_no, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", "<!--")):
                continue

            for (
                rule_id,
                title,
                severity,
                cwe,
                mitre,
                category,
                remediation,
                patterns,
            ) in _RULE_DEFINITIONS:
                for pat in patterns:
                    if pat.search(raw_line):
                        findings.append(
                            MobileElectronFinding(
                                rule_id=rule_id,
                                title=title,
                                severity=severity,
                                cwe=cwe,
                                mitre_attack=mitre,
                                file_path=source_name,
                                line_number=line_no,
                                snippet=_redact_snippet(raw_line),
                                remediation=remediation,
                                category=category,
                            )
                        )
                        break

        # Multi-line iOS Info.plist ATS check
        for match in _IOS_ATS_RE.finditer(content):
            line_no = content.count("\n", 0, match.start()) + 1
            findings.append(
                MobileElectronFinding(
                    rule_id="MOB-002",
                    title="iOS App Transport Security (NSAllowsArbitraryLoads) Disabled",
                    severity="high",
                    cwe="CWE-319",
                    mitre_attack="T1557",
                    file_path=source_name,
                    line_number=line_no,
                    snippet="<key>NSAllowsArbitraryLoads</key><true/>",
                    remediation=(
                        "Remove NSAllowsArbitraryLoads=true from Info.plist and enforce "
                        "TLS 1.2+ with scoped NSExceptionDomains only if strictly required."
                    ),
                    category="mobile-transport-tls",
                )
            )

        return findings

    def scan_file(self, file_path: str | Path) -> MobileElectronAuditReport:
        """Scan a single file and return a MobileElectronAuditReport."""
        path = Path(file_path)
        report = MobileElectronAuditReport(target=str(path))
        if not path.is_file():
            report.files_skipped += 1
            return report

        try:
            if path.stat().st_size > self.max_file_bytes:
                report.files_skipped += 1
                return report
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            report.files_skipped += 1
            return report

        report.files_scanned += 1
        report.findings.extend(self.scan_text(content, source_name=str(path)))
        return report

    def scan_directory(
        self,
        root_dir: str | Path,
        extensions: Optional[Sequence[str]] = None,
    ) -> MobileElectronAuditReport:
        """Recursively scan a directory for Mobile and Electron vulnerabilities."""
        root = Path(root_dir)
        report = MobileElectronAuditReport(target=str(root))
        allowed_exts = (
            {e.lower() for e in extensions} if extensions is not None else SUPPORTED_EXTENSIONS
        )

        if not root.is_dir():
            return report

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                ext = fpath.suffix.lower()
                if ext not in allowed_exts:
                    continue
                try:
                    if fpath.stat().st_size > self.max_file_bytes:
                        report.files_skipped += 1
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    report.files_skipped += 1
                    continue

                report.files_scanned += 1
                rel = str(fpath.relative_to(root))
                report.findings.extend(self.scan_text(content, source_name=rel))

        return report


def run_mobile_electron_audit(target: str | Path) -> MobileElectronAuditReport:
    """Convenience entrypoint to audit a file or directory."""
    path = Path(target)
    auditor = MobileElectronAuditor()
    if path.is_file():
        return auditor.scan_file(path)
    return auditor.scan_directory(path)
