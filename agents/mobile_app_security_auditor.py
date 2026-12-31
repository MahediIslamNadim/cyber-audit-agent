"""RT-62: Mobile App (Android / iOS / Cross-Platform) Security Auditor.

Deterministic static Red Team auditor aligned with OWASP MASVS & MITRE ATT&CK
Mobile for Android (AndroidManifest.xml, network_security_config.xml,
build.gradle / build.gradle.kts, Java/Kotlin), iOS (Info.plist, *.entitlements,
Swift/ObjC), and cross-platform mobile configs (Capacitor, React Native).
Detects debuggable builds, unprotected exported components, cleartext HTTP
traffic / ATS bypasses, broken TLS validation / WebView JS-file bridges,
ADB allowBackup exposure, hardcoded signing/API secrets, insecure local storage,
disabled release minification, and high-risk entitlements/permissions.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Sequence, Tuple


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
    ".gradle",
    "Pods",
    "DerivedData",
    ".tox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:storePassword|keyPassword|api[_-]?key|secret[_-]?key|client[_-]?secret|signing[_-]?key)\s*[:=\s]\s*["\']?)([^\s"\';,<>]{4,})(["\']?)'
    r'|(AIza[0-9A-Za-z\-_]{16,}|sk_live_[0-9A-Za-z]{12,})',
    re.IGNORECASE,
)


@dataclass
class MobileRule:
    """Metadata for a single mobile security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class MobileFinding:
    """A single deduplicated mobile application security finding."""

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
class MobileAuditReport:
    """Aggregated mobile application security audit report."""

    target: str
    scanned_files: int
    findings: List[MobileFinding] = field(default_factory=list)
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
            "# Mobile App (Android / iOS) Security Audit Report (RT-62)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No mobile application security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "## Findings",
                "",
                "| Rule | Severity | CWE | MITRE | Location | Evidence |",
                "|------|----------|-----|-------|----------|----------|",
            ]
        )
        for f in self.findings:
            ev = f.evidence.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | {f.mitre_attack} | "
                f"`{f.file_path}:{f.line_number}` | `{ev}` |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rule_map: Dict[str, MobileRule] = {r.rule_id: r for r in MOBILE_RULES}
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
                        "tags": [f.cwe, f.mitre_attack, f.category],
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
                            "name": "cyber-audit-agent-mobile-auditor",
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


MOBILE_RULES: Tuple[MobileRule, ...] = (
    MobileRule(
        rule_id="MOB-001",
        title="Debuggable Mobile Build Enabled",
        severity="CRITICAL",
        cwe="CWE-489",
        mitre_attack="T1407",
        category="Build Hardening",
        description=(
            "android:debuggable=\"true\" or debuggable true in release builds allows "
            "attackers to attach debuggers, dump memory, and execute arbitrary code "
            "within the app sandbox."
        ),
        remediation=(
            "Remove android:debuggable=\"true\" from AndroidManifest.xml and ensure "
            "release buildTypes set debuggable false."
        ),
    ),
    MobileRule(
        rule_id="MOB-002",
        title="Unprotected Exported Android Component",
        severity="CRITICAL",
        cwe="CWE-926",
        mitre_attack="T1406",
        category="IPC & Components",
        description=(
            "An Android activity, service, broadcast receiver, or content provider is "
            "marked android:exported=\"true\" without an enforcing android:permission, "
            "allowing unauthorized local apps to invoke or read sensitive data."
        ),
        remediation=(
            "Set android:exported=\"false\" unless external access is required; if "
            "exported, enforce signature-level android:permission and validate intents."
        ),
    ),
    MobileRule(
        rule_id="MOB-003",
        title="Cleartext HTTP Traffic Permitted (ATS / Network Security Bypass)",
        severity="CRITICAL",
        cwe="CWE-319",
        mitre_attack="T1439",
        category="Network Security",
        description=(
            "Permitting cleartext traffic via android:usesCleartextTraffic=\"true\", "
            "cleartextTrafficPermitted=\"true\", or iOS NSAllowsArbitraryLoads=true "
            "exposes credentials and API payloads to network interception."
        ),
        remediation=(
            "Disable cleartext traffic (usesCleartextTraffic=\"false\"), remove "
            "NSAllowsArbitraryLoads, and enforce HTTPS/TLS 1.2+ across all endpoints."
        ),
    ),
    MobileRule(
        rule_id="MOB-004",
        title="TLS Certificate Validation or Hostname Verification Bypassed",
        severity="CRITICAL",
        cwe="CWE-295",
        mitre_attack="T1439",
        category="Network Security",
        description=(
            "Calling handler.proceed() in onReceivedSslError, using "
            "ALLOW_ALL_HOSTNAME_VERIFIER, TrustAllCerts, or disabling iOS domain "
            "validation enables trivial MITM attacks."
        ),
        remediation=(
            "Never ignore SSL errors in WebView or HTTP clients; rely on platform "
            "trust stores and implement certificate/SPKI pinning for high-risk APIs."
        ),
    ),
    MobileRule(
        rule_id="MOB-005",
        title="Unsafe WebView File Access or JavaScript Bridge Exposure",
        severity="CRITICAL",
        cwe="CWE-749",
        mitre_attack="T1406",
        category="WebView Security",
        description=(
            "Enabling setAllowUniversalAccessFromFileURLs(true), "
            "setAllowFileAccessFromFileURLs(true), or exposing addJavascriptInterface "
            "with untrusted content permits local file theft and RCE."
        ),
        remediation=(
            "Disable file URL universal/file access in WebView settings and restrict "
            "addJavascriptInterface strictly to trusted HTTPS origins."
        ),
    ),
    MobileRule(
        rule_id="MOB-006",
        title="Android ADB Backup Enabled (allowBackup=true)",
        severity="HIGH",
        cwe="CWE-530",
        mitre_attack="T1409",
        category="Data Protection",
        description=(
            "android:allowBackup=\"true\" permits extraction of application private "
            "databases, SharedPreferences, and session tokens via adb backup."
        ),
        remediation=(
            "Set android:allowBackup=\"false\" in AndroidManifest.xml or define strict "
            "fullBackupContent / dataExtractionRules excluding sensitive files."
        ),
    ),
    MobileRule(
        rule_id="MOB-007",
        title="Hardcoded Signing Password or Mobile API Secret",
        severity="HIGH",
        cwe="CWE-798",
        mitre_attack="T1522",
        category="Secrets Management",
        description=(
            "Hardcoding keystore storePassword/keyPassword or live API keys (AIza..., "
            "sk_live_...) in Gradle, plist, or resource files exposes secrets to "
            "anyone who decompiles the APK/IPA or reads the repo."
        ),
        remediation=(
            "Load signing credentials from CI environment variables or a secret vault, "
            "and never embed private API keys in mobile client binaries."
        ),
    ),
    MobileRule(
        rule_id="MOB-008",
        title="Insecure Local Storage or World-Readable File Mode",
        severity="HIGH",
        cwe="CWE-312",
        mitre_attack="T1409",
        category="Data Protection",
        description=(
            "Using MODE_WORLD_READABLE, MODE_WORLD_WRITEABLE, iOS "
            "kSecAttrAccessibleAlways, or NSFileProtectionNone exposes sensitive "
            "app data to other apps or locked-device extraction."
        ),
        remediation=(
            "Use MODE_PRIVATE with EncryptedSharedPreferences / Android Keystore, and "
            "kSecAttrAccessibleWhenUnlockedThisDeviceOnly / NSFileProtectionComplete on iOS."
        ),
    ),
    MobileRule(
        rule_id="MOB-009",
        title="Unverified Deep Link / WebView Mixed Content Enabled",
        severity="HIGH",
        cwe="CWE-939",
        mitre_attack="T1417",
        category="Deep Links & Content",
        description=(
            "Allowing MIXED_CONTENT_ALWAYS_ALLOW or unverified http/https intent "
            "filters exposes users to link hijacking and active content injection."
        ),
        remediation=(
            "Use MIXED_CONTENT_NEVER_ALLOW and enable android:autoVerify=\"true\" with "
            "Digital Asset Links / Apple Universal Links."
        ),
    ),
    MobileRule(
        rule_id="MOB-010",
        title="Release Code Minification / Obfuscation Disabled",
        severity="MEDIUM",
        cwe="CWE-693",
        mitre_attack="T1406",
        category="Build Hardening",
        description=(
            "Setting minifyEnabled false or isMinifyEnabled = false leaves symbols "
            "and business logic un-obfuscated, simplifying reverse engineering."
        ),
        remediation=(
            "Enable R8/ProGuard minification (minifyEnabled true, shrinkResources true) "
            "for all release builds."
        ),
    ),
    MobileRule(
        rule_id="MOB-011",
        title="Sensitive Data Logged in Mobile Debug Logs",
        severity="MEDIUM",
        cwe="CWE-200",
        mitre_attack="T1417",
        category="Information Disclosure",
        description=(
            "Logging tokens, passwords, OTPs, or secrets via Android Log.d/Log.v or "
            "iOS NSLog/print leaks credentials to system logcat or device consoles."
        ),
        remediation=(
            "Strip debug logging in release builds via ProGuard/R8 rules and never log "
            "credentials, tokens, or PII."
        ),
    ),
    MobileRule(
        rule_id="MOB-012",
        title="High-Risk Mobile Permission or Debug Entitlement Enabled",
        severity="HIGH",
        cwe="CWE-250",
        mitre_attack="T1404",
        category="Permissions & Entitlements",
        description=(
            "Requesting high-abuse permissions (BIND_ACCESSIBILITY_SERVICE, "
            "REQUEST_INSTALL_PACKAGES, SYSTEM_ALERT_WINDOW, READ_SMS) or enabling "
            "iOS com.apple.security.get-task-allow widens post-compromise impact."
        ),
        remediation=(
            "Apply least privilege: remove unneeded dangerous permissions and ensure "
            "get-task-allow is false in production iOS entitlements."
        ),
    ),
)

_RULE_BY_ID: Dict[str, MobileRule] = {r.rule_id: r for r in MOBILE_RULES}

_MOBILE_FILENAME_HINTS = (
    "androidmanifest.xml",
    "network_security_config.xml",
    "build.gradle",
    "info.plist",
    "capacitor.config",
    "strings.xml",
    "proguard",
)

_MOBILE_EXTENSIONS = {
    ".xml",
    ".gradle",
    ".kts",
    ".plist",
    ".entitlements",
    ".java",
    ".kt",
    ".swift",
    ".m",
    ".mm",
    ".json",
}

_RE_DEBUGGABLE = re.compile(
    r'(?:android:debuggable\s*=\s*["\']true["\']|\bdebuggable\s*(?:=|\s)\s*true\b|\bisDebuggable\s*=\s*true\b)',
    re.IGNORECASE,
)

_RE_CLEARTEXT = re.compile(
    r'(?:android:usesCleartextTraffic\s*=\s*["\']true["\']|'
    r'cleartextTrafficPermitted\s*=\s*["\']true["\']|'
    r'"cleartext"\s*:\s*true)',
    re.IGNORECASE,
)

_RE_TLS_BYPASS = re.compile(
    r'(?:\bhandler\.proceed\s*\(\s*\)|\bALLOW_ALL_HOSTNAME_VERIFIER\b|'
    r'\bTrustAllCerts\b|\bNullHostnameVerifier\b|'
    r'\bvalidatesDomainName\s*=\s*false\b|\bserverTrustEvaluationDisabled\b)',
    re.IGNORECASE,
)

_RE_WEBVIEW_UNSAFE = re.compile(
    r'(?:\bsetAllowUniversalAccessFromFileURLs\s*\(\s*true\s*\)|'
    r'\bsetAllowFileAccessFromFileURLs\s*\(\s*true\s*\)|'
    r'\ballowUniversalAccessFromFileURLs\s*=\s*true\b|'
    r'\baddJavascriptInterface\s*\()',
    re.IGNORECASE,
)

_RE_ALLOW_BACKUP = re.compile(
    r'android:allowBackup\s*=\s*["\']true["\']',
    re.IGNORECASE,
)

_RE_HARDCODED_SECRET = re.compile(
    r'(?:(?:storePassword|keyPassword)\s*(?:=|\s)\s*["\'][^"\']{4,}["\']|'
    r'AIza[0-9A-Za-z\-_]{20,}|'
    r'sk_live_[0-9A-Za-z]{16,})',
)

_RE_INSECURE_STORAGE = re.compile(
    r'(?:\bMODE_WORLD_READABLE\b|\bMODE_WORLD_WRITEABLE\b|'
    r'\bkSecAttrAccessibleAlways(?:ThisDeviceOnly)?\b|'
    r'\bNSFileProtectionNone\b)',
)

_RE_MIXED_CONTENT = re.compile(
    r'\bMIXED_CONTENT_ALWAYS_ALLOW\b',
)

_RE_MINIFY_OFF = re.compile(
    r'(?:\bminifyEnabled\s+false\b|\bisMinifyEnabled\s*=\s*false\b)',
    re.IGNORECASE,
)

_RE_SENSITIVE_LOG = re.compile(
    r'(?:\bLog\.[dviwe]\s*\(|\bNSLog\s*\(|\bprint\s*\()[^\n]*'
    r'\b(?:password|passwd|token|secret|api[_-]?key|bearer|authorization|otp)\b',
    re.IGNORECASE,
)

_RE_DANGEROUS_PERM = re.compile(
    r'\b(?:BIND_ACCESSIBILITY_SERVICE|REQUEST_INSTALL_PACKAGES|SYSTEM_ALERT_WINDOW|'
    r'READ_SMS|RECEIVE_SMS|WRITE_SETTINGS)\b',
)


def redact_evidence(text: str, max_len: int = 160) -> str:
    """Redact embedded credentials/tokens from evidence lines."""
    def _repl(match: re.Match[str]) -> str:
        if match.group(1):
            return f"{match.group(1)}***REDACTED***{match.group(3)}"
        return "***REDACTED_KEY***"

    redacted = SECRET_REDACT_REGEX.sub(_repl, text.strip())
    if len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped
        or stripped.startswith("//")
        or stripped.startswith("<!--")
        or stripped.startswith("#")
    )


def _is_mobile_candidate(path: Path) -> bool:
    name_lower = path.name.lower()
    if any(hint in name_lower for hint in _MOBILE_FILENAME_HINTS):
        return True
    if path.suffix.lower() in {".plist", ".entitlements", ".gradle", ".kts", ".kt", ".swift"}:
        return True
    full_lower = str(path).lower()
    if any(seg in full_lower for seg in ("android", "ios", "mobile", "res/xml", "app/src")):
        return path.suffix.lower() in _MOBILE_EXTENSIONS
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


class MobileAppSecurityAuditor:
    """Static Red Team auditor for Android, iOS, and cross-platform mobile apps."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _make_finding(
        self, rule_id: str, file_path: str, line_number: int, evidence: str
    ) -> MobileFinding:
        rule = _RULE_BY_ID[rule_id]
        return MobileFinding(
            rule_id=rule.rule_id,
            title=rule.title,
            severity=rule.severity,
            cwe=rule.cwe,
            mitre_attack=rule.mitre_attack,
            category=rule.category,
            file_path=file_path,
            line_number=line_number,
            evidence=redact_evidence(evidence),
            remediation=rule.remediation,
        )

    def audit_content(
        self, content: str, file_path: str = "AndroidManifest.xml"
    ) -> List[MobileFinding]:
        """Audit a single mobile config or source file and return deduplicated findings."""
        findings: List[MobileFinding] = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue

            if _RE_DEBUGGABLE.search(line):
                findings.append(self._make_finding("MOB-001", file_path, idx, line))

            if _RE_CLEARTEXT.search(line):
                findings.append(self._make_finding("MOB-003", file_path, idx, line))

            if _RE_TLS_BYPASS.search(line):
                findings.append(self._make_finding("MOB-004", file_path, idx, line))

            if _RE_WEBVIEW_UNSAFE.search(line):
                findings.append(self._make_finding("MOB-005", file_path, idx, line))

            if _RE_ALLOW_BACKUP.search(line):
                findings.append(self._make_finding("MOB-006", file_path, idx, line))

            if _RE_HARDCODED_SECRET.search(line):
                findings.append(self._make_finding("MOB-007", file_path, idx, line))

            if _RE_INSECURE_STORAGE.search(line):
                findings.append(self._make_finding("MOB-008", file_path, idx, line))

            if _RE_MIXED_CONTENT.search(line):
                findings.append(self._make_finding("MOB-009", file_path, idx, line))

            if _RE_MINIFY_OFF.search(line):
                findings.append(self._make_finding("MOB-010", file_path, idx, line))

            if _RE_SENSITIVE_LOG.search(line):
                findings.append(self._make_finding("MOB-011", file_path, idx, line))

            if _RE_DANGEROUS_PERM.search(line):
                findings.append(self._make_finding("MOB-012", file_path, idx, line))

        # Multi-line XML / Plist checks
        findings.extend(self._check_exported_android_components(content, file_path))
        findings.extend(self._check_ios_plist_keys(lines, file_path))

        return self._deduplicate(findings)

    def _check_exported_android_components(
        self, content: str, file_path: str
    ) -> List[MobileFinding]:
        """Detect exported Android components missing android:permission."""
        findings: List[MobileFinding] = []
        tag_pattern = re.compile(
            r"<(activity|service|receiver|provider)\b([^>]*)>",
            re.IGNORECASE | re.DOTALL,
        )
        for match in tag_pattern.finditer(content):
            tag_name = match.group(1)
            attrs = match.group(2)
            if not re.search(r'android:exported\s*=\s*["\']true["\']', attrs, re.IGNORECASE):
                continue
            if re.search(r'android:permission\s*=\s*["\'][^"\']+["\']', attrs, re.IGNORECASE):
                continue
            # Skip launcher MAIN activity (standard app entrypoint)
            after = content[match.end() : match.end() + 300]
            if tag_name.lower() == "activity" and "android.intent.action.MAIN" in after:
                continue
            line_num = content.count("\n", 0, match.start()) + 1
            snippet = f"<{tag_name} {' '.join(attrs.split())[:100]}>"
            findings.append(self._make_finding("MOB-002", file_path, line_num, snippet))
        return findings

    def _check_ios_plist_keys(
        self, lines: Sequence[str], file_path: str
    ) -> List[MobileFinding]:
        """Detect iOS Info.plist / entitlements insecure boolean keys."""
        findings: List[MobileFinding] = []
        for idx, line in enumerate(lines, start=1):
            next_line = lines[idx] if idx < len(lines) else ""
            if "<key>NSAllowsArbitraryLoads</key>" in line and "<true/>" in next_line:
                findings.append(
                    self._make_finding(
                        "MOB-003",
                        file_path,
                        idx,
                        "NSAllowsArbitraryLoads -> <true/>",
                    )
                )
            if "<key>com.apple.security.get-task-allow</key>" in line and "<true/>" in next_line:
                findings.append(
                    self._make_finding(
                        "MOB-012",
                        file_path,
                        idx,
                        "com.apple.security.get-task-allow -> <true/>",
                    )
                )
        return findings

    def _deduplicate(self, findings: List[MobileFinding]) -> List[MobileFinding]:
        seen = set()
        unique: List[MobileFinding] = []
        for f in findings:
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                unique.append(f)
        return unique

    def audit_directory(self, target_dir: str | os.PathLike[str]) -> MobileAuditReport:
        """Recursively scan a directory for mobile manifests, configs, and source files."""
        root = Path(target_dir)
        all_findings: List[MobileFinding] = []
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
                    if not _is_mobile_candidate(fpath):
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
        self, target: str, scanned_files: int, findings: List[MobileFinding]
    ) -> MobileAuditReport:
        unique = self._deduplicate(findings)
        raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in unique)
        risk_score = min(100, raw_score)
        grade = _compute_grade(risk_score)

        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in unique:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return MobileAuditReport(
            target=target,
            scanned_files=scanned_files,
            findings=unique,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_mobile_app(target: str | os.PathLike[str]) -> MobileAuditReport:
    """Convenience entrypoint to audit a mobile app file or directory."""
    return MobileAppSecurityAuditor().audit_directory(target)
