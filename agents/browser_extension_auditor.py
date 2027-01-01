"""RT-75: Browser Extension (Manifest V2/V3) & Client-Side Sandbox Security Auditor.

Deterministic static Red Team auditor for Chrome, Edge, Firefox, and Safari
WebExtension bundles (`manifest.json`, background service workers, content
scripts, popup/options HTML pages, and extension JS/TS modules). Detects:
- EXT-001: Overly broad host permissions (`<all_urls>`, `*://*/*`, `http://*/*`)
- EXT-002: Deprecated Manifest V2 (`"manifest_version": 2`)
- EXT-003: Weak extension Content Security Policy (`unsafe-eval`, `unsafe-inline`, HTTP/wildcard)
- EXT-004: Wildcard `web_accessible_resources` exposure to all origins
- EXT-005: Overly permissive `externally_connectable` origin patterns
- EXT-006: High-risk privileged extension permissions (`debugger`, `nativeMessaging`, `cookies`, etc.)
- EXT-007: Dynamic code execution (`eval`, `new Function`, `tabs.executeScript({code: ...})`)
- EXT-008: Unsafe DOM sink injection (`innerHTML`, `outerHTML`, `document.write`, `insertAdjacentHTML`)
- EXT-009: Unvalidated `onMessageExternal` listener or wildcard `postMessage(..., "*")`
- EXT-010: Hardcoded API keys, OAuth client secrets, or bearer tokens in client bundle
- EXT-011: Sensitive credentials or tokens persisted in plaintext `localStorage` / `chrome.storage`
- EXT-012: Remotely hosted script loading (`<script src="http(s)://...">` or `importScripts("http(s)://...")`)
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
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
    ".next",
    "out",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SCRIPT_EXTENSIONS = {".js", ".ts", ".mjs", ".cjs", ".jsx", ".tsx"}
HTML_EXTENSIONS = {".html", ".htm"}

BROAD_HOST_PATTERNS = {
    "<all_urls>",
    "*://*/*",
    "http://*/*",
    "https://*/*",
    "*://*/",
    "http://*",
    "https://*",
    "file:///*",
}

HIGH_RISK_PERMISSIONS = {
    "debugger",
    "nativeMessaging",
    "proxy",
    "webRequestBlocking",
    "cookies",
    "management",
    "privacy",
    "clipboardRead",
    "browsingData",
    "pageCapture",
    "desktopCapture",
}

SECRET_REDACT_REGEX = re.compile(
    r'((?:api[_-]?key|client[_-]?secret|oauth[_-]?secret|access[_-]?token|bearer[_-]?token|secret[_-]?key|auth[_-]?token)\s*[:=]\s*["\']?)([^"\'\s,;]{8,})(["\']?)'
    r'|(Bearer\s+)([A-Za-z0-9._\-]{16,})',
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = re.compile(
    r"^(?:your[_-]?.*|example[_-]?.*|placeholder.*|changeme.*|dummy.*|test[_-]?key.*|xxx+|\*+|replace[_-]?me.*|todo.*)$",
    re.IGNORECASE,
)


@dataclass
class BrowserExtensionRule:
    """Metadata for a single Browser Extension security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class BrowserExtensionFinding:
    """A single deduplicated Browser Extension security finding."""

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
class BrowserExtensionAuditReport:
    """Aggregated Browser Extension security audit report."""

    target: str
    scanned_files: int
    findings: List[BrowserExtensionFinding]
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
            "# Browser Extension Security Audit Report (RT-75)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No browser extension security findings detected.")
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
                            "name": "cyber-audit-agent/browser-extension-auditor",
                            "version": "1.0.0",
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: List[BrowserExtensionRule] = [
    BrowserExtensionRule(
        rule_id="EXT-001",
        title="Overly Broad Host Permissions",
        severity="HIGH",
        cwe="CWE-250",
        mitre_attack="T1176",
        category="Permissions & Least Privilege",
        description=(
            "Extension requests wildcard host permissions such as `<all_urls>`, `*://*/*`, "
            "or `https://*/*`, granting full DOM and session access across every visited site."
        ),
        remediation=(
            "Restrict `host_permissions` and `content_scripts.matches` to explicit origin "
            "allowlists, or use `activeTab` / `optional_host_permissions` requested on demand."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-002",
        title="Deprecated Manifest V2 Configuration",
        severity="HIGH",
        cwe="CWE-693",
        mitre_attack="T1176",
        category="Manifest Hardening",
        description=(
            "Extension uses deprecated Manifest V2 (`manifest_version: 2`), which lacks "
            "MV3 service-worker isolation, strict CSP defaults, and remote-code execution bans."
        ),
        remediation=(
            "Migrate the extension manifest to `"
            '"manifest_version": 3`, replace persistent background pages with service workers, '
            "and adopt `declarativeNetRequest`."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-003",
        title="Weak Extension Content Security Policy (CSP)",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_attack="T1059.007",
        category="CSP & Sandbox Isolation",
        description=(
            "Extension `content_security_policy` allows `unsafe-eval`, `unsafe-inline`, "
            "wildcard origins (`*`), or insecure `http://` script sources, enabling XSS or "
            "arbitrary script execution in privileged extension pages."
        ),
        remediation=(
            "Enforce a strict MV3 CSP such as `script-src 'self'; object-src 'self'` with "
            "no `unsafe-eval`, `unsafe-inline`, or remote script origins."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-004",
        title="Wildcard web_accessible_resources Exposure",
        severity="HIGH",
        cwe="CWE-200",
        mitre_attack="T1176",
        category="Cross-Origin Exposure",
        description=(
            "`web_accessible_resources` exposes extension assets to `<all_urls>` or `*://*/*`, "
            "allowing any malicious website to fingerprint the extension or abuse internal pages."
        ),
        remediation=(
            "Scope `web_accessible_resources.matches` to exact trusted origins and enable "
            "`use_dynamic_url: true` in Manifest V3 where supported."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-005",
        title="Overly Permissive externally_connectable Origins",
        severity="CRITICAL",
        cwe="CWE-346",
        mitre_attack="T1176",
        category="Cross-Origin Messaging",
        description=(
            "`externally_connectable` accepts wildcard or insecure HTTP origins (`<all_urls>`, "
            "`*://*/*`, `http://`, or `ids: [\"*\"]`), letting untrusted web pages or extensions "
            "invoke privileged background handlers."
        ),
        remediation=(
            "Restrict `externally_connectable.matches` to specific HTTPS domains you control "
            "and pin explicit extension IDs instead of `\"*\"`."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-006",
        title="High-Risk Privileged Extension Permission",
        severity="HIGH",
        cwe="CWE-269",
        mitre_attack="T1176",
        category="Permissions & Least Privilege",
        description=(
            "Extension requests a high-privilege browser capability (`debugger`, `nativeMessaging`, "
            "`proxy`, `cookies`, `webRequestBlocking`, `management`, `clipboardRead`, etc.) that "
            "significantly expands blast radius if compromised."
        ),
        remediation=(
            "Remove unnecessary high-risk permissions or move them to `optional_permissions` "
            "with explicit user consent and minimal runtime scope."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-007",
        title="Dynamic Code Execution in Extension Context",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_attack="T1059.007",
        category="Code Injection",
        description=(
            "Extension script invokes `eval()`, `new Function()`, string-based `setTimeout()`/"
            "`setInterval()`, or `tabs.executeScript({code: ...})`, enabling arbitrary code "
            "execution inside a privileged extension or page context."
        ),
        remediation=(
            "Eliminate `eval`/`new Function` and use `chrome.scripting.executeScript` with "
            "static bundled `files` or `func` + `args` instead of dynamic code strings."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-008",
        title="Unsafe DOM Sink Injection in Extension/Content Script",
        severity="HIGH",
        cwe="CWE-79",
        mitre_attack="T1176",
        category="DOM XSS",
        description=(
            "Extension or content script writes untrusted content into `innerHTML`, `outerHTML`, "
            "`document.write()`, or `insertAdjacentHTML()`, creating a DOM-based XSS vector in "
            "privileged popup/options pages or host pages."
        ),
        remediation=(
            "Use `textContent`, `innerText`, or safe DOM node creation (`document.createElement`), "
            "or sanitize HTML strictly with DOMPurify before rendering."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-009",
        title="Unvalidated External Message Handler or Wildcard postMessage",
        severity="HIGH",
        cwe="CWE-346",
        mitre_attack="T1176",
        category="Cross-Origin Messaging",
        description=(
            "Extension registers `onMessageExternal.addListener` without checking `sender.origin`/"
            "`sender.id`, or calls `postMessage(..., '*')`, exposing privileged actions or "
            "sensitive data to arbitrary origins."
        ),
        remediation=(
            "Validate `sender.origin` and `sender.id` against a strict allowlist inside "
            "`onMessageExternal` handlers, and always pass an explicit target origin to `postMessage()`."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-010",
        title="Hardcoded Secret or API Key in Client Extension Bundle",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Client-side extension code contains a hardcoded API key, OAuth client secret, or "
            "bearer token. Browser extension packages (`.crx`/`.xpi`) are trivially unpacked by "
            "any user or attacker."
        ),
        remediation=(
            "Remove secrets from extension source code. Proxy privileged API calls through a "
            "backend service or use OAuth 2.0 Authorization Code Flow with PKCE."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-011",
        title="Sensitive Token or Credential Stored in Plaintext Browser Storage",
        severity="MEDIUM",
        cwe="CWE-312",
        mitre_attack="T1555.003",
        category="Data Storage Security",
        description=(
            "Sensitive secrets, passwords, or auth tokens are persisted in plaintext "
            "`localStorage`, `chrome.storage.local`, or `chrome.storage.sync`, making them "
            "readable by compromised scripts or synced unencrypted across devices."
        ),
        remediation=(
            "Store short-lived session tokens in `chrome.storage.session` (in-memory only, "
            "restricted to trusted extension contexts) and never sync secrets via `storage.sync`."
        ),
    ),
    BrowserExtensionRule(
        rule_id="EXT-012",
        title="Remotely Hosted Script Loading in Extension",
        severity="HIGH",
        cwe="CWE-829",
        mitre_attack="T1195.002",
        category="Supply Chain Security",
        description=(
            "Extension loads executable JavaScript from a remote HTTP/HTTPS URL via `<script src>` "
            "or `importScripts()`, violating MV3 security guarantees and creating a remote "
            "supply-chain compromise vector."
        ),
        remediation=(
            "Bundle all third-party libraries locally inside the extension package and verify "
            "their integrity during the build process."
        ),
    ),
]

RULES_BY_ID: Dict[str, BrowserExtensionRule] = {r.rule_id: r for r in RULES}

# Compiled regexes for script & HTML checks
_RE_EXT_007_DYNAMIC = re.compile(
    r"\b(?:eval\s*\(|new\s+Function\s*\(|(?:chrome|browser)\.tabs\.executeScript\s*\([^)]*\bcode\s*:|(?:setTimeout|setInterval)\s*\(\s*['\"`])"
)
_RE_EXT_008_DOM_SINK = re.compile(
    r"(?:\.(?:innerHTML|outerHTML)\s*(?:\+?=)|\bdocument\.write(?:ln)?\s*\(|\binsertAdjacentHTML\s*\()"
)
_RE_EXT_009_POSTMSG = re.compile(
    r"\bpostMessage\s*\([^,]+,\s*['\"]\*['\"]\s*\)"
)
_RE_EXT_009_EXT_LISTENER = re.compile(
    r"\b(?:chrome|browser)\.runtime\.onMessageExternal\.addListener\s*\("
)
_RE_EXT_009_ORIGIN_CHECK = re.compile(
    r"\bsender\.(?:origin|id|url)\b"
)
_RE_EXT_010_SECRET = re.compile(
    r"""(?:api[_-]?key|client[_-]?secret|oauth[_-]?secret|access[_-]?token|secret[_-]?key|auth[_-]?token)\s*[:=]\s*['"]([^'"\s]{12,})['"]""",
    re.IGNORECASE,
)
_RE_EXT_010_BEARER = re.compile(
    r"""['"]Bearer\s+([A-Za-z0-9._\-]{20,})['"]"""
)
_RE_EXT_011_STORAGE = re.compile(
    r"""(?:\blocalStorage\.setItem\s*\(\s*['"][^'"]*(?:token|secret|password|passwd|auth|jwt|api[_-]?key|session|cred)[^'"]*['"]|(?:chrome|browser)\.storage\.(?:local|sync)\.set\s*\(\s*\{[^}]*(?:token|secret|password|passwd|auth|jwt|api[_-]?key|cred)[^}]*\})""",
    re.IGNORECASE,
)
_RE_EXT_012_REMOTE_HTML = re.compile(
    r"""<script\b[^>]*\bsrc\s*=\s*['"]https?://[^'"]+['"]""",
    re.IGNORECASE,
)
_RE_EXT_012_REMOTE_JS = re.compile(
    r"""\bimportScripts\s*\(\s*['"]https?://[^'"]+['"]""",
    re.IGNORECASE,
)
_RE_CSP_WEAK = re.compile(
    r"(?:'unsafe-eval'|'unsafe-inline'|http://|\bscript-src\b[^;]*\*)",
    re.IGNORECASE,
)


def _redact_evidence(snippet: str) -> str:
    """Redact credential-like tokens before embedding evidence in reports."""

    def _mask(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            return f"{match.group(1)}[REDACTED]{match.group(3) or ''}"
        return f"{match.group(4)}[REDACTED]"

    redacted = SECRET_REDACT_REGEX.sub(_mask, snippet.strip())
    if len(redacted) > 220:
        return redacted[:217] + "..."
    return redacted


def _compute_risk_and_grade(findings: List[BrowserExtensionFinding]) -> Tuple[int, str]:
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


def _find_line_number(lines: List[str], needle: str, fallback: int = 1) -> int:
    """Locate the 1-indexed line number containing a substring in manifest.json."""
    needle_lower = needle.lower()
    for idx, line in enumerate(lines, start=1):
        if needle_lower in line.lower():
            return idx
    return fallback


def _is_broad_origin_pattern(pattern: str) -> bool:
    p = pattern.strip().lower()
    if p in BROAD_HOST_PATTERNS:
        return True
    if p.startswith("http://") and ("*" in p):
        return True
    if re.match(r"^(?:\*|https?)://\*(?:/.*)?$", p):
        return True
    return False


class BrowserExtensionAuditor:
    """Static Red Team security auditor for Browser Extensions (Manifest V2/V3)."""

    def is_candidate_file(self, path: Path) -> bool:
        name = path.name.lower()
        suffix = path.suffix.lower()
        if name == "manifest.json" or name.endswith(".manifest.json"):
            return True
        if suffix in SCRIPT_EXTENSIONS or suffix in HTML_EXTENSIONS:
            return True
        return False

    def _audit_manifest(
        self, content: str, file_path: str
    ) -> List[BrowserExtensionFinding]:
        findings: List[BrowserExtensionFinding] = []
        lines = content.splitlines()

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return findings

        if not isinstance(data, dict) or "manifest_version" not in data:
            return findings

        def add_finding(rule_id: str, line_no: int, evidence: str) -> None:
            rule = RULES_BY_ID[rule_id]
            findings.append(
                BrowserExtensionFinding(
                    rule_id=rule.rule_id,
                    title=rule.title,
                    severity=rule.severity,
                    cwe=rule.cwe,
                    mitre_attack=rule.mitre_attack,
                    category=rule.category,
                    file_path=file_path,
                    line_number=line_no,
                    evidence=_redact_evidence(evidence),
                    remediation=rule.remediation,
                )
            )

        # EXT-002: Deprecated Manifest V2
        mv = data.get("manifest_version")
        if mv == 2:
            line_no = _find_line_number(lines, '"manifest_version"')
            add_finding("EXT-002", line_no, f'"manifest_version": {mv}')

        # EXT-001 & EXT-006: permissions, host_permissions, content_scripts.matches
        permissions = data.get("permissions", [])
        host_permissions = data.get("host_permissions", [])
        all_perms: List[str] = []
        if isinstance(permissions, list):
            all_perms.extend(str(p) for p in permissions)
        if isinstance(host_permissions, list):
            all_perms.extend(str(p) for p in host_permissions)

        broad_found = False
        for perm in all_perms:
            if _is_broad_origin_pattern(perm) and not broad_found:
                line_no = _find_line_number(lines, perm)
                add_finding("EXT-001", line_no, f'Broad host permission: "{perm}"')
                broad_found = True
            if perm in HIGH_RISK_PERMISSIONS:
                line_no = _find_line_number(lines, f'"{perm}"')
                add_finding("EXT-006", line_no, f'High-risk permission: "{perm}"')

        content_scripts = data.get("content_scripts", [])
        if isinstance(content_scripts, list) and not broad_found:
            for cs in content_scripts:
                if not isinstance(cs, dict):
                    continue
                for match_pat in cs.get("matches", []) or []:
                    if isinstance(match_pat, str) and _is_broad_origin_pattern(match_pat):
                        line_no = _find_line_number(lines, match_pat)
                        add_finding(
                            "EXT-001",
                            line_no,
                            f'Broad content_scripts match: "{match_pat}"',
                        )
                        broad_found = True
                        break
                if broad_found:
                    break

        # EXT-003: Weak Content Security Policy
        csp = data.get("content_security_policy")
        csp_values: List[str] = []
        if isinstance(csp, str):
            csp_values.append(csp)
        elif isinstance(csp, dict):
            for v in csp.values():
                if isinstance(v, str):
                    csp_values.append(v)

        for csp_val in csp_values:
            if _RE_CSP_WEAK.search(csp_val):
                line_no = _find_line_number(lines, "content_security_policy")
                add_finding("EXT-003", line_no, f'Weak CSP: "{csp_val}"')
                break

        # EXT-004: Wildcard web_accessible_resources
        war = data.get("web_accessible_resources", [])
        if isinstance(war, list) and war:
            if all(isinstance(item, str) for item in war):
                # MV2 exposes all listed resources to every origin by default
                line_no = _find_line_number(lines, "web_accessible_resources")
                add_finding(
                    "EXT-004",
                    line_no,
                    f"MV2 global web_accessible_resources: {war[:3]}",
                )
            else:
                for entry in war:
                    if not isinstance(entry, dict):
                        continue
                    matches = entry.get("matches", [])
                    if isinstance(matches, list):
                        for m in matches:
                            if isinstance(m, str) and _is_broad_origin_pattern(m):
                                line_no = _find_line_number(lines, m)
                                add_finding(
                                    "EXT-004",
                                    line_no,
                                    f'Wildcard web_accessible_resources match: "{m}"',
                                )
                                break

        # EXT-005: Overly permissive externally_connectable
        ext_conn = data.get("externally_connectable")
        if isinstance(ext_conn, dict):
            ids = ext_conn.get("ids", [])
            if isinstance(ids, list) and "*" in ids:
                line_no = _find_line_number(lines, "externally_connectable")
                add_finding(
                    "EXT-005",
                    line_no,
                    'externally_connectable allows wildcard extension IDs: ["*"]',
                )
            matches = ext_conn.get("matches", [])
            if isinstance(matches, list):
                for m in matches:
                    if isinstance(m, str) and (
                        _is_broad_origin_pattern(m)
                        or m.strip().lower().startswith("http://")
                        or re.match(r"^https?://\*\.[a-z]{2,}/\*?$", m.strip().lower())
                    ):
                        line_no = _find_line_number(lines, m)
                        add_finding(
                            "EXT-005",
                            line_no,
                            f'Permissive externally_connectable match: "{m}"',
                        )
                        break

        return findings

    def audit_content(
        self, content: str, file_path: str
    ) -> List[BrowserExtensionFinding]:
        p = Path(file_path)
        name = p.name.lower()
        suffix = p.suffix.lower()

        if name == "manifest.json" or name.endswith(".manifest.json"):
            return self._audit_manifest(content, file_path)

        findings: List[BrowserExtensionFinding] = []
        lines = content.splitlines()
        is_html = suffix in HTML_EXTENSIONS
        is_script = suffix in SCRIPT_EXTENSIONS

        if not (is_html or is_script):
            return findings

        def add_finding(rule_id: str, line_no: int, line_text: str) -> None:
            rule = RULES_BY_ID[rule_id]
            findings.append(
                BrowserExtensionFinding(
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
        in_html_comment = False

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue

            if is_html:
                if in_html_comment:
                    if "-->" in stripped:
                        in_html_comment = False
                    continue
                if stripped.startswith("<!--"):
                    if "-->" not in stripped:
                        in_html_comment = True
                    continue
                if _RE_EXT_012_REMOTE_HTML.search(raw_line):
                    add_finding("EXT-012", idx, raw_line)
                continue

            # JS/TS comment skipping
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

            # EXT-007: Dynamic code execution
            if _RE_EXT_007_DYNAMIC.search(raw_line):
                add_finding("EXT-007", idx, raw_line)

            # EXT-008: Unsafe DOM sink injection
            if _RE_EXT_008_DOM_SINK.search(raw_line):
                add_finding("EXT-008", idx, raw_line)

            # EXT-009: Wildcard postMessage or unvalidated onMessageExternal
            if _RE_EXT_009_POSTMSG.search(raw_line):
                add_finding("EXT-009", idx, raw_line)
            elif _RE_EXT_009_EXT_LISTENER.search(raw_line):
                window_end = min(len(lines), idx + 10)
                handler_window = "\n".join(lines[idx - 1 : window_end])
                if not _RE_EXT_009_ORIGIN_CHECK.search(handler_window):
                    add_finding("EXT-009", idx, raw_line)

            # EXT-010: Hardcoded API keys, OAuth client secrets, or bearer tokens
            m_secret = _RE_EXT_010_SECRET.search(raw_line)
            if m_secret:
                val = m_secret.group(1).strip()
                if not PLACEHOLDER_VALUES.match(val):
                    add_finding("EXT-010", idx, raw_line)
            elif _RE_EXT_010_BEARER.search(raw_line):
                add_finding("EXT-010", idx, raw_line)

            # EXT-011: Plaintext sensitive token storage
            if _RE_EXT_011_STORAGE.search(raw_line):
                add_finding("EXT-011", idx, raw_line)

            # EXT-012: Remote importScripts in worker
            if _RE_EXT_012_REMOTE_JS.search(raw_line):
                add_finding("EXT-012", idx, raw_line)

        return findings

    def audit_file(
        self, path: Path, base_dir: Path | None = None
    ) -> List[BrowserExtensionFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> BrowserExtensionAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[BrowserExtensionFinding] = []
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

        return BrowserExtensionAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_browser_extension(target_path: str | Path) -> BrowserExtensionAuditReport:
    """Convenience entrypoint for auditing Browser Extension bundles."""
    return BrowserExtensionAuditor().audit_directory(target_path)
