"""RT-79: Software Supply Chain, Package Registry & Dependency Confusion Security Auditor.

Deterministic static Red Team auditor for software package manifests and registry
configurations across Node.js (`package.json`, `.npmrc`), Python (`requirements*.txt`,
`pyproject.toml`, `pip.conf`, `.pypirc`, `Pipfile`), Go (`go.mod`), Rust (`Cargo.toml`),
PHP (`composer.json`), Ruby (`Gemfile`), and JVM (`pom.xml`, `build.gradle`,
`build.gradle.kts`). Pure Python 3 stdlib (zero external dependencies). Detects:
- SUP-001: Risky `package.json` lifecycle scripts (`preinstall`/`postinstall` invoking shell/curl/eval)
- SUP-002: Python dependency confusion via `--extra-index-url` or `--find-links`
- SUP-003: Cleartext `http://` package registry or repository URL
- SUP-004: Package manager TLS/SSL verification disabled (`strict-ssl=false`, `trusted-host`, `allowInsecureProtocol`)
- SUP-005: Hardcoded registry auth token or inline basic credentials (`_authToken`, `https://user:pass@`)
- SUP-006: Unpinned wildcard/floating dependency versions (`"*"`, `"latest"`, unpinned `git+https://`)
- SUP-007: Unverified direct remote archive dependency (`.tar.gz`/`.tgz`/`.whl`/`.zip` without SHA-256 hash)
- SUP-008: Package checksum or signature verification disabled (`GOSUMDB=off`, `secure-http: false`)
- SUP-009: Known compromised/typosquatted package names or parent directory traversal (`file:../../`)
- SUP-010: Unsafe root/elevated package install configuration (`unsafe-perm=true`)
- SUP-011: Mutable JVM `SNAPSHOT` or dynamic `+` dependency version ranges (`pom.xml`/`build.gradle`)
- SUP-012: Mutable VCS branch pinning (`dev-master`, `dev-main`, `branch = "main"`) without commit SHA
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
    "target",
    "vendor",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

CANDIDATE_FILENAMES = {
    "package.json",
    ".npmrc",
    "npmrc",
    "pip.conf",
    "pip.ini",
    ".pypirc",
    "pyproject.toml",
    "pipfile",
    "go.mod",
    "cargo.toml",
    "composer.json",
    "gemfile",
    "pom.xml",
    "build.gradle",
    "build.gradle.kts",
}

SECRET_REDACT_REGEX = re.compile(
    r'((?:_authToken|_auth|password|authToken|token)\s*[:=]\s*["\']?)([^"\'\s,;]{6,})(["\']?)'
    r'|(https?://[^/\s:@]+:)([^/\s@]+)(@)',
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|your[_-]?.*|example[_-]?.*|placeholder.*|changeme.*|dummy.*|xxx+|\*+|<[^>]+>|replace[_-]?me.*)$",
    re.IGNORECASE,
)

KNOWN_COMPROMISED_OR_TYPOSQUAT_PKGS = {
    "crossenv",
    "colourama",
    "python3-dateutil",
    "jeIlyfish",
    "reqeusts",
    "urllib4",
    "event-stream",
    "flatmap-stream",
    "ua-parser-js-malicious",
}


@dataclass
class SupplyChainRule:
    """Metadata for a single Software Supply Chain security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class SupplyChainFinding:
    """A single deduplicated Software Supply Chain security finding."""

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
class SupplyChainAuditReport:
    """Aggregated Software Supply Chain & Dependency Security audit report."""

    target: str
    scanned_files: int
    findings: List[SupplyChainFinding]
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
            "# Software Supply Chain & Dependency Security Audit Report (RT-79)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No software supply chain security findings detected.")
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
                            "name": "cyber-audit-agent/supply-chain-dependency-auditor",
                            "version": "1.0.0",
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: List[SupplyChainRule] = [
    SupplyChainRule(
        rule_id="SUP-001",
        title="Risky Package Lifecycle Script (preinstall / postinstall)",
        severity="CRITICAL",
        cwe="CWE-829",
        mitre_attack="T1195.002",
        category="Install-Time Code Execution",
        description=(
            "`package.json` lifecycle hook (`preinstall`, `install`, `postinstall`, `prepare`) "
            "invokes remote fetch/shell/eval commands (`curl`, `wget`, `bash`, `node -e`), "
            "a primary vector for npm supply-chain compromise."
        ),
        remediation=(
            "Remove shell/network commands from npm lifecycle hooks, audit dependencies "
            "with `npm ci --ignore-scripts`, and use explicit build steps."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-002",
        title="Python Dependency Confusion Risk (--extra-index-url / --find-links)",
        severity="HIGH",
        cwe="CWE-427",
        mitre_attack="T1195.001",
        category="Dependency Confusion",
        description=(
            "Python dependency config uses `--extra-index-url` or `--find-links`, which "
            "searches public PyPI alongside private indexes and lets attackers hijack "
            "internal package names with higher version numbers."
        ),
        remediation=(
            "Use a single private proxy registry via `--index-url` with namespace reservation, "
            "or pin exact package versions with `--require-hashes`."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-003",
        title="Cleartext HTTP Package Registry or Repository URL",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1557",
        category="Transport Security",
        description=(
            "Package manager config references a non-localhost `http://` registry or "
            "repository URL, allowing active MitM attackers to inject trojanized packages."
        ),
        remediation=(
            "Switch all package registry and artifact URLs to `https://` with TLS verification."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-004",
        title="Package Manager TLS/SSL Verification Disabled",
        severity="CRITICAL",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="Transport Security",
        description=(
            "Registry configuration disables TLS verification (`strict-ssl=false`, "
            "`trusted-host`, or Gradle `allowInsecureProtocol = true`), exposing package "
            "downloads to MitM substitution."
        ),
        remediation=(
            "Enable `strict-ssl=true`, remove `trusted-host` / `allowInsecureProtocol`, "
            "and configure custom CA certificates cleanly via `cafile` or `NODE_EXTRA_CA_CERTS`."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-005",
        title="Hardcoded Registry Auth Token or Inline Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Package manager config embeds a hardcoded `_authToken`, `_auth`, PyPI password, "
            "or inline `https://user:pass@registry` credential in source control."
        ),
        remediation=(
            "Use environment variable interpolation (e.g., `_authToken=${NPM_TOKEN}`), "
            "short-lived OIDC trusted publishing, or credential helpers."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-006",
        title="Unpinned Wildcard or Floating Dependency Version",
        severity="MEDIUM",
        cwe="CWE-1104",
        mitre_attack="T1195.001",
        category="Dependency Pinning",
        description=(
            "Manifest declares a wildcard (`*`), `latest`, or unpinned `git+https://` "
            "dependency without an immutable version or commit SHA."
        ),
        remediation=(
            "Pin dependencies to exact versions or full 40-character Git commit SHAs and "
            "commit verified lockfiles (`package-lock.json`, `poetry.lock`, `Cargo.lock`)."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-007",
        title="Unverified Direct Remote Archive Dependency",
        severity="HIGH",
        cwe="CWE-829",
        mitre_attack="T1195.002",
        category="Artifact Integrity",
        description=(
            "Manifest pulls a remote `.tar.gz`, `.tgz`, `.whl`, or `.zip` archive directly "
            "from a URL without an inline `--hash=sha256:` integrity digest."
        ),
        remediation=(
            "Publish artifacts to a vetted package registry or enforce SHA-256 hash verification "
            "(`--hash=sha256:...`) on every remote archive."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-008",
        title="Package Checksum or Secure-HTTP Enforcement Disabled",
        severity="HIGH",
        cwe="CWE-345",
        mitre_attack="T1195.001",
        category="Artifact Integrity",
        description=(
            "Configuration disables package checksum verification (`GOSUMDB=off`, "
            "`verify-checksums = false`) or Composer `secure-http: false`."
        ),
        remediation=(
            "Keep `GOSUMDB` enabled (use `GOPRIVATE` for internal modules only) and set "
            "`secure-http: true` in `composer.json`."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-009",
        title="Known Compromised/Typosquatted Package or Parent Path Traversal",
        severity="HIGH",
        cwe="CWE-1395",
        mitre_attack="T1195.001",
        category="Typosquatting & Package Hygiene",
        description=(
            "Manifest references a known malicious/typosquatted package name or escapes "
            "the workspace via `file:../../` local dependency path traversal."
        ),
        remediation=(
            "Verify exact official package spellings against upstream registries and "
            "avoid referencing dependencies outside the repository root."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-010",
        title="Unsafe Root Package Install Flag (unsafe-perm=true)",
        severity="HIGH",
        cwe="CWE-250",
        mitre_attack="T1195.002",
        category="Install-Time Code Execution",
        description=(
            "`.npmrc` enables `unsafe-perm=true`, allowing untrusted dependency lifecycle "
            "scripts to execute without dropping root privileges."
        ),
        remediation=(
            "Remove `unsafe-perm=true` and run package installations under an unprivileged "
            "build user."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-011",
        title="Mutable JVM SNAPSHOT or Dynamic (+) Dependency Version",
        severity="MEDIUM",
        cwe="CWE-353",
        mitre_attack="T1195.001",
        category="Dependency Pinning",
        description=(
            "Maven (`pom.xml`) or Gradle (`build.gradle`) pulls mutable `-SNAPSHOT` or "
            "dynamic `+` version ranges, making builds non-reproducible and vulnerable to "
            "upstream artifact replacement."
        ),
        remediation=(
            "Pin JVM dependencies to immutable release versions and enable Gradle "
            "dependency verification (`verification-metadata.xml`)."
        ),
    ),
    SupplyChainRule(
        rule_id="SUP-012",
        title="Mutable VCS Branch Pinning (dev-master / dev-main / branch=main)",
        severity="MEDIUM",
        cwe="CWE-1104",
        mitre_attack="T1195.001",
        category="Dependency Pinning",
        description=(
            "Dependency tracks a mutable VCS branch (`dev-master`, `dev-main`, "
            "`branch = \"main\"`) rather than an immutable tag or commit hash."
        ),
        remediation=(
            "Pin VCS dependencies to an immutable release tag or full commit revision (`rev`)."
        ),
    ),
]

RULES_BY_ID: Dict[str, SupplyChainRule] = {r.rule_id: r for r in RULES}

# Compiled regexes
_RE_SUP_001_HOOK_CMD = re.compile(
    r"\b(?:curl|wget|bash|sh\s+-c|powershell|pwsh|python3?\s+-c|node\s+-e|eval|base64)\b",
    re.IGNORECASE,
)
_RE_SUP_002_EXTRA_INDEX = re.compile(
    r"(?:--extra-index-url|\bextra-index-url\s*=|--find-links|\bfind-links\s*=)",
    re.IGNORECASE,
)
_RE_SUP_003_HTTP_REG = re.compile(
    r"""(?:registry|index-url|extra-index-url|url|repository)\s*[:=]?\s*['"(]?\s*http://(?!(?:localhost|127\.0\.0\.1)\b)[^\s'"()<>]+|<url>\s*http://(?!(?:localhost|127\.0\.0\.1)\b)[^<]+</url>""",
    re.IGNORECASE,
)
_RE_SUP_004_NO_TLS = re.compile(
    r"(?:strict-ssl\s*=\s*false|--trusted-host\b|^\s*trusted-host\s*=|allowInsecureProtocol\s*=\s*true)",
    re.IGNORECASE,
)
_RE_SUP_005_AUTH = re.compile(
    r"(?:(?:_authToken|_auth|password)\s*[:=]\s*['\"]?([^'\"\s#]{8,})['\"]?|https?://[^/\s:@]+:([^/\s@]{6,})@)",
    re.IGNORECASE,
)
_RE_SUP_006_GIT_UNPINNED = re.compile(
    r"git\+https?://[^\s'\"#@]+(?:\s|$|['\"])",
    re.IGNORECASE,
)
_RE_SUP_007_REMOTE_ARCHIVE = re.compile(
    r"https?://[^\s'\"]+\.(?:tar\.gz|tgz|whl|zip)(?:['\"\s]|$)",
    re.IGNORECASE,
)
_RE_SUP_008_NO_VERIFY = re.compile(
    r"""(?:GOSUMDB\s*=\s*off|['"]?secure-http['"]?\s*:\s*false|verify-checksums\s*=\s*false)""",
    re.IGNORECASE,
)
_RE_SUP_009_TRAVERSAL = re.compile(
    r"""(?:['"]file:\.\./\.\./|=>\s*\.\./\.\./)""",
    re.IGNORECASE,
)
_RE_SUP_010_UNSAFE_PERM = re.compile(
    r"^\s*unsafe-perm\s*=\s*true\b",
    re.IGNORECASE,
)
_RE_SUP_011_JVM_MUTABLE = re.compile(
    r"""(?:<version>[^<]*-SNAPSHOT</version>|['"][A-Za-z0-9_.\-]+:[A-Za-z0-9_.\-]+:[^'"]*(?:-SNAPSHOT|\+)['"])""",
)
_RE_SUP_012_MUTABLE_BRANCH = re.compile(
    r"""(?:['"]dev-(?:master|main)['"]|\bbranch\s*=\s*['"](?:main|master|develop)['"])""",
    re.IGNORECASE,
)


def _redact_evidence(snippet: str) -> str:
    """Redact credential-like tokens before embedding evidence in reports."""

    def _mask(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            return f"{match.group(1)}[REDACTED]{match.group(3) or ''}"
        return f"{match.group(4)}[REDACTED]{match.group(6)}"

    redacted = SECRET_REDACT_REGEX.sub(_mask, snippet.strip())
    if len(redacted) > 220:
        return redacted[:217] + "..."
    return redacted


def _compute_risk_and_grade(findings: List[SupplyChainFinding]) -> Tuple[int, str]:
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
    needle_lower = needle.lower()
    for idx, line in enumerate(lines, start=1):
        if needle_lower in line.lower():
            return idx
    return fallback


class SupplyChainDependencyAuditor:
    """Static Red Team auditor for package manifests and registry configurations."""

    def is_candidate_file(self, path: Path) -> bool:
        name = path.name.lower()
        if name in CANDIDATE_FILENAMES:
            return True
        if name.startswith("requirements") and name.endswith(".txt"):
            return True
        return False

    def _audit_package_json(
        self, content: str, file_path: str
    ) -> List[SupplyChainFinding]:
        findings: List[SupplyChainFinding] = []
        lines = content.splitlines()
        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            return findings
        if not isinstance(data, dict):
            return findings

        def add_finding(rule_id: str, line_no: int, evidence: str) -> None:
            rule = RULES_BY_ID[rule_id]
            findings.append(
                SupplyChainFinding(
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

        # SUP-001: Risky lifecycle scripts
        scripts = data.get("scripts", {})
        if isinstance(scripts, dict):
            for hook in ("preinstall", "install", "postinstall", "prepare"):
                cmd = scripts.get(hook)
                if isinstance(cmd, str) and _RE_SUP_001_HOOK_CMD.search(cmd):
                    line_no = _find_line_number(lines, f'"{hook}"')
                    add_finding("SUP-001", line_no, f'"{hook}": "{cmd}"')

        # Dependencies inspection: SUP-006, SUP-007, SUP-009
        for dep_section in (
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ):
            deps = data.get(dep_section, {})
            if not isinstance(deps, dict):
                continue
            for pkg, ver in deps.items():
                if not isinstance(ver, str):
                    continue
                ver_s = ver.strip()
                line_no = _find_line_number(lines, f'"{pkg}"')

                if pkg.lower() in KNOWN_COMPROMISED_OR_TYPOSQUAT_PKGS:
                    add_finding(
                        "SUP-009",
                        line_no,
                        f'Suspicious/compromised package: "{pkg}": "{ver_s}"',
                    )
                if ver_s in {"*", "latest", "next"} or (
                    ver_s.startswith("git+http") and "#" not in ver_s
                ):
                    add_finding("SUP-006", line_no, f'"{pkg}": "{ver_s}"')
                if _RE_SUP_007_REMOTE_ARCHIVE.search(ver_s):
                    add_finding("SUP-007", line_no, f'"{pkg}": "{ver_s}"')
                if ver_s.startswith("file:../../"):
                    add_finding("SUP-009", line_no, f'"{pkg}": "{ver_s}"')

        return findings

    def audit_content(
        self, content: str, file_path: str
    ) -> List[SupplyChainFinding]:
        p = Path(file_path)
        name = p.name.lower()

        if name == "package.json":
            return self._audit_package_json(content, file_path)

        findings: List[SupplyChainFinding] = []
        lines = content.splitlines()

        def add_finding(rule_id: str, line_no: int, line_text: str) -> None:
            rule = RULES_BY_ID[rule_id]
            findings.append(
                SupplyChainFinding(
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

        is_requirements = name.startswith("requirements") and name.endswith(".txt")

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or (
                stripped.startswith("//") and name in {"build.gradle", "build.gradle.kts"}
            ) or (stripped.startswith(";") and name in {".npmrc", "npmrc"}):
                continue

            # SUP-002: --extra-index-url / --find-links
            if _RE_SUP_002_EXTRA_INDEX.search(raw_line):
                add_finding("SUP-002", idx, raw_line)

            # SUP-003: cleartext http:// registry
            if _RE_SUP_003_HTTP_REG.search(raw_line):
                add_finding("SUP-003", idx, raw_line)

            # SUP-004: TLS/SSL disabled
            if _RE_SUP_004_NO_TLS.search(raw_line):
                add_finding("SUP-004", idx, raw_line)

            # SUP-005: hardcoded auth token or inline URL creds
            m_auth = _RE_SUP_005_AUTH.search(raw_line)
            if m_auth:
                token_val = (m_auth.group(1) or m_auth.group(2) or "").strip()
                if token_val and not PLACEHOLDER_VALUES.match(token_val):
                    add_finding("SUP-005", idx, raw_line)

            # SUP-006: unpinned git+https:// or wildcard version
            if _RE_SUP_006_GIT_UNPINNED.search(raw_line):
                add_finding("SUP-006", idx, raw_line)
            elif name == "cargo.toml" and re.search(r'=\s*["\']\*["\']', raw_line):
                add_finding("SUP-006", idx, raw_line)

            # SUP-007: direct remote archive without --hash=sha256:
            if _RE_SUP_007_REMOTE_ARCHIVE.search(raw_line) and "--hash=sha256:" not in raw_line:
                add_finding("SUP-007", idx, raw_line)

            # SUP-008: checksum/secure-http disabled
            if _RE_SUP_008_NO_VERIFY.search(raw_line):
                add_finding("SUP-008", idx, raw_line)

            # SUP-009: known compromised/typosquatted package or path traversal
            if _RE_SUP_009_TRAVERSAL.search(raw_line):
                add_finding("SUP-009", idx, raw_line)
            elif is_requirements:
                pkg_name = re.split(r"[=<>!~;\s\[]", stripped, maxsplit=1)[0].lower()
                if pkg_name in KNOWN_COMPROMISED_OR_TYPOSQUAT_PKGS:
                    add_finding("SUP-009", idx, raw_line)

            # SUP-010: unsafe-perm=true
            if _RE_SUP_010_UNSAFE_PERM.search(raw_line):
                add_finding("SUP-010", idx, raw_line)

            # SUP-011: JVM SNAPSHOT or + dynamic version
            if name in {"pom.xml", "build.gradle", "build.gradle.kts"} and _RE_SUP_011_JVM_MUTABLE.search(
                raw_line
            ):
                add_finding("SUP-011", idx, raw_line)

            # SUP-012: mutable VCS branch pinning
            if _RE_SUP_012_MUTABLE_BRANCH.search(raw_line):
                add_finding("SUP-012", idx, raw_line)

        return findings

    def audit_file(
        self, path: Path, base_dir: Path | None = None
    ) -> List[SupplyChainFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> SupplyChainAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[SupplyChainFinding] = []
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

        return SupplyChainAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_supply_chain(target_path: str | Path) -> SupplyChainAuditReport:
    """Convenience entrypoint for auditing software supply chain manifests & configs."""
    return SupplyChainDependencyAuditor().audit_directory(target_path)
