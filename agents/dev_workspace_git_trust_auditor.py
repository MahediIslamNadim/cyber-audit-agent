"""RT-80: Developer Workspace, IDE Config, Git Hooks & Repo Trust Security Auditor.

Deterministic static Red Team auditor for developer workstation and repository
trust configurations: VS Code (`.vscode/tasks.json`, `.vscode/settings.json`),
DevContainers (`.devcontainer/devcontainer.json`, `devcontainer.json`), Git
metadata (`.gitmodules`, `.gitconfig`), Git hooks (`.husky/*`, `.githooks/*`),
`.pre-commit-config.yaml`, `.envrc` (direnv), and `Makefile`/`Justfile`. Pure
Python 3 stdlib (zero external dependencies). Detects:
- DEV-001: VS Code `tasks.json` automatic execution on folder open (`"runOn": "folderOpen"`)
- DEV-002: VS Code `settings.json` untrusted local/relative binary/interpreter overrides
- DEV-003: Git config command-execution directives (`fsmonitor`, `sshCommand`, `hooksPath`, `pager`)
- DEV-004: Dangerous `.gitmodules` URL (`ext::` RCE protocol or cleartext `http://`)
- DEV-005: Malicious/risky Git hook or Husky script (`curl|sh`, `base64 -d`, `eval`, `powershell`)
- DEV-006: Unpinned mutable `.pre-commit-config.yaml` revision (`rev: main`/`master`/`HEAD`)
- DEV-007: Privileged DevContainer (`--privileged`, `docker.sock`, `SYS_ADMIN`, `--net=host`)
- DEV-008: Risky `devcontainer.json` lifecycle command (`initializeCommand`/`postCreateCommand` `curl|sh`)
- DEV-009: Dangerous `.envrc` (direnv) remote pipe-to-shell or `eval` execution
- DEV-010: Git TLS verification disabled (`sslVerify = false`)
- DEV-011: Hardcoded Git/PAT credentials in workspace configs (`https://user:pass@`, tokens)
- DEV-012: Unverified remote pipe-to-shell (`curl|sh`, `wget|bash`) in `Makefile` / `Justfile`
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
    "coverage",
    "target",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

CANDIDATE_FILENAMES = {
    "tasks.json",
    "settings.json",
    "devcontainer.json",
    ".gitmodules",
    ".gitconfig",
    ".pre-commit-config.yaml",
    ".pre-commit-config.yml",
    ".envrc",
    "makefile",
    "gnumakefile",
    "justfile",
}

HOOK_DIR_NAMES = {".husky", ".githooks", "githooks"}

SECRET_REDACT_REGEX = re.compile(
    r'((?:GITHUB_TOKEN|GITLAB_TOKEN|PAT_TOKEN|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|PASSWORD)\s*[:=]\s*["\']?)([^"\'\s,;]{6,})(["\']?)'
    r'|(https?://[^/\s:@]+:)([^/\s@]+)(@)',
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|your[_-]?.*|example[_-]?.*|placeholder.*|changeme.*|dummy.*|xxx+|\*+|<[^>]+>|replace[_-]?me.*)$",
    re.IGNORECASE,
)


@dataclass
class DevWorkspaceRule:
    """Metadata for a single Developer Workspace & Git Trust security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class DevWorkspaceFinding:
    """A single deduplicated Developer Workspace security finding."""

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
class DevWorkspaceAuditReport:
    """Aggregated Developer Workspace & Git Trust security audit report."""

    target: str
    scanned_files: int
    findings: List[DevWorkspaceFinding]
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
            "# Developer Workspace, IDE & Git Trust Security Audit Report (RT-80)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No developer workspace or Git trust security findings detected.")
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
                            "name": "cyber-audit-agent/dev-workspace-git-trust-auditor",
                            "version": "1.0.0",
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: List[DevWorkspaceRule] = [
    DevWorkspaceRule(
        rule_id="DEV-001",
        title="VS Code Task Auto-Execution on Folder Open",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre_attack="T1204.002",
        category="IDE Workspace Trust",
        description=(
            "`.vscode/tasks.json` configures `\"runOn\": \"folderOpen\"`, automatically "
            "executing workspace commands when a developer opens the repository."
        ),
        remediation=(
            "Remove `\"runOn\": \"folderOpen\"` so tasks only run when explicitly invoked "
            "by the developer."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-002",
        title="VS Code Untrusted Local Executable / Interpreter Override",
        severity="HIGH",
        cwe="CWE-426",
        mitre_attack="T1574",
        category="IDE Workspace Trust",
        description=(
            "`.vscode/settings.json` overrides an executable path (`git.path`, "
            "`python.defaultInterpreterPath`, `php.validate.executablePath`, `eslint.runtime`, "
            "or `terminal.integrated.shell`) with a workspace-relative or temporary binary."
        ),
        remediation=(
            "Remove workspace-level binary path overrides from `.vscode/settings.json` "
            "and rely on system-installed or user-configured toolchains."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-003",
        title="Git Config Arbitrary Command Execution Directive",
        severity="CRITICAL",
        cwe="CWE-78",
        mitre_attack="T1059.004",
        category="Git Trust & Hooks",
        description=(
            "`.gitconfig` defines an execution-capable directive (`fsmonitor`, `sshCommand`, "
            "`hooksPath`, `pager`, or `credential.helper = !...`) that runs arbitrary "
            "commands during routine Git operations."
        ),
        remediation=(
            "Audit and remove repository-supplied `fsmonitor`, `sshCommand`, `hooksPath`, "
            "or shell-bang (`!`) directives from Git configuration."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-004",
        title="Dangerous Git Submodule URL (ext:: RCE or Cleartext HTTP)",
        severity="CRITICAL",
        cwe="CWE-88",
        mitre_attack="T1195.002",
        category="Git Trust & Hooks",
        description=(
            "`.gitmodules` uses the `ext::` remote helper protocol (arbitrary command "
            "execution) or cleartext `http://` (MitM tampering) for a submodule URL."
        ),
        remediation=(
            "Use `https://` or verified `ssh://` URLs for all Git submodules and keep "
            "`protocol.ext.allow = never`."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-005",
        title="Risky Git Hook or Husky Script Executing Remote/Obfuscated Payload",
        severity="CRITICAL",
        cwe="CWE-829",
        mitre_attack="T1195.002",
        category="Git Trust & Hooks",
        description=(
            "A script in `.husky/` or `.githooks/` invokes `curl`/`wget` piped to shell, "
            "`base64 -d`, `eval`, or `powershell`, risking workstation compromise on commit."
        ),
        remediation=(
            "Restrict Git hooks to deterministic local linters/formatters with zero "
            "network downloads or dynamic shell evaluation."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-006",
        title="Unpinned Mutable pre-commit Hook Revision",
        severity="HIGH",
        cwe="CWE-1104",
        mitre_attack="T1195.001",
        category="Git Trust & Hooks",
        description=(
            "`.pre-commit-config.yaml` pins a hook repository to a mutable branch or tag "
            "(`main`, `master`, `HEAD`, `latest`) instead of an immutable commit SHA."
        ),
        remediation=(
            "Pin every `rev:` in `.pre-commit-config.yaml` to a full 40-character commit SHA "
            "or immutable signed release tag."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-007",
        title="Privileged DevContainer or Host Docker Socket Mount",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre_attack="T1611",
        category="DevContainer Isolation",
        description=(
            "`devcontainer.json` passes `--privileged`, `--cap-add=SYS_ADMIN`, `--net=host`, "
            "or mounts `/var/run/docker.sock`, breaking container isolation into the host."
        ),
        remediation=(
            "Remove `--privileged`, host runtime socket mounts, and broad capability flags "
            "from `devcontainer.json`."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-008",
        title="Unverified Remote Script Execution in DevContainer Lifecycle Hook",
        severity="HIGH",
        cwe="CWE-78",
        mitre_attack="T1059.004",
        category="DevContainer Isolation",
        description=(
            "`devcontainer.json` lifecycle command (`initializeCommand`, `postCreateCommand`, "
            "`postStartCommand`) pipes a remote `curl`/`wget` download directly into shell."
        ),
        remediation=(
            "Install tools in the container image with verified checksums instead of piping "
            "remote URLs to shell in lifecycle hooks."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-009",
        title="Dangerous .envrc (direnv) Remote Fetch or Dynamic Eval",
        severity="HIGH",
        cwe="CWE-78",
        mitre_attack="T1059.004",
        category="Developer Shell Trust",
        description=(
            "`.envrc` executes `curl`/`wget` piped to shell or `eval`, automatically running "
            "untrusted code whenever a developer enters the directory."
        ),
        remediation=(
            "Limit `.envrc` strictly to declarative `export` statements and `dotenv` / "
            "`layout` directives without remote fetches or `eval`."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-010",
        title="Git TLS Certificate Verification Disabled (sslVerify = false)",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="Transport Security",
        description=(
            "Git configuration sets `sslVerify = false`, disabling TLS validation and "
            "allowing MitM attackers to tamper with cloned/fetched commits."
        ),
        remediation=(
            "Set `sslVerify = true` and configure `http.sslCAInfo` for internal CAs."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-011",
        title="Hardcoded Credentials or PAT in Developer Workspace Config",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Workspace config embeds a hardcoded GitHub/GitLab PAT, password, or inline "
            "`https://user:token@host` URL in source control."
        ),
        remediation=(
            "Remove plaintext credentials from workspace files and use OS credential "
            "helpers, SSH agent forwarding, or runtime secret managers."
        ),
    ),
    DevWorkspaceRule(
        rule_id="DEV-012",
        title="Unverified Remote Pipe-to-Shell in Makefile / Justfile",
        severity="MEDIUM",
        cwe="CWE-829",
        mitre_attack="T1195.002",
        category="Build Script Trust",
        description=(
            "`Makefile` or `Justfile` downloads a remote script via `curl`/`wget` and "
            "pipes it directly into `sh`/`bash` without checksum verification."
        ),
        remediation=(
            "Download build scripts to a file, verify their expected SHA-256 hash, and "
            "then execute them."
        ),
    ),
]

RULES_BY_ID: Dict[str, DevWorkspaceRule] = {r.rule_id: r for r in RULES}

# Compiled regexes
_RE_DEV_001 = re.compile(r'["\']runOn["\']\s*:\s*["\']folderOpen["\']', re.IGNORECASE)
_RE_DEV_002 = re.compile(
    r'["\'](?:git\.path|python\.defaultInterpreterPath|php\.validate\.executablePath|eslint\.runtime|terminal\.integrated\.shell\.[a-z]+)["\']\s*:\s*["\'](?:\./|\.\./|\$\{workspaceFolder\}|/tmp/)',
    re.IGNORECASE,
)
_RE_DEV_003 = re.compile(
    r"^\s*(?:fsmonitor|sshCommand|hooksPath|pager|editor)\s*=\s*.+|^\s*helper\s*=\s*!",
    re.IGNORECASE,
)
_RE_DEV_004 = re.compile(
    r"^\s*url\s*=\s*(?:ext::|http://(?!(?:localhost|127\.0\.0\.1)\b))",
    re.IGNORECASE,
)
_RE_DEV_005 = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b|\bbase64\s+(?:-d|--decode)\b|\beval\s+['\"$`]|\bpowershell(?:\.exe)?\b)",
    re.IGNORECASE,
)
_RE_DEV_006 = re.compile(
    r"^\s*rev\s*:\s*['\"]?(?:main|master|HEAD|latest|develop)['\"]?\s*$",
    re.IGNORECASE,
)
_RE_DEV_007 = re.compile(
    r"(?:--privileged\b|--cap-add\s*=\s*(?:SYS_ADMIN|ALL)\b|--net\s*=\s*host\b|/var/run/docker\.sock)",
    re.IGNORECASE,
)
_RE_DEV_008 = re.compile(
    r'["\'](?:initializeCommand|onCreateCommand|postCreateCommand|postStartCommand|postAttachCommand)["\']\s*:.*\b(?:curl|wget)\b[^"\n]*\|\s*(?:ba|z|da|a)?sh\b',
    re.IGNORECASE,
)
_RE_DEV_009 = re.compile(
    r"(?:\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b|\beval\s+)",
    re.IGNORECASE,
)
_RE_DEV_010 = re.compile(r"^\s*sslVerify\s*=\s*false\b", re.IGNORECASE)
_RE_DEV_011_URL = re.compile(r"https?://[^/\s:@]+:([^/\s@]{8,})@", re.IGNORECASE)
_RE_DEV_011_ENV = re.compile(
    r"""(?:GITHUB_TOKEN|GITLAB_TOKEN|PAT_TOKEN|API_KEY|ACCESS_TOKEN|AUTH_TOKEN|SECRET_KEY|PASSWORD)\s*[:=]\s*['"]?([^'"\s#]{10,})['"]?""",
    re.IGNORECASE,
)
_RE_DEV_012 = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b",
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


def _compute_risk_and_grade(findings: List[DevWorkspaceFinding]) -> Tuple[int, str]:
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


class DevWorkspaceGitTrustAuditor:
    """Static Red Team auditor for IDE workspaces, DevContainers, Git hooks & repo trust."""

    def is_candidate_file(self, path: Path) -> bool:
        name = path.name.lower()
        parent_names = {part.lower() for part in path.parts[:-1]}
        if parent_names & HOOK_DIR_NAMES:
            return True
        if name in CANDIDATE_FILENAMES:
            return True
        return False

    def audit_content(
        self, content: str, file_path: str
    ) -> List[DevWorkspaceFinding]:
        p = Path(file_path)
        name = p.name.lower()
        parent_names = {part.lower() for part in p.parts[:-1]}
        is_hook = bool(parent_names & HOOK_DIR_NAMES)

        findings: List[DevWorkspaceFinding] = []
        lines = content.splitlines()

        def add_finding(rule_id: str, line_no: int, line_text: str) -> None:
            rule = RULES_BY_ID[rule_id]
            findings.append(
                DevWorkspaceFinding(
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

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue
            if stripped.startswith("#") or stripped.startswith("//"):
                continue

            # DEV-011: Hardcoded PAT / credentials (applies across workspace configs)
            m_url_cred = _RE_DEV_011_URL.search(raw_line)
            if m_url_cred and not PLACEHOLDER_VALUES.match(m_url_cred.group(1).strip()):
                add_finding("DEV-011", idx, raw_line)
            else:
                m_env_cred = _RE_DEV_011_ENV.search(raw_line)
                if m_env_cred and not PLACEHOLDER_VALUES.match(
                    m_env_cred.group(1).strip()
                ):
                    add_finding("DEV-011", idx, raw_line)

            if name == "tasks.json":
                if _RE_DEV_001.search(raw_line):
                    add_finding("DEV-001", idx, raw_line)
            elif name == "settings.json":
                if _RE_DEV_002.search(raw_line):
                    add_finding("DEV-002", idx, raw_line)
            elif name == ".gitconfig":
                if _RE_DEV_003.search(raw_line):
                    add_finding("DEV-003", idx, raw_line)
                if _RE_DEV_010.search(raw_line):
                    add_finding("DEV-010", idx, raw_line)
            elif name == ".gitmodules":
                if _RE_DEV_004.search(raw_line):
                    add_finding("DEV-004", idx, raw_line)
            elif is_hook:
                if _RE_DEV_005.search(raw_line):
                    add_finding("DEV-005", idx, raw_line)
            elif name in {".pre-commit-config.yaml", ".pre-commit-config.yml"}:
                if _RE_DEV_006.search(raw_line):
                    add_finding("DEV-006", idx, raw_line)
            elif name == "devcontainer.json":
                if _RE_DEV_007.search(raw_line):
                    add_finding("DEV-007", idx, raw_line)
                if _RE_DEV_008.search(raw_line):
                    add_finding("DEV-008", idx, raw_line)
            elif name == ".envrc":
                if _RE_DEV_009.search(raw_line):
                    add_finding("DEV-009", idx, raw_line)
            elif name in {"makefile", "gnumakefile", "justfile"}:
                if _RE_DEV_012.search(raw_line):
                    add_finding("DEV-012", idx, raw_line)

        return findings

    def audit_file(
        self, path: Path, base_dir: Path | None = None
    ) -> List[DevWorkspaceFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> DevWorkspaceAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[DevWorkspaceFinding] = []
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

        return DevWorkspaceAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_dev_workspace_trust(target_path: str | Path) -> DevWorkspaceAuditReport:
    """Convenience entrypoint for auditing developer workspace & Git trust configs."""
    return DevWorkspaceGitTrustAuditor().audit_directory(target_path)
