"""RT-76: Container, Dockerfile, Compose & Kubernetes Workload Security Auditor.

Deterministic static Red Team auditor for Dockerfiles (`Dockerfile*`, `*.dockerfile`),
Docker Compose (`docker-compose*.yml`/`.yaml`, `compose*.yml`/`.yaml`), and
Kubernetes / Helm workload manifests (`*.yaml`, `*.yml`). Pure Python 3 stdlib
(zero Docker daemon or external dependencies required). Detects:
- CKS-001: Privileged container execution (`privileged: true`)
- CKS-002: Host container runtime socket mount (`docker.sock`, `containerd.sock`, `crio.sock`)
- CKS-003: Shared host namespaces (`hostNetwork`, `hostPID`, `hostIPC`, `network_mode: host`)
- CKS-004: Dangerous Linux capabilities (`SYS_ADMIN`, `SYS_PTRACE`, `SYS_MODULE`, `NET_ADMIN`, `ALL`)
- CKS-005: Container configured to run as root (`USER root`/`0`, `runAsNonRoot: false`, `runAsUser: 0`)
- CKS-006: Privilege escalation allowed (`allowPrivilegeEscalation: true`, `no-new-privileges:false`)
- CKS-007: Sensitive host filesystem bind/`hostPath` mounts (`/etc`, `/proc`, `/sys`, `/root`, `/`)
- CKS-008: Overly permissive Kubernetes RBAC wildcards (`verbs: ["*"]`, `resources: ["*"]`, `cluster-admin`)
- CKS-009: Unpinned mutable container image tags (`:latest` in `FROM` or `image:`)
- CKS-010: Hardcoded secrets in Dockerfile `ENV`/`ARG` or Compose/K8s plaintext environment variables
- CKS-011: Unverified pipe-to-shell remote execution in Dockerfile (`curl|sh`, `wget|bash`)
- CKS-012: Automounted ServiceAccount token or explicitly writable root filesystem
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
    ".tox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:PASSWORD|PASSWD|SECRET|API_KEY|AUTH_TOKEN|ACCESS_KEY|PRIVATE_KEY|DB_PASS|JWT_SECRET|TOKEN)\s*[:=]\s*["\']?)([^"\'\s,;]{6,})(["\']?)',
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|your[_-]?.*|example[_-]?.*|placeholder.*|changeme.*|dummy.*|xxx+|\*+|replace[_-]?me.*|todo.*)$",
    re.IGNORECASE,
)


@dataclass
class ContainerK8sRule:
    """Metadata for a single Container / Kubernetes security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class ContainerK8sFinding:
    """A single deduplicated Container / Kubernetes security finding."""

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
class ContainerK8sAuditReport:
    """Aggregated Container & Kubernetes workload security audit report."""

    target: str
    scanned_files: int
    findings: List[ContainerK8sFinding]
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
            "# Container & Kubernetes Workload Security Audit Report (RT-76)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No container or Kubernetes security findings detected.")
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
                            "name": "cyber-audit-agent/container-k8s-workload-auditor",
                            "version": "1.0.0",
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: List[ContainerK8sRule] = [
    ContainerK8sRule(
        rule_id="CKS-001",
        title="Privileged Container Execution Enabled",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre_attack="T1611",
        category="Container Escape & Isolation",
        description=(
            "Container runs with `privileged: true`, disabling Linux namespace/seccomp "
            "isolation and granting near-root access to host kernel devices."
        ),
        remediation=(
            "Set `privileged: false` and grant only the minimal specific Linux capability "
            "if strictly required."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-002",
        title="Host Container Runtime Socket Mounted",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre_attack="T1611",
        category="Container Escape & Isolation",
        description=(
            "Mounting `/var/run/docker.sock`, `/run/containerd/containerd.sock`, or "
            "`/run/crio/crio.sock` allows the container to spawn privileged host containers "
            "and achieve full host root takeover."
        ),
        remediation=(
            "Remove container runtime socket mounts from workload specs; use rootless "
            "builders (Kaniko/Buildah) or a scoped read-only API proxy."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-003",
        title="Shared Host Namespace Enabled (hostNetwork / hostPID / hostIPC)",
        severity="HIGH",
        cwe="CWE-250",
        mitre_attack="T1611",
        category="Container Escape & Isolation",
        description=(
            "Workload shares the host network, PID, or IPC namespace (`hostNetwork: true`, "
            "`hostPID: true`, `hostIPC: true`, `network_mode: host`, `pid: host`), exposing "
            "host processes, loopback services, and shared memory."
        ),
        remediation=(
            "Disable `hostNetwork`, `hostPID`, and `hostIPC` (set to `false`) and expose "
            "only required ports via Kubernetes Services or isolated bridge networks."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-004",
        title="Dangerous Linux Capabilities Granted",
        severity="HIGH",
        cwe="CWE-250",
        mitre_attack="T1611",
        category="Privilege Escalation",
        description=(
            "Container adds high-risk Linux capabilities (`SYS_ADMIN`, `SYS_PTRACE`, "
            "`SYS_MODULE`, `NET_ADMIN`, `DAC_READ_SEARCH`, or `ALL`), enabling container "
            "escape, kernel module loading, or process memory inspection."
        ),
        remediation=(
            "Drop all capabilities (`drop: [\"ALL\"]`) and add back only minimal "
            "non-privileged capabilities (e.g., `NET_BIND_SERVICE`) if needed."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-005",
        title="Container Configured to Run as Root User",
        severity="HIGH",
        cwe="CWE-250",
        mitre_attack="T1610",
        category="Least Privilege",
        description=(
            "Dockerfile sets `USER root`/`USER 0` or Kubernetes manifest sets "
            "`runAsNonRoot: false` / `runAsUser: 0`, increasing blast radius on RCE."
        ),
        remediation=(
            "Create and switch to a dedicated non-root user (`USER 10001:10001`) in "
            "Dockerfiles and enforce `runAsNonRoot: true` with a non-zero `runAsUser`."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-006",
        title="Container Privilege Escalation Allowed",
        severity="HIGH",
        cwe="CWE-269",
        mitre_attack="T1611",
        category="Privilege Escalation",
        description=(
            "Workload explicitly allows privilege escalation (`allowPrivilegeEscalation: true` "
            "or `no-new-privileges:false`), letting setuid/setgid binaries gain elevated rights."
        ),
        remediation=(
            "Set `allowPrivilegeEscalation: false` in Kubernetes `securityContext` and "
            "`security_opt: [\"no-new-privileges:true\"]` in Compose."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-007",
        title="Sensitive Host Filesystem Mounted into Container",
        severity="HIGH",
        cwe="CWE-552",
        mitre_attack="T1611",
        category="Host Filesystem Exposure",
        description=(
            "Container bind-mounts or maps a sensitive host path (`/etc`, `/proc`, `/sys`, "
            "`/root`, `/var/log`, or `/`), risking host credential theft or config tampering."
        ),
        remediation=(
            "Replace `hostPath` / host bind mounts with Kubernetes `ConfigMap`, `Secret`, "
            "`emptyDir`, or isolated `PersistentVolumeClaim` volumes."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-008",
        title="Overly Permissive Kubernetes RBAC Wildcard or cluster-admin Binding",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre_attack="T1078.004",
        category="RBAC & Access Control",
        description=(
            "Kubernetes Role/ClusterRole grants wildcard permissions (`verbs: [\"*\"]`, "
            "`resources: [\"*\"]`, `apiGroups: [\"*\"]`) or binds `cluster-admin`, enabling "
            "full cluster compromise from a single pod."
        ),
        remediation=(
            "Apply least-privilege RBAC by enumerating explicit `apiGroups`, `resources`, "
            "and `verbs`, and avoid binding `cluster-admin` to workload ServiceAccounts."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-009",
        title="Unpinned Mutable Container Image Tag (:latest)",
        severity="MEDIUM",
        cwe="CWE-1104",
        mitre_attack="T1525",
        category="Supply Chain Security",
        description=(
            "Dockerfile `FROM` or workload `image:` uses the mutable `:latest` tag instead "
            "of an immutable version tag or SHA-256 digest, risking silent supply-chain drift."
        ),
        remediation=(
            "Pin base and workload images to an exact semantic version and immutable "
            "digest (e.g., `python:3.11.9-slim@sha256:...`)."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-010",
        title="Hardcoded Secret in Dockerfile ENV/ARG or Workload Manifest",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Plaintext secret, password, or API key is embedded in Dockerfile `ENV`/`ARG` "
            "or Compose/Kubernetes manifest `env` values, persisting inside image history "
            "and version control."
        ),
        remediation=(
            "Inject secrets at runtime using Kubernetes `secretKeyRef`, external secret "
            "managers, or BuildKit `--mount=type=secret` instead of `ENV`/`ARG`."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-011",
        title="Unverified Pipe-to-Shell Remote Execution in Dockerfile",
        severity="HIGH",
        cwe="CWE-829",
        mitre_attack="T1195.002",
        category="Supply Chain Security",
        description=(
            "Dockerfile downloads a remote script via `curl` or `wget` and pipes it directly "
            "into `sh`/`bash` without signature or SHA-256 checksum verification."
        ),
        remediation=(
            "Download artifacts to a file, verify their expected SHA-256 checksum or GPG "
            "signature, and then execute or install them."
        ),
    ),
    ContainerK8sRule(
        rule_id="CKS-012",
        title="Automounted ServiceAccount Token or Writable Root Filesystem",
        severity="MEDIUM",
        cwe="CWE-732",
        mitre_attack="T1528",
        category="Pod Hardening",
        description=(
            "Pod explicitly enables `automountServiceAccountToken: true` or sets "
            "`readOnlyRootFilesystem: false`, exposing Kubernetes API tokens unnecessarily "
            "or allowing runtime modification of container binaries."
        ),
        remediation=(
            "Set `automountServiceAccountToken: false` on pods that do not call the K8s API "
            "and enforce `readOnlyRootFilesystem: true` with `emptyDir` for scratch paths."
        ),
    ),
]

RULES_BY_ID: Dict[str, ContainerK8sRule] = {r.rule_id: r for r in RULES}

# Compiled regexes
_RE_CKS_001 = re.compile(r"^\s*privileged\s*:\s*true\b", re.IGNORECASE)
_RE_CKS_002 = re.compile(
    r"(?:/var/run/docker\.sock|/run/containerd/containerd\.sock|/run/crio/crio\.sock)",
    re.IGNORECASE,
)
_RE_CKS_003 = re.compile(
    r"^\s*(?:(?:hostNetwork|hostPID|hostIPC)\s*:\s*true|(?:network_mode|pid|ipc)\s*:\s*['\"]?host['\"]?)\b",
    re.IGNORECASE,
)
_RE_CKS_004 = re.compile(
    r"\b(?:CAP_)?(?:SYS_ADMIN|SYS_PTRACE|SYS_MODULE|NET_ADMIN|DAC_READ_SEARCH|DAC_OVERRIDE|SYS_RAWIO)\b|^\s*-\s*['\"]?ALL['\"]?\s*$",
    re.IGNORECASE,
)
_RE_CKS_005_DOCKER = re.compile(r"^\s*USER\s+(?:root|0(?::0)?)\b", re.IGNORECASE)
_RE_CKS_005_YAML = re.compile(
    r"^\s*(?:runAsNonRoot\s*:\s*false|runAsUser\s*:\s*0\b|user\s*:\s*['\"]?(?:root|0(?::0)?)['\"]?)\s*$",
    re.IGNORECASE,
)
_RE_CKS_006 = re.compile(
    r"(?:allowPrivilegeEscalation\s*:\s*true\b|no-new-privileges\s*:\s*false\b)",
    re.IGNORECASE,
)
_RE_CKS_007_HOSTPATH = re.compile(
    r"^\s*path\s*:\s*['\"]?(?:/|/etc(?:/.*)?|/proc(?:/.*)?|/sys(?:/.*)?|/root(?:/.*)?|/var/log(?:/.*)?)['\"]?\s*$",
    re.IGNORECASE,
)
_RE_CKS_007_BIND = re.compile(
    r"^\s*-\s*['\"]?(?:/|/etc|/proc|/sys|/root|/var/log):[^:\s]+",
    re.IGNORECASE,
)
_RE_CKS_008_WILDCARD = re.compile(
    r"^\s*(?:verbs|resources|apiGroups)\s*:\s*\[\s*['\"]?\*['\"]?\s*\]",
    re.IGNORECASE,
)
_RE_CKS_008_CLUSTER_ADMIN = re.compile(
    r"^\s*name\s*:\s*['\"]?cluster-admin['\"]?\s*$",
    re.IGNORECASE,
)
_RE_CKS_009_DOCKER = re.compile(r"^\s*FROM\s+\S+:latest(?:\s|$)", re.IGNORECASE)
_RE_CKS_009_YAML = re.compile(
    r"^\s*image\s*:\s*['\"]?[^\s'\"]+:latest['\"]?\s*$", re.IGNORECASE
)
_RE_CKS_010_DOCKER = re.compile(
    r"""^\s*(?:ENV|ARG)\s+[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|AUTH_TOKEN|ACCESS_KEY|PRIVATE_KEY|DB_PASS|JWT_SECRET|TOKEN)[A-Z0-9_]*(?:\s*=\s*|\s+)['"]?([^'"\s]{8,})['"]?""",
    re.IGNORECASE,
)
_RE_CKS_010_YAML_KV = re.compile(
    r"""^\s*(?:-\s*)?[A-Z0-9_]*(?:PASSWORD|PASSWD|SECRET|API_KEY|AUTH_TOKEN|ACCESS_KEY|PRIVATE_KEY|DB_PASS|JWT_SECRET|TOKEN)[A-Z0-9_]*\s*[:=]\s*['"]?([^'"\s#]{8,})['"]?""",
    re.IGNORECASE,
)
_RE_CKS_011 = re.compile(
    r"\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b",
    re.IGNORECASE,
)
_RE_CKS_012 = re.compile(
    r"^\s*(?:automountServiceAccountToken\s*:\s*true|readOnlyRootFilesystem\s*:\s*false)\b",
    re.IGNORECASE,
)

# Heuristic to recognize K8s/Compose YAML vs unrelated YAML (e.g., GitHub Actions)
_RE_CONTAINER_YAML_HINT = re.compile(
    r"(?:^\s*(?:apiVersion|kind|services|containers|securityContext|hostPath|ClusterRole|ClusterRoleBinding|Deployment|DaemonSet|StatefulSet|Pod)\s*:|^\s*image\s*:)",
    re.MULTILINE,
)


def _redact_evidence(snippet: str) -> str:
    """Redact credential-like tokens before embedding evidence in reports."""

    def _mask(match: re.Match[str]) -> str:
        return f"{match.group(1)}[REDACTED]{match.group(3) or ''}"

    redacted = SECRET_REDACT_REGEX.sub(_mask, snippet.strip())
    if len(redacted) > 220:
        return redacted[:217] + "..."
    return redacted


def _compute_risk_and_grade(findings: List[ContainerK8sFinding]) -> Tuple[int, str]:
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


class ContainerK8sWorkloadAuditor:
    """Static Red Team auditor for Dockerfiles, Compose, and Kubernetes manifests."""

    def is_candidate_file(self, path: Path) -> bool:
        name = path.name.lower()
        suffix = path.suffix.lower()
        if (
            name == "dockerfile"
            or name.startswith("dockerfile.")
            or name.endswith(".dockerfile")
        ):
            return True
        if suffix in {".yml", ".yaml"}:
            return True
        return False

    def _is_dockerfile(self, path: Path) -> bool:
        name = path.name.lower()
        return (
            name == "dockerfile"
            or name.startswith("dockerfile.")
            or name.endswith(".dockerfile")
        )

    def audit_content(
        self, content: str, file_path: str
    ) -> List[ContainerK8sFinding]:
        p = Path(file_path)
        is_docker = self._is_dockerfile(p)
        is_yaml = p.suffix.lower() in {".yml", ".yaml"}

        if not (is_docker or is_yaml):
            return []

        if is_yaml and not _RE_CONTAINER_YAML_HINT.search(content):
            return []

        findings: List[ContainerK8sFinding] = []
        lines = content.splitlines()

        def add_finding(rule_id: str, line_no: int, line_text: str) -> None:
            rule = RULES_BY_ID[rule_id]
            findings.append(
                ContainerK8sFinding(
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

        in_cap_drop_block = False
        in_cap_add_block = False
        in_hostpath_block = False

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue

            if is_docker:
                # CKS-005: USER root / 0
                if _RE_CKS_005_DOCKER.search(raw_line):
                    add_finding("CKS-005", idx, raw_line)

                # CKS-009: FROM ...:latest
                if _RE_CKS_009_DOCKER.search(raw_line):
                    add_finding("CKS-009", idx, raw_line)

                # CKS-010: Hardcoded secret in ENV/ARG
                m_sec = _RE_CKS_010_DOCKER.search(raw_line)
                if m_sec and not PLACEHOLDER_VALUES.match(m_sec.group(1).strip()):
                    add_finding("CKS-010", idx, raw_line)

                # CKS-011: curl/wget | sh/bash
                if _RE_CKS_011.search(raw_line):
                    add_finding("CKS-011", idx, raw_line)
                continue

            # Track simple YAML block context for capabilities.drop vs capabilities.add & hostPath
            lower = stripped.lower()
            if lower.startswith("drop:"):
                in_cap_drop_block = True
                in_cap_add_block = False
                continue
            if lower.startswith("add:") or lower.startswith("cap_add:"):
                in_cap_add_block = True
                in_cap_drop_block = False
            elif not stripped.startswith("-"):
                in_cap_drop_block = False
                in_cap_add_block = False

            if lower.startswith("hostpath:"):
                in_hostpath_block = True
            elif not lower.startswith("path:") and not lower.startswith("type:"):
                in_hostpath_block = False

            # CKS-001: privileged: true
            if _RE_CKS_001.search(raw_line):
                add_finding("CKS-001", idx, raw_line)

            # CKS-002: container runtime socket mount
            if _RE_CKS_002.search(raw_line):
                add_finding("CKS-002", idx, raw_line)

            # CKS-003: hostNetwork / hostPID / hostIPC / network_mode: host
            if _RE_CKS_003.search(raw_line):
                add_finding("CKS-003", idx, raw_line)

            # CKS-004: dangerous Linux capabilities (ignore capabilities.drop: [ALL])
            if not in_cap_drop_block and (
                in_cap_add_block or "cap_add" in lower or "add:" in lower
            ):
                if _RE_CKS_004.search(raw_line):
                    add_finding("CKS-004", idx, raw_line)
            elif not in_cap_drop_block and re.search(
                r"\b(?:CAP_)?(?:SYS_ADMIN|SYS_PTRACE|SYS_MODULE|NET_ADMIN|DAC_READ_SEARCH)\b",
                raw_line,
            ):
                add_finding("CKS-004", idx, raw_line)

            # CKS-005: runAsNonRoot: false / runAsUser: 0 / user: root
            if _RE_CKS_005_YAML.search(raw_line):
                add_finding("CKS-005", idx, raw_line)

            # CKS-006: allowPrivilegeEscalation: true / no-new-privileges:false
            if _RE_CKS_006.search(raw_line):
                add_finding("CKS-006", idx, raw_line)

            # CKS-007: sensitive hostPath or Compose bind mount
            if (in_hostpath_block and _RE_CKS_007_HOSTPATH.search(raw_line)) or (
                _RE_CKS_007_BIND.search(raw_line)
            ):
                add_finding("CKS-007", idx, raw_line)

            # CKS-008: RBAC wildcard or cluster-admin
            if _RE_CKS_008_WILDCARD.search(raw_line) or _RE_CKS_008_CLUSTER_ADMIN.search(
                raw_line
            ):
                add_finding("CKS-008", idx, raw_line)

            # CKS-009: unpinned :latest image
            if _RE_CKS_009_YAML.search(raw_line):
                add_finding("CKS-009", idx, raw_line)

            # CKS-010: hardcoded secret in Compose/K8s env
            m_yaml_sec = _RE_CKS_010_YAML_KV.search(raw_line)
            if m_yaml_sec:
                val = m_yaml_sec.group(1).strip()
                if not PLACEHOLDER_VALUES.match(val):
                    add_finding("CKS-010", idx, raw_line)

            # CKS-012: automountServiceAccountToken: true or readOnlyRootFilesystem: false
            if _RE_CKS_012.search(raw_line):
                add_finding("CKS-012", idx, raw_line)

        return findings

    def audit_file(
        self, path: Path, base_dir: Path | None = None
    ) -> List[ContainerK8sFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> ContainerK8sAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[ContainerK8sFinding] = []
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

        return ContainerK8sAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_container_k8s_workloads(
    target_path: str | Path,
) -> ContainerK8sAuditReport:
    """Convenience entrypoint for auditing Dockerfiles, Compose, and K8s manifests."""
    return ContainerK8sWorkloadAuditor().audit_directory(target_path)
