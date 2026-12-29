"""RT-21: CI/CD Pipeline & GitHub Actions Security Auditor.

Offline, Docker-free static analyzer for GitHub Actions workflows (.github/workflows/*.yml)
and GitLab CI configs (.gitlab-ci.yml). Detects:
- Pwn-request RCE (`pull_request_target` + checking out PR head)
- Script injection via untrusted `${{ github.event.* }}` expressions in `run:` blocks
- Unpinned third-party actions (tag/branch instead of 40-char commit SHA)
- Overly broad or missing `permissions:` (`write-all`)
- Self-hosted runners exposed to untrusted PR/issue triggers
- Secret exposure in `run:` commands or `secrets: inherit`
- Remote pipe-to-shell execution (`curl | bash`, `wget | sh`)
- Missing `timeout-minutes` on jobs

Produces CWE + MITRE ATT&CK tags, a 0-100 pipeline security score, risk grade (A-F),
and actionable remediation steps.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

try:
    import yaml  # type: ignore
except ImportError:  # pragma: no cover
    yaml = None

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

UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.(?:"
    r"event\.issue\.(?:title|body)"
    r"|event\.pull_request\.(?:title|body|head\.ref|head\.label)"
    r"|event\.comment\.body"
    r"|event\.review\.body"
    r"|event\.discussion\.(?:title|body)"
    r"|event\.commits\[[^\]]*\]\.message"
    r"|event\.head_commit\.message"
    r"|head_ref"
    r")\s*\}\}",
    flags=re.IGNORECASE,
)

PR_HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref",
    flags=re.IGNORECASE,
)

SHA_PIN_RE = re.compile(r"@[0-9a-fA-F]{40}$")
PIPE_SHELL_RE = re.compile(r"(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b", flags=re.IGNORECASE)
SECRET_LEAK_RE = re.compile(
    r"(?:echo|printf|curl|wget)\b[^\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}",
    flags=re.IGNORECASE,
)
UNTRUSTED_TRIGGERS = {"pull_request", "pull_request_target", "issue_comment", "issues", "discussion"}


@dataclass
class CICDFinding:
    rule_id: str
    title: str
    severity: str
    platform: str  # github_actions | gitlab_ci
    source: str
    location: str
    description: str
    evidence: str
    remediation: str
    cwe: str
    mitre_attack: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class CICDAuditReport:
    target: str
    files_scanned: int = 0
    pipeline_score: int = 100
    risk_grade: str = "A"
    findings: List[CICDFinding] = field(default_factory=list)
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
            "pipeline_score": self.pipeline_score,
            "risk_grade": self.risk_grade,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


def _compute_score_and_grade(findings: Sequence[CICDFinding]) -> Tuple[int, str]:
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


def _extract_triggers(workflow: Dict[str, Any]) -> set[str]:
    # PyYAML 1.1 parses bare `on:` as boolean True
    raw_on = workflow.get("on") if "on" in workflow else workflow.get(True)
    if isinstance(raw_on, str):
        return {raw_on.strip().lower()}
    if isinstance(raw_on, list):
        return {str(x).strip().lower() for x in raw_on if str(x).strip()}
    if isinstance(raw_on, dict):
        return {str(k).strip().lower() for k in raw_on.keys()}
    return set()


def _is_self_hosted(runs_on: Any) -> bool:
    if isinstance(runs_on, str):
        return "self-hosted" in runs_on.lower()
    if isinstance(runs_on, list):
        return any("self-hosted" in str(x).lower() for x in runs_on)
    return False


def audit_github_workflow(workflow: Dict[str, Any], source: str = "<workflow>") -> List[CICDFinding]:
    """Audit a parsed GitHub Actions workflow dictionary."""
    findings: List[CICDFinding] = []
    if not isinstance(workflow, dict):
        return findings

    triggers = _extract_triggers(workflow)
    top_perms = workflow.get("permissions")

    # 1. Top-level permissions check
    if top_perms == "write-all":
        findings.append(
            CICDFinding(
                rule_id="CICD-004",
                title="Overly Permissive Workflow Token (permissions: write-all)",
                severity="HIGH",
                platform="github_actions",
                source=source,
                location="workflow.permissions",
                description="Workflow grants full write-all permissions to GITHUB_TOKEN.",
                evidence="permissions: write-all",
                remediation="Set minimal explicit permissions (e.g. `permissions: { contents: read }`).",
                cwe="CWE-250",
                mitre_attack="T1078.004",
            )
        )
    elif top_perms is None:
        findings.append(
            CICDFinding(
                rule_id="CICD-004",
                title="Missing Explicit Top-Level permissions Block",
                severity="MEDIUM",
                platform="github_actions",
                source=source,
                location="workflow.permissions",
                description="Workflow does not declare explicit least-privilege GITHUB_TOKEN permissions.",
                evidence="permissions block absent",
                remediation="Add top-level `permissions: { contents: read }` and elevate only per-job if required.",
                cwe="CWE-250",
                mitre_attack="T1078.004",
            )
        )

    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return findings

    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_loc = f"jobs.{job_id}"

        # 2. Job-level write-all
        if job.get("permissions") == "write-all":
            findings.append(
                CICDFinding(
                    rule_id="CICD-004",
                    title=f"Job '{job_id}' Grants permissions: write-all",
                    severity="HIGH",
                    platform="github_actions",
                    source=source,
                    location=f"{job_loc}.permissions",
                    description="Job grants unrestricted write-all GITHUB_TOKEN scope.",
                    evidence=f"{job_loc}: permissions=write-all",
                    remediation="Scope job permissions to only the specific scopes needed.",
                    cwe="CWE-250",
                    mitre_attack="T1078.004",
                )
            )

        # 3. secrets: inherit on reusable workflow
        if job.get("secrets") == "inherit":
            findings.append(
                CICDFinding(
                    rule_id="CICD-006",
                    title=f"Job '{job_id}' Passes All Repository Secrets via secrets: inherit",
                    severity="HIGH",
                    platform="github_actions",
                    source=source,
                    location=f"{job_loc}.secrets",
                    description="Passing `secrets: inherit` exposes every repo/org secret to the called workflow.",
                    evidence=f"{job_loc}: secrets=inherit, uses={job.get('uses')}",
                    remediation="Pass only the individual required secrets explicitly.",
                    cwe="CWE-200",
                    mitre_attack="T1552.001",
                )
            )

        # 4. Self-hosted runner on untrusted PR/issue triggers
        if _is_self_hosted(job.get("runs-on")) and triggers.intersection(UNTRUSTED_TRIGGERS):
            findings.append(
                CICDFinding(
                    rule_id="CICD-005",
                    title="Self-Hosted Runner Exposed to Untrusted Trigger(s)",
                    severity="HIGH",
                    platform="github_actions",
                    source=source,
                    location=f"{job_loc}.runs-on",
                    description="Self-hosted runner executes on PR/issue events where external contributors can run arbitrary code.",
                    evidence=f"runs-on={job.get('runs-on')}, triggers={sorted(triggers)}",
                    remediation="Use ephemeral GitHub-hosted runners for public/PR workflows, or gate with maintainer approval.",
                    cwe="CWE-269",
                    mitre_attack="T1059",
                )
            )

        # 5. Missing timeout-minutes (only for non-reusable jobs with steps)
        steps = job.get("steps")
        if isinstance(steps, list) and "timeout-minutes" not in job:
            findings.append(
                CICDFinding(
                    rule_id="CICD-008",
                    title=f"Job '{job_id}' Missing timeout-minutes",
                    severity="LOW",
                    platform="github_actions",
                    source=source,
                    location=job_loc,
                    description="Jobs without timeout-minutes default to 360 minutes, risking runaway runner exhaustion.",
                    evidence=f"{job_loc} has no timeout-minutes",
                    remediation="Set a bounded `timeout-minutes` (e.g. 15 or 30) on every job.",
                    cwe="CWE-400",
                    mitre_attack="T1499",
                )
            )

        if not isinstance(steps, list):
            continue

        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            step_name = str(step.get("name") or f"step[{idx}]")
            step_loc = f"{job_loc}.steps[{idx}]({step_name})"
            uses = str(step.get("uses") or "").strip()
            run_cmd = str(step.get("run") or "")
            step_with = step.get("with") if isinstance(step.get("with"), dict) else {}

            # 6. Pwn-request: pull_request_target + checkout of PR head
            if "pull_request_target" in triggers and uses.lower().startswith("actions/checkout"):
                ref_val = str(step_with.get("ref") or "")
                if PR_HEAD_REF_RE.search(ref_val):
                    findings.append(
                        CICDFinding(
                            rule_id="CICD-001",
                            title="Pwn-Request RCE: pull_request_target Checks Out Untrusted PR Head",
                            severity="CRITICAL",
                            platform="github_actions",
                            source=source,
                            location=step_loc,
                            description="Checking out untrusted fork code under `pull_request_target` executes attacker code with write token & secrets.",
                            evidence=f"trigger=pull_request_target, uses={uses}, with.ref={ref_val}",
                            remediation="Switch to `pull_request` trigger or never checkout/execute untrusted PR head in `pull_request_target`.",
                            cwe="CWE-94",
                            mitre_attack="T1195.002",
                        )
                    )

            # 7. Unpinned third-party action
            if uses and not uses.startswith("./") and not uses.startswith("docker://"):
                if "@" in uses and not SHA_PIN_RE.search(uses):
                    findings.append(
                        CICDFinding(
                            rule_id="CICD-003",
                            title=f"Unpinned GitHub Action Reference: {uses}",
                            severity="HIGH",
                            platform="github_actions",
                            source=source,
                            location=step_loc,
                            description="Mutable tags/branches (e.g. @v4, @main) can be hijacked upstream to inject malicious code.",
                            evidence=f"uses: {uses}",
                            remediation="Pin actions to an immutable 40-character commit SHA (with version comment).",
                            cwe="CWE-829",
                            mitre_attack="T1195.002",
                        )
                    )

            # 8. Script injection in run:
            if run_cmd:
                inj_matches = UNTRUSTED_EXPR_RE.findall(run_cmd)
                if inj_matches:
                    findings.append(
                        CICDFinding(
                            rule_id="CICD-002",
                            title="GitHub Actions Script Injection via Untrusted Expression",
                            severity="CRITICAL",
                            platform="github_actions",
                            source=source,
                            location=step_loc,
                            description="Interpolating untrusted event fields directly inside `run:` allows arbitrary shell command injection.",
                            evidence=f"expressions={sorted(set(inj_matches))}",
                            remediation="Pass untrusted fields via `env:` variables and quote them safely (`\"$VAR\"`) in shell scripts.",
                            cwe="CWE-78",
                            mitre_attack="T1059",
                        )
                    )

                # 9. Secret leak in run:
                if SECRET_LEAK_RE.search(run_cmd):
                    findings.append(
                        CICDFinding(
                            rule_id="CICD-006",
                            title="Potential Secret Exposure/Exfiltration in run Block",
                            severity="CRITICAL",
                            platform="github_actions",
                            source=source,
                            location=step_loc,
                            description="Command prints or transmits a `${{ secrets.* }}` expression directly in shell.",
                            evidence=run_cmd.strip()[:160],
                            remediation="Pass secrets via `env:` only to trusted binaries; never echo or send secrets to unverified endpoints.",
                            cwe="CWE-200",
                            mitre_attack="T1552.001",
                        )
                    )

                # 10. Remote pipe-to-shell
                if PIPE_SHELL_RE.search(run_cmd):
                    findings.append(
                        CICDFinding(
                            rule_id="CICD-007",
                            title="Unverified Remote Script Piped Directly to Shell",
                            severity="HIGH",
                            platform="github_actions",
                            source=source,
                            location=step_loc,
                            description="Piping `curl`/`wget` output directly into `sh`/`bash` executes unverified remote code.",
                            evidence=run_cmd.strip()[:160],
                            remediation="Download the artifact, verify its SHA-256 checksum or GPG signature, then execute.",
                            cwe="CWE-829",
                            mitre_attack="T1195.002",
                        )
                    )

    return findings


def audit_gitlab_ci(config: Dict[str, Any], source: str = ".gitlab-ci.yml") -> List[CICDFinding]:
    """Audit a parsed GitLab CI configuration dictionary."""
    findings: List[CICDFinding] = []
    if not isinstance(config, dict):
        return findings

    for job_name, job in config.items():
        if not isinstance(job, dict) or str(job_name).startswith("."):
            continue
        scripts: List[str] = []
        for key in ("before_script", "script", "after_script"):
            val = job.get(key)
            if isinstance(val, list):
                scripts.extend(str(x) for x in val)
            elif isinstance(val, str):
                scripts.append(val)

        for line in scripts:
            if PIPE_SHELL_RE.search(line):
                findings.append(
                    CICDFinding(
                        rule_id="CICD-007",
                        title="Unverified Remote Script Piped to Shell in GitLab CI",
                        severity="HIGH",
                        platform="gitlab_ci",
                        source=source,
                        location=f"job.{job_name}",
                        description="GitLab CI script pipes downloaded content directly into a shell.",
                        evidence=line.strip()[:160],
                        remediation="Download script, verify SHA-256 checksum, then execute.",
                        cwe="CWE-829",
                        mitre_attack="T1195.002",
                    )
                )

        services = job.get("services") or []
        if any("docker:dind" in str(s).lower() for s in (services if isinstance(services, list) else [services])):
            variables = job.get("variables") if isinstance(job.get("variables"), dict) else {}
            if str(variables.get("DOCKER_TLS_CERTDIR", "")).strip() == "":
                findings.append(
                    CICDFinding(
                        rule_id="CICD-009",
                        title="GitLab CI docker:dind With TLS Disabled",
                        severity="HIGH",
                        platform="gitlab_ci",
                        source=source,
                        location=f"job.{job_name}.services",
                        description="Running docker:dind with empty DOCKER_TLS_CERTDIR exposes unencrypted Docker daemon.",
                        evidence="service=docker:dind, DOCKER_TLS_CERTDIR=''",
                        remediation="Set `DOCKER_TLS_CERTDIR: /certs` or switch to rootless build tools (Kaniko/Buildah).",
                        cwe="CWE-319",
                        mitre_attack="T1611",
                    )
                )
    return findings


def audit_cicd_path(
    target_path: str | Path,
    allowed_extensions: Iterable[str] = (".yml", ".yaml"),
) -> CICDAuditReport:
    """Scan a single CI/CD workflow file or directory for pipeline security issues."""
    root = Path(target_path).resolve()
    report = CICDAuditReport(target=str(root))
    exts = {e.lower() for e in allowed_extensions}

    if not root.exists():
        report.errors.append(f"Target path does not exist: {root}")
        return report
    if yaml is None:
        report.errors.append("PyYAML is not installed; cannot parse CI/CD YAML files.")
        return report

    files: List[Path] = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in exts
    )

    for file_path in files:
        try:
            raw = file_path.read_bytes()
            if len(raw) > MAX_FILE_BYTES:
                raise ValueError(f"File exceeds {MAX_FILE_BYTES} byte limit")
            doc = yaml.safe_load(raw.decode("utf-8", errors="replace"))
        except Exception as exc:
            report.errors.append(f"{file_path.name}: {exc}")
            continue

        if not isinstance(doc, dict):
            continue

        name_low = file_path.name.lower()
        is_gh = "jobs" in doc and ("on" in doc or True in doc)
        is_gl = name_low == ".gitlab-ci.yml" or ("stages" in doc and not is_gh)

        if is_gh:
            report.files_scanned += 1
            report.findings.extend(audit_github_workflow(doc, source=str(file_path)))
        elif is_gl:
            report.files_scanned += 1
            report.findings.extend(audit_gitlab_ci(doc, source=str(file_path)))

    report.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
    report.pipeline_score, report.risk_grade = _compute_score_and_grade(report.findings)
    return report
