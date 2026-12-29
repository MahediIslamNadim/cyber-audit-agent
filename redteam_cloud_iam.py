"""RT-19: Cloud, IAM & Zero-Trust Policy Auditor.

Static, offline, Docker-free analyzer for:
- AWS IAM JSON policies (wildcards, public principals, priv-esc combos, missing MFA/ExternalId conditions)
- GCP IAM bindings JSON (allUsers / allAuthenticatedUsers, primitive owner/editor roles)
- Azure RBAC role definition JSON (wildcard actions/notActions bypass, overly broad assignable scopes)
- Kubernetes RBAC YAML/JSON manifests (cluster-admin, wildcard verbs/resources, secrets, pods/exec, impersonate, anonymous)

Produces CWE + MITRE ATT&CK Cloud tags, Zero-Trust least-privilege score (0-100),
and actionable remediation recommendations.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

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

# Known AWS IAM privilege-escalation action patterns
AWS_PRIVESC_ACTIONS: Dict[str, Tuple[str, str]] = {
    "iam:createpolicyversion": (
        "CRITICAL",
        "Can create a new default policy version with arbitrary admin permissions.",
    ),
    "iam:setdefaultpolicyversion": (
        "HIGH",
        "Can revert/activate an older overly permissive IAM policy version.",
    ),
    "iam:attachuserpolicy": (
        "CRITICAL",
        "Can attach AdministratorAccess or any managed policy to a user.",
    ),
    "iam:attachrolepolicy": (
        "CRITICAL",
        "Can attach AdministratorAccess or any managed policy to a role.",
    ),
    "iam:attachgrouppolicy": (
        "CRITICAL",
        "Can attach AdministratorAccess or any managed policy to a group.",
    ),
    "iam:putuserpolicy": (
        "CRITICAL",
        "Can inject inline IAM policies directly onto a user.",
    ),
    "iam:putrolepolicy": (
        "CRITICAL",
        "Can inject inline IAM policies directly onto a role.",
    ),
    "iam:putgrouppolicy": (
        "HIGH",
        "Can inject inline IAM policies directly onto a group.",
    ),
    "iam:createaccesskey": (
        "HIGH",
        "Can mint persistent access keys for another principal.",
    ),
    "iam:updateloginprofile": (
        "CRITICAL",
        "Can reset console passwords for other IAM users.",
    ),
    "iam:passrole": (
        "HIGH",
        "Can pass privileged IAM roles to compute/serverless services for lateral escalation.",
    ),
    "sts:assumerole": (
        "MEDIUM",
        "Broad AssumeRole permission may enable cross-account or privilege-escalation chains.",
    ),
}

AWS_COMPUTE_LAUNCH_ACTIONS = {
    "lambda:createfunction",
    "lambda:updatefunctioncode",
    "ec2:runinstances",
    "ecs:registertaskdefinition",
    "ecs:runtask",
    "glue:createdevendpoint",
    "cloudformation:createstack",
}

GCP_PRIMITIVE_ROLES = {
    "roles/owner": ("CRITICAL", "GCP primitive Owner role grants full project/billing/IAM control."),
    "roles/editor": ("HIGH", "GCP primitive Editor role grants broad read/write access across services."),
}

GCP_PUBLIC_MEMBERS = {"allusers", "allauthenticatedusers"}

K8S_DANGEROUS_RESOURCES = {
    "secrets": ("HIGH", "Access to Kubernetes secrets exposes credentials and tokens."),
    "pods/exec": ("CRITICAL", "pods/exec allows interactive RCE inside running containers."),
    "pods/attach": ("HIGH", "pods/attach allows attaching to container stdin/stdout."),
    "roles": ("HIGH", "Modifying RBAC Roles enables privilege escalation."),
    "clusterroles": ("CRITICAL", "Modifying ClusterRoles enables cluster-wide privilege escalation."),
    "rolebindings": ("HIGH", "Modifying RoleBindings enables privilege escalation."),
    "clusterrolebindings": ("CRITICAL", "Modifying ClusterRoleBindings enables cluster-wide takeover."),
}

K8S_DANGEROUS_VERBS = {"impersonate", "bind", "escalate"}
K8S_ANON_SUBJECTS = {"system:anonymous", "system:unauthenticated"}

MAX_FILE_BYTES = 512 * 1024


@dataclass
class IAMFinding:
    rule_id: str
    title: str
    severity: str
    provider: str  # aws | gcp | azure | kubernetes
    source: str
    description: str
    evidence: str
    remediation: str
    cwe: str
    mitre_attack: str
    statement_ref: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class IAMAuditReport:
    target: str
    provider_counts: Dict[str, int] = field(default_factory=dict)
    files_scanned: int = 0
    zero_trust_score: int = 100
    risk_grade: str = "A"
    findings: List[IAMFinding] = field(default_factory=list)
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
            "provider_counts": self.provider_counts,
            "severity_counts": self.severity_counts(),
            "zero_trust_score": self.zero_trust_score,
            "risk_grade": self.risk_grade,
            "findings": [f.to_dict() for f in self.findings],
            "errors": self.errors,
        }


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _normalize_str_list(value: Any) -> List[str]:
    return [str(item).strip() for item in _as_list(value) if str(item).strip()]


def _compute_score_and_grade(findings: Sequence[IAMFinding]) -> Tuple[int, str]:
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


def _is_public_aws_principal(principal: Any) -> bool:
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for key in ("AWS", "Service", "Federated"):
            for item in _normalize_str_list(principal.get(key)):
                if item == "*" or item.endswith(":root") and item == "*:root":
                    return True
    if isinstance(principal, list):
        return any(str(p).strip() == "*" for p in principal)
    return False


def _has_mfa_condition(condition: Any) -> bool:
    if not isinstance(condition, dict):
        return False
    text = json.dumps(condition).lower()
    return "multifactorauthpresent" in text and "true" in text


def _has_external_id_condition(condition: Any) -> bool:
    if not isinstance(condition, dict):
        return False
    return "externalid" in json.dumps(condition).lower()


def _has_network_restriction(condition: Any) -> bool:
    if not isinstance(condition, dict):
        return False
    text = json.dumps(condition).lower()
    return any(k in text for k in ("sourceip", "sourcevpc", "sourcevpce", "aws:principalorgid"))


def audit_aws_iam_policy(policy: Dict[str, Any], source: str = "<inline>") -> List[IAMFinding]:
    """Analyze an AWS IAM identity or resource-based policy JSON document."""
    findings: List[IAMFinding] = []
    statements = _as_list(policy.get("Statement"))
    all_allowed_actions: set[str] = set()

    for idx, stmt in enumerate(statements):
        if not isinstance(stmt, dict):
            continue
        effect = str(stmt.get("Effect", "")).strip()
        if effect.lower() != "allow":
            continue

        sid = str(stmt.get("Sid") or f"Statement[{idx}]")
        actions = [a.lower() for a in _normalize_str_list(stmt.get("Action"))]
        not_actions = [a.lower() for a in _normalize_str_list(stmt.get("NotAction"))]
        resources = _normalize_str_list(stmt.get("Resource"))
        condition = stmt.get("Condition")
        principal = stmt.get("Principal")

        all_allowed_actions.update(actions)

        # 1. Full wildcard Action: "*"
        if "*" in actions or "*:*" in actions:
            findings.append(
                IAMFinding(
                    rule_id="IAM-AWS-001",
                    title="Full Wildcard Administrator Action (*)",
                    severity="CRITICAL",
                    provider="aws",
                    source=source,
                    statement_ref=sid,
                    description="Policy statement allows every AWS action ('*') violating least privilege.",
                    evidence=f"Effect=Allow, Action={actions}, Resource={resources}",
                    remediation="Replace '*' with the exact minimal service:Action list required for the workload.",
                    cwe="CWE-250",
                    mitre_attack="T1078.004",
                )
            )
        else:
            # Service-level wildcard (e.g. iam:*, s3:*)
            svc_wildcards = [a for a in actions if re.fullmatch(r"[a-z0-9-]+:\*", a)]
            if svc_wildcards:
                sev = "CRITICAL" if any(a in ("iam:*", "sts:*", "kms:*", "organizations:*") for a in svc_wildcards) else "HIGH"
                findings.append(
                    IAMFinding(
                        rule_id="IAM-AWS-002",
                        title="Service-Level Wildcard Action",
                        severity=sev,
                        provider="aws",
                        source=source,
                        statement_ref=sid,
                        description=f"Statement grants wildcard permissions on service(s): {', '.join(svc_wildcards)}.",
                        evidence=f"Action={svc_wildcards}, Resource={resources}",
                        remediation="Scope actions to explicit read/write operations instead of service:*.",
                        cwe="CWE-269",
                        mitre_attack="T1098",
                    )
                )

        # 2. NotAction with Allow
        if not_actions:
            findings.append(
                IAMFinding(
                    rule_id="IAM-AWS-003",
                    title="Permissive Allow with NotAction",
                    severity="HIGH",
                    provider="aws",
                    source=source,
                    statement_ref=sid,
                    description="Using Allow with NotAction implicitly grants every action not listed, including newly released AWS services.",
                    evidence=f"NotAction={not_actions}",
                    remediation="Convert to explicit Allow Action lists, or use Deny + NotAction for guardrails.",
                    cwe="CWE-732",
                    mitre_attack="T1078.004",
                )
            )

        # 3. Public / anonymous Principal
        if principal is not None and _is_public_aws_principal(principal):
            has_cond = _has_network_restriction(condition) or _has_external_id_condition(condition)
            findings.append(
                IAMFinding(
                    rule_id="IAM-AWS-004",
                    title="Public/Wildcard Principal (*)",
                    severity="HIGH" if has_cond else "CRITICAL",
                    provider="aws",
                    source=source,
                    statement_ref=sid,
                    description="Resource or trust policy allows any anonymous AWS principal ('*').",
                    evidence=f"Principal={principal}, HasCondition={bool(condition)}",
                    remediation="Restrict Principal to explicit AWS account/role ARNs and enforce aws:PrincipalOrgID or aws:SourceIp conditions.",
                    cwe="CWE-284",
                    mitre_attack="T1190",
                )
            )

        # 4. Wildcard Resource on sensitive/mutating actions
        if "*" in resources and not ("*" in actions or "*:*" in actions):
            if any(a.startswith(("iam:", "kms:", "s3:put", "s3:delete", "secretsmanager:")) for a in actions):
                findings.append(
                    IAMFinding(
                        rule_id="IAM-AWS-005",
                        title="Unscoped Wildcard Resource (*) for Sensitive Action",
                        severity="HIGH",
                        provider="aws",
                        source=source,
                        statement_ref=sid,
                        description="Sensitive AWS actions are granted across Resource '*' rather than specific ARNs.",
                        evidence=f"Action={actions[:6]}, Resource=['*']",
                        remediation="Pin Resource to explicit ARNs (bucket, key, secret, or role prefix).",
                        cwe="CWE-732",
                        mitre_attack="T1078.004",
                    )
                )

        # 5. Privilege escalation actions
        for action in actions:
            if action in AWS_PRIVESC_ACTIONS:
                sev, desc = AWS_PRIVESC_ACTIONS[action]
                if action == "sts:assumerole":
                    if "*" in resources and not (_has_external_id_condition(condition) or _has_mfa_condition(condition)):
                        findings.append(
                            IAMFinding(
                                rule_id="IAM-AWS-006",
                                title="Unrestricted sts:AssumeRole Without MFA/ExternalId",
                                severity="HIGH",
                                provider="aws",
                                source=source,
                                statement_ref=sid,
                                description="Allows assuming any role ('*') without MFA or sts:ExternalId condition (confused deputy risk).",
                                evidence=f"Action={action}, Resource={resources}, Condition={condition}",
                                remediation="Specify target role ARNs and require aws:MultiFactorAuthPresent=true or sts:ExternalId.",
                                cwe="CWE-269",
                                mitre_attack="T1078.004",
                            )
                        )
                else:
                    findings.append(
                        IAMFinding(
                            rule_id="IAM-AWS-007",
                            title=f"Privilege Escalation Action: {action}",
                            severity=sev,
                            provider="aws",
                            source=source,
                            statement_ref=sid,
                            description=desc,
                            evidence=f"Action={action}, Resource={resources}",
                            remediation=f"Restrict {action} to dedicated admin roles with MFA, permissions boundaries, and change approval.",
                            cwe="CWE-269",
                            mitre_attack="T1098",
                        )
                    )

        # 6. Missing MFA on trust policy AssumeRole
        if "sts:assumerole" in actions and principal is not None and not _has_mfa_condition(condition):
            if not _has_external_id_condition(condition):
                findings.append(
                    IAMFinding(
                        rule_id="IAM-AWS-008",
                        title="AssumeRole Trust Policy Missing MFA or ExternalId",
                        severity="MEDIUM",
                        provider="aws",
                        source=source,
                        statement_ref=sid,
                        description="Trust policy allows sts:AssumeRole without requiring MFA or sts:ExternalId.",
                        evidence=f"Principal={principal}, Condition={condition}",
                        remediation="Add Condition requiring aws:MultiFactorAuthPresent=true (for humans) or sts:ExternalId (for cross-account roles).",
                        cwe="CWE-308",
                        mitre_attack="T1078.004",
                    )
                )

    # 7. Cross-statement combo: iam:PassRole + compute launch
    if "iam:passrole" in all_allowed_actions or "iam:*" in all_allowed_actions or "*" in all_allowed_actions:
        combos = sorted(all_allowed_actions.intersection(AWS_COMPUTE_LAUNCH_ACTIONS))
        if combos:
            findings.append(
                IAMFinding(
                    rule_id="IAM-AWS-009",
                    title="PassRole + Compute Launch Privilege Escalation Chain",
                    severity="CRITICAL",
                    provider="aws",
                    source=source,
                    statement_ref="Policy-Wide",
                    description="Combining iam:PassRole with compute creation allows escalating to any passable role's privileges.",
                    evidence=f"PassRole combined with {combos}",
                    remediation="Scope iam:PassRole Resource to explicit non-admin role ARNs and add iam:PassedToService condition.",
                    cwe="CWE-269",
                    mitre_attack="T1098",
                )
            )

    return findings


def audit_gcp_iam_policy(policy: Dict[str, Any], source: str = "<inline>") -> List[IAMFinding]:
    """Analyze a GCP IAM bindings JSON document."""
    findings: List[IAMFinding] = []
    bindings = _as_list(policy.get("bindings"))
    for idx, binding in enumerate(bindings):
        if not isinstance(binding, dict):
            continue
        role = str(binding.get("role", "")).strip()
        members = _normalize_str_list(binding.get("members"))
        has_condition = bool(binding.get("condition"))
        ref = f"bindings[{idx}]({role})"

        public_members = [m for m in members if m.lower() in GCP_PUBLIC_MEMBERS]
        if public_members:
            findings.append(
                IAMFinding(
                    rule_id="IAM-GCP-001",
                    title="Public GCP IAM Principal Binding",
                    severity="CRITICAL",
                    provider="gcp",
                    source=source,
                    statement_ref=ref,
                    description=f"Role '{role}' is granted to public member(s): {', '.join(public_members)}.",
                    evidence=f"role={role}, members={public_members}",
                    remediation="Remove allUsers/allAuthenticatedUsers and grant access only to specific groups or service accounts.",
                    cwe="CWE-284",
                    mitre_attack="T1190",
                )
            )

        role_low = role.lower()
        if role_low in GCP_PRIMITIVE_ROLES:
            sev, desc = GCP_PRIMITIVE_ROLES[role_low]
            findings.append(
                IAMFinding(
                    rule_id="IAM-GCP-002",
                    title=f"Overly Broad GCP Primitive Role: {role}",
                    severity=sev,
                    provider="gcp",
                    source=source,
                    statement_ref=ref,
                    description=desc + (" (no IAM condition)" if not has_condition else ""),
                    evidence=f"role={role}, members={members[:5]}",
                    remediation="Replace primitive Owner/Editor roles with granular predefined or custom least-privilege roles.",
                    cwe="CWE-250",
                    mitre_attack="T1078.004",
                )
            )
    return findings


def audit_azure_rbac_role(role_def: Dict[str, Any], source: str = "<inline>") -> List[IAMFinding]:
    """Analyze an Azure RBAC custom role definition JSON document."""
    findings: List[IAMFinding] = []
    props = role_def.get("properties", role_def)
    if not isinstance(props, dict):
        return findings

    role_name = str(props.get("roleName") or role_def.get("roleName") or "unnamed-role")
    permissions = _as_list(props.get("permissions"))
    assignable = _normalize_str_list(props.get("assignableScopes") or role_def.get("assignableScopes"))

    for idx, perm in enumerate(permissions):
        if not isinstance(perm, dict):
            continue
        actions = _normalize_str_list(perm.get("actions"))
        data_actions = _normalize_str_list(perm.get("dataActions"))
        ref = f"{role_name}:permissions[{idx}]"

        if "*" in actions or "*" in data_actions:
            findings.append(
                IAMFinding(
                    rule_id="IAM-AZ-001",
                    title="Azure RBAC Wildcard Action (*)",
                    severity="CRITICAL",
                    provider="azure",
                    source=source,
                    statement_ref=ref,
                    description="Custom Azure role grants full control via wildcard '*' in actions or dataActions.",
                    evidence=f"actions={actions}, dataActions={data_actions}",
                    remediation="Enumerate explicit resource provider operations instead of '*'.",
                    cwe="CWE-250",
                    mitre_attack="T1078.004",
                )
            )

    if any(scope in ("/", "") for scope in assignable):
        findings.append(
            IAMFinding(
                rule_id="IAM-AZ-002",
                title="Azure RBAC Root Assignable Scope (/)",
                severity="HIGH",
                provider="azure",
                source=source,
                statement_ref=role_name,
                description="Role is assignable at tenant root scope '/', widening blast radius.",
                evidence=f"assignableScopes={assignable}",
                remediation="Restrict assignableScopes to specific subscriptions or resource groups.",
                cwe="CWE-732",
                mitre_attack="T1098",
            )
        )
    return findings


def audit_k8s_rbac(manifest: Dict[str, Any], source: str = "<inline>") -> List[IAMFinding]:
    """Analyze a Kubernetes Role, ClusterRole, RoleBinding, or ClusterRoleBinding."""
    findings: List[IAMFinding] = []
    kind = str(manifest.get("kind", "")).strip()
    metadata = manifest.get("metadata") if isinstance(manifest.get("metadata"), dict) else {}
    name = str(metadata.get("name") or "unnamed")
    ref = f"{kind}/{name}"

    if kind in ("Role", "ClusterRole"):
        rules = _as_list(manifest.get("rules"))
        for idx, rule in enumerate(rules):
            if not isinstance(rule, dict):
                continue
            verbs = {v.lower() for v in _normalize_str_list(rule.get("verbs"))}
            resources = {r.lower() for r in _normalize_str_list(rule.get("resources"))}
            api_groups = {g.lower() for g in _normalize_str_list(rule.get("apiGroups"))}
            rule_ref = f"{ref}:rules[{idx}]"

            if "*" in verbs and ("*" in resources or "*" in api_groups):
                findings.append(
                    IAMFinding(
                        rule_id="IAM-K8S-001",
                        title="Kubernetes RBAC Full Wildcard Grant",
                        severity="CRITICAL",
                        provider="kubernetes",
                        source=source,
                        statement_ref=rule_ref,
                        description=f"{kind} '{name}' grants wildcard verbs and resources/apiGroups.",
                        evidence=f"apiGroups={sorted(api_groups)}, resources={sorted(resources)}, verbs={sorted(verbs)}",
                        remediation="Specify exact apiGroups, resources, and minimal verbs (e.g. get/list/watch).",
                        cwe="CWE-250",
                        mitre_attack="T1611",
                    )
                )
            else:
                for res in sorted(resources):
                    if res in K8S_DANGEROUS_RESOURCES:
                        sev, desc = K8S_DANGEROUS_RESOURCES[res]
                        findings.append(
                            IAMFinding(
                                rule_id="IAM-K8S-002",
                                title=f"Sensitive Kubernetes RBAC Resource: {res}",
                                severity=sev,
                                provider="kubernetes",
                                source=source,
                                statement_ref=rule_ref,
                                description=desc,
                                evidence=f"resource={res}, verbs={sorted(verbs)}",
                                remediation=f"Remove '{res}' access unless strictly required, and scope via resourceNames.",
                                cwe="CWE-269",
                                mitre_attack="T1611",
                            )
                        )
                bad_verbs = sorted(verbs.intersection(K8S_DANGEROUS_VERBS))
                if bad_verbs:
                    findings.append(
                        IAMFinding(
                            rule_id="IAM-K8S-003",
                            title=f"Kubernetes Privilege-Escalation Verbs: {', '.join(bad_verbs)}",
                            severity="CRITICAL",
                            provider="kubernetes",
                            source=source,
                            statement_ref=rule_ref,
                            description="Verbs bind/escalate/impersonate allow bypassing RBAC restrictions.",
                            evidence=f"verbs={bad_verbs}, resources={sorted(resources)}",
                            remediation="Remove impersonate/bind/escalate verbs from non-system identities.",
                            cwe="CWE-269",
                            mitre_attack="T1611",
                        )
                    )

    elif kind in ("RoleBinding", "ClusterRoleBinding"):
        role_ref = manifest.get("roleRef") if isinstance(manifest.get("roleRef"), dict) else {}
        role_name = str(role_ref.get("name") or "")
        subjects = _as_list(manifest.get("subjects"))

        for subj in subjects:
            if not isinstance(subj, dict):
                continue
            subj_name = str(subj.get("name") or "")
            if subj_name.lower() in K8S_ANON_SUBJECTS:
                findings.append(
                    IAMFinding(
                        rule_id="IAM-K8S-004",
                        title="Anonymous/Unauthenticated Kubernetes RBAC Binding",
                        severity="CRITICAL",
                        provider="kubernetes",
                        source=source,
                        statement_ref=ref,
                        description=f"{kind} '{name}' binds role '{role_name}' to '{subj_name}'.",
                        evidence=f"roleRef={role_name}, subject={subj_name}",
                        remediation="Remove system:anonymous and system:unauthenticated bindings immediately.",
                        cwe="CWE-284",
                        mitre_attack="T1190",
                    )
                )

        if role_name == "cluster-admin" and kind == "ClusterRoleBinding":
            findings.append(
                IAMFinding(
                    rule_id="IAM-K8S-005",
                    title="ClusterRoleBinding Grants cluster-admin",
                    severity="HIGH",
                    provider="kubernetes",
                    source=source,
                    statement_ref=ref,
                    description=f"ClusterRoleBinding '{name}' grants unrestricted cluster-admin privileges.",
                    evidence=f"roleRef=cluster-admin, subjects={subjects[:3]}",
                    remediation="Replace cluster-admin with namespace-scoped Roles tailored to the workload.",
                    cwe="CWE-250",
                    mitre_attack="T1611",
                )
            )
    return findings


def _detect_and_audit_doc(doc: Any, source: str) -> Tuple[Optional[str], List[IAMFinding]]:
    if not isinstance(doc, dict):
        return None, []
    if "Statement" in doc:
        return "aws", audit_aws_iam_policy(doc, source=source)
    if "bindings" in doc and isinstance(doc["bindings"], list):
        return "gcp", audit_gcp_iam_policy(doc, source=source)
    if "properties" in doc and isinstance(doc["properties"], dict) and "permissions" in doc["properties"]:
        return "azure", audit_azure_rbac_role(doc, source=source)
    if "permissions" in doc and isinstance(doc["permissions"], list) and ("roleName" in doc or "assignableScopes" in doc):
        return "azure", audit_azure_rbac_role(doc, source=source)
    if doc.get("kind") in ("Role", "ClusterRole", "RoleBinding", "ClusterRoleBinding"):
        return "kubernetes", audit_k8s_rbac(doc, source=source)
    return None, []


def _load_documents_from_file(path: Path) -> List[Any]:
    raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"File exceeds {MAX_FILE_BYTES} byte limit: {path}")
    text = raw.decode("utf-8", errors="replace")
    suffix = path.suffix.lower()
    if suffix == ".json":
        return [json.loads(text)]
    if suffix in (".yaml", ".yml"):
        if yaml is None:
            raise RuntimeError("PyYAML is not installed; cannot parse YAML manifest.")
        return [d for d in yaml.safe_load_all(text) if d is not None]
    return []


def audit_iam_path(
    target_path: str | Path,
    allowed_extensions: Iterable[str] = (".json", ".yaml", ".yml"),
) -> IAMAuditReport:
    """Scan a single IAM/RBAC file or recursively scan a directory."""
    root = Path(target_path).resolve()
    report = IAMAuditReport(target=str(root))
    exts = {e.lower() for e in allowed_extensions}

    if not root.exists():
        report.errors.append(f"Target path does not exist: {root}")
        return report

    files: List[Path] = [root] if root.is_file() else sorted(
        p for p in root.rglob("*") if p.is_file() and p.suffix.lower() in exts
    )

    for file_path in files:
        try:
            docs = _load_documents_from_file(file_path)
        except Exception as exc:
            report.errors.append(f"{file_path.name}: {exc}")
            continue

        matched_any = False
        for doc in docs:
            provider, doc_findings = _detect_and_audit_doc(doc, source=str(file_path))
            if provider is not None:
                matched_any = True
                report.provider_counts[provider] = report.provider_counts.get(provider, 0) + 1
                report.findings.extend(doc_findings)
        if matched_any:
            report.files_scanned += 1

    report.findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 0), reverse=True)
    report.zero_trust_score, report.risk_grade = _compute_score_and_grade(report.findings)
    return report
