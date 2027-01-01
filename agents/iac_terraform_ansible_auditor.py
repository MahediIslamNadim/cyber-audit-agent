"""RT-77: Infrastructure-as-Code (Terraform, CloudFormation & Ansible) Security Auditor.

Deterministic static Red Team auditor for Terraform (`*.tf`, `*.tfvars`, `*.hcl`),
AWS CloudFormation (`*.yaml`, `*.yml`, `*.json` with `AWSTemplateFormatVersion`/`Resources`),
and Ansible playbooks/inventories (`*.yml`, `*.yaml`, `*.ini`). Pure Python 3 stdlib
(zero cloud SDK or external dependencies required). Detects:
- IAC-001: Unrestricted ingress (`0.0.0.0/0` or `::/0`) on sensitive/admin/DB ports
- IAC-002: Unencrypted cloud storage or database volumes (`encrypted = false`, `storage_encrypted = false`)
- IAC-003: Public cloud storage buckets or publicly accessible databases (`public-read`, `publicly_accessible = true`)
- IAC-004: EC2 IMDSv1 permitted (`http_tokens = "optional"`), enabling SSRF credential theft
- IAC-005: Unencrypted Terraform remote state backend (`encrypt = false`) or tracked `.tfstate`
- IAC-006: Overly permissive wildcard IAM policy (`Action: "*"` / `actions = ["*"]`)
- IAC-007: Cloud audit logging, log validation, or deletion protection disabled
- IAC-008: TLS certificate verification disabled (`validate_certs: false`, `insecure = true`)
- IAC-009: Hardcoded cloud credentials, DB passwords, or Ansible become/SSH passwords
- IAC-010: Risky provisioner/Ansible shell pipe-to-shell execution (`curl|sh`, `wget|bash`)
- IAC-011: Weak TLS policy (`TLSv1`, `TLSv1.1`, `ELBSecurityPolicy-2016-08`) or `viewer_protocol_policy = "allow-all"`
- IAC-012: KMS automatic key rotation disabled (`enable_key_rotation = false`)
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
    ".terraform",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "coverage",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:aws_secret_access_key|aws_access_key_id|ansible_become_pass|ansible_ssh_pass|MasterUserPassword|db_password|admin_password|secret_key|password)\s*[:=]\s*["\']?)([^"\'\s,;]{6,})(["\']?)',
    re.IGNORECASE,
)

PLACEHOLDER_VALUES = re.compile(
    r"^(?:\$\{[^}]+\}|\{\{[^}]+\}\}|var\.[A-Za-z0-9_]+|local\.[A-Za-z0-9_]+|!Ref\b.*|!Sub\b.*|your[_-]?.*|example[_-]?.*|placeholder.*|changeme.*|dummy.*|xxx+|\*+|replace[_-]?me.*|todo.*)$",
    re.IGNORECASE,
)


@dataclass
class IaCRule:
    """Metadata for a single Infrastructure-as-Code security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class IaCFinding:
    """A single deduplicated Infrastructure-as-Code security finding."""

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
class IaCAuditReport:
    """Aggregated Infrastructure-as-Code security audit report."""

    target: str
    scanned_files: int
    findings: List[IaCFinding]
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
            "# Infrastructure-as-Code (IaC) Security Audit Report (RT-77)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No Infrastructure-as-Code security findings detected.")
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
                            "name": "cyber-audit-agent/iac-terraform-ansible-auditor",
                            "version": "1.0.0",
                            "rules": rules_meta,
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: List[IaCRule] = [
    IaCRule(
        rule_id="IAC-001",
        title="Unrestricted Network Ingress (0.0.0.0/0 or ::/0)",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre_attack="T1190",
        category="Network Perimeter",
        description=(
            "Security group or firewall rule opens ingress to `0.0.0.0/0` or `::/0`, "
            "exposing administrative or database services directly to the public internet."
        ),
        remediation=(
            "Restrict `cidr_blocks`/`CidrIp` to corporate VPN/bastion CIDRs or private "
            "VPC subnets instead of `0.0.0.0/0`."
        ),
    ),
    IaCRule(
        rule_id="IAC-002",
        title="Unencrypted Cloud Storage or Database Volume",
        severity="HIGH",
        cwe="CWE-311",
        mitre_attack="T1530",
        category="Encryption at Rest",
        description=(
            "IaC resource explicitly disables encryption at rest (`encrypted = false`, "
            "`storage_encrypted = false`, or `StorageEncrypted: false`)."
        ),
        remediation=(
            "Enable encryption at rest (`encrypted = true` / `storage_encrypted = true`) "
            "backed by a customer-managed KMS key."
        ),
    ),
    IaCRule(
        rule_id="IAC-003",
        title="Public Cloud Storage Bucket or Publicly Accessible Database",
        severity="CRITICAL",
        cwe="CWE-732",
        mitre_attack="T1530",
        category="Public Exposure",
        description=(
            "Resource grants public bucket ACL (`public-read`/`public-read-write`), "
            "disables public access blocks (`block_public_acls = false`), or sets "
            "`publicly_accessible = true` on a managed database."
        ),
        remediation=(
            "Set bucket ACL to `private`, enable all S3 Block Public Access settings, "
            "and set `publicly_accessible = false` on RDS/database resources."
        ),
    ),
    IaCRule(
        rule_id="IAC-004",
        title="EC2 Instance Metadata Service v1 (IMDSv1) Permitted",
        severity="HIGH",
        cwe="CWE-918",
        mitre_attack="T1552.005",
        category="Cloud Instance Hardening",
        description=(
            "Compute instance allows IMDSv1 (`http_tokens = \"optional\"`), enabling "
            "SSRF vulnerabilities to steal IAM role credentials from `169.254.169.254`."
        ),
        remediation=(
            "Enforce IMDSv2 by setting `http_tokens = \"required\"` and "
            "`http_put_response_hop_limit = 1`."
        ),
    ),
    IaCRule(
        rule_id="IAC-005",
        title="Unencrypted Terraform State Backend or Tracked .tfstate File",
        severity="HIGH",
        cwe="CWE-311",
        mitre_attack="T1552.001",
        category="State Security",
        description=(
            "Terraform remote backend disables state encryption (`encrypt = false`) or "
            "a plaintext `terraform.tfstate` file is committed to the repository."
        ),
        remediation=(
            "Set `encrypt = true` on remote backends, remove `.tfstate` files from Git "
            "history, and add `*.tfstate*` to `.gitignore`."
        ),
    ),
    IaCRule(
        rule_id="IAC-006",
        title="Overly Permissive Wildcard IAM Policy",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre_attack="T1078.004",
        category="IAM & Least Privilege",
        description=(
            "IAM policy grants wildcard actions (`\"Action\": \"*\"` or `actions = [\"*\"]`), "
            "giving any principal assuming the role full administrative control."
        ),
        remediation=(
            "Replace wildcard actions with explicit least-privilege service actions and "
            "scope `Resource` ARNs to exact target resources."
        ),
    ),
    IaCRule(
        rule_id="IAC-007",
        title="Cloud Audit Logging or Deletion Protection Disabled",
        severity="HIGH",
        cwe="CWE-778",
        mitre_attack="T1562.008",
        category="Logging & Resilience",
        description=(
            "IaC explicitly disables audit logging (`enable_logging = false`), CloudTrail "
            "log file validation (`enable_log_file_validation = false`), or database "
            "deletion protection (`deletion_protection = false`)."
        ),
        remediation=(
            "Enable audit logging, log file integrity validation, multi-region trails, "
            "and `deletion_protection = true` on production resources."
        ),
    ),
    IaCRule(
        rule_id="IAC-008",
        title="TLS Certificate Verification Disabled in IaC / Ansible",
        severity="HIGH",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="Transport Security",
        description=(
            "Configuration disables TLS certificate validation (`validate_certs: false`, "
            "`insecure = true`, `skip_tls_verify = true`), enabling MitM attacks."
        ),
        remediation=(
            "Set `validate_certs: true` / `insecure = false` and configure trusted CA "
            "bundles for private endpoints."
        ),
    ),
    IaCRule(
        rule_id="IAC-009",
        title="Hardcoded Cloud Credentials or Ansible Password in IaC",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "IaC or Ansible file contains a hardcoded cloud secret key, database master "
            "password, or `ansible_become_pass`/`ansible_ssh_pass` credential."
        ),
        remediation=(
            "Store secrets in AWS Secrets Manager, HashiCorp Vault, or Ansible Vault "
            "and reference them dynamically via variables or OIDC federation."
        ),
    ),
    IaCRule(
        rule_id="IAC-010",
        title="Unverified Pipe-to-Shell Remote Execution in Provisioner / Ansible",
        severity="HIGH",
        cwe="CWE-78",
        mitre_attack="T1059.004",
        category="Supply Chain & Provisioning",
        description=(
            "Terraform provisioner or Ansible `shell`/`raw` task pipes a remote `curl` or "
            "`wget` download directly into `sh`/`bash` without checksum verification."
        ),
        remediation=(
            "Download scripts to a temporary path, verify their SHA-256 digest or GPG "
            "signature, or use declarative package modules (`apt`, `yum`, `dnf`)."
        ),
    ),
    IaCRule(
        rule_id="IAC-011",
        title="Weak TLS Policy or Unencrypted HTTP Listener Policy",
        severity="MEDIUM",
        cwe="CWE-327",
        mitre_attack="T1573",
        category="Transport Security",
        description=(
            "Load balancer or CDN uses a legacy TLS policy (`TLSv1`, `TLSv1.1`, "
            "`ELBSecurityPolicy-2016-08`) or permits plaintext HTTP (`viewer_protocol_policy = \"allow-all\"`)."
        ),
        remediation=(
            "Enforce TLS 1.2+ (`ELBSecurityPolicy-TLS13-1-2-2021-06`, `TLSv1.2_2021`) "
            "and set `viewer_protocol_policy = \"redirect-to-https\"`."
        ),
    ),
    IaCRule(
        rule_id="IAC-012",
        title="KMS Automatic Key Rotation Disabled",
        severity="MEDIUM",
        cwe="CWE-320",
        mitre_attack="T1552",
        category="Key Management",
        description=(
            "KMS customer-managed key explicitly disables annual automatic rotation "
            "(`enable_key_rotation = false` or `EnableKeyRotation: false`)."
        ),
        remediation=(
            "Set `enable_key_rotation = true` (`EnableKeyRotation: true`) on all "
            "symmetric customer-managed KMS keys."
        ),
    ),
]

RULES_BY_ID: Dict[str, IaCRule] = {r.rule_id: r for r in RULES}

# Compiled regexes
_RE_IAC_001 = re.compile(
    r"""(?:cidr_blocks|ipv6_cidr_blocks|CidrIp|CidrIpv6|source_ranges)\s*[:=]\s*(?:\[\s*)?['"](?:0\.0\.0\.0/0|::/0)['"]""",
    re.IGNORECASE,
)
_RE_IAC_002 = re.compile(
    r"""^\s*(?:encrypted|storage_encrypted|StorageEncrypted|enable_encryption|ebs_encrypted)\s*[:=]\s*['"]?false['"]?\b""",
    re.IGNORECASE,
)
_RE_IAC_003 = re.compile(
    r"""(?:acl\s*[:=]\s*['"]public-read(?:-write)?['"]|AccessControl\s*[:=]\s*['"]?PublicRead(?:Write)?['"]?|(?:publicly_accessible|PubliclyAccessible)\s*[:=]\s*['"]?true['"]?|(?:block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*[:=]\s*['"]?false['"]?)""",
    re.IGNORECASE,
)
_RE_IAC_004 = re.compile(
    r"""(?:http_tokens|HttpTokens)\s*[:=]\s*['"]?optional['"]?\b""",
    re.IGNORECASE,
)
_RE_IAC_005 = re.compile(
    r"""^\s*encrypt\s*=\s*false\b""",
    re.IGNORECASE,
)
_RE_IAC_006 = re.compile(
    r"""(?:['"]?Action['"]?\s*:\s*(?:\[\s*)?['"]\*['"]|actions\s*=\s*\[\s*['"]\*['"]\s*\])""",
    re.IGNORECASE,
)
_RE_IAC_007 = re.compile(
    r"""^\s*(?:enable_logging|enable_log_file_validation|EnableLogFileValidation|is_multi_region_trail|IsMultiRegionTrail|deletion_protection|DeletionProtection)\s*[:=]\s*['"]?false['"]?\b""",
    re.IGNORECASE,
)
_RE_IAC_008 = re.compile(
    r"""(?:validate_certs\s*[:=]\s*['"]?(?:no|false)['"]?|(?:insecure|skip_tls_verify|tls_insecure_skip_verify)\s*[:=]\s*['"]?true['"]?|tls_verify\s*[:=]\s*['"]?false['"]?)""",
    re.IGNORECASE,
)
_RE_IAC_009 = re.compile(
    r"""(?:aws_secret_access_key|ansible_become_pass|ansible_ssh_pass|MasterUserPassword|db_password|admin_password|password)\s*[:=]\s*['"]([^'"\s]{8,})['"]""",
    re.IGNORECASE,
)
_RE_IAC_010 = re.compile(
    r"""\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b""",
    re.IGNORECASE,
)
_RE_IAC_011 = re.compile(
    r"""(?:viewer_protocol_policy\s*[:=]\s*['"]allow-all['"]|(?:ssl_policy|minimum_protocol_version|MinimumProtocolVersion)\s*[:=]\s*['"](?:ELBSecurityPolicy-2016-08|TLSv1(?:\.1)?|SSLv3)['"])""",
    re.IGNORECASE,
)
_RE_IAC_012 = re.compile(
    r"""^\s*(?:enable_key_rotation|EnableKeyRotation)\s*[:=]\s*['"]?false['"]?\b""",
    re.IGNORECASE,
)

# Heuristic to recognize CloudFormation / Ansible YAML/JSON vs unrelated files
_RE_IAC_YAML_OR_JSON_HINT = re.compile(
    r"(?:AWSTemplateFormatVersion|AWS::[A-Za-z0-9]+::[A-Za-z0-9]+|^\s*-\s*(?:hosts|tasks|name)\s*:|ansible_become_pass|ansible_ssh_pass|validate_certs)",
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


def _compute_risk_and_grade(findings: List[IaCFinding]) -> Tuple[int, str]:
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


class IaCTerraformAnsibleAuditor:
    """Static Red Team auditor for Terraform, CloudFormation, and Ansible IaC."""

    def is_candidate_file(self, path: Path) -> bool:
        name = path.name.lower()
        suffix = path.suffix.lower()
        if name.endswith(".tfstate") or name.endswith(".tfstate.backup"):
            return True
        if suffix in {".tf", ".tfvars", ".hcl"}:
            return True
        if suffix in {".yml", ".yaml", ".json", ".ini"}:
            return True
        return False

    def audit_content(self, content: str, file_path: str) -> List[IaCFinding]:
        p = Path(file_path)
        name = p.name.lower()
        suffix = p.suffix.lower()

        findings: List[IaCFinding] = []

        def add_finding(rule_id: str, line_no: int, line_text: str) -> None:
            rule = RULES_BY_ID[rule_id]
            findings.append(
                IaCFinding(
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

        # Direct detection of committed plaintext Terraform state files
        if name.endswith(".tfstate") or name.endswith(".tfstate.backup"):
            add_finding("IAC-005", 1, f"Tracked Terraform state file: {file_path}")
            return findings

        is_hcl = suffix in {".tf", ".tfvars", ".hcl"}
        is_structured = suffix in {".yml", ".yaml", ".json", ".ini"}
        if not (is_hcl or is_structured):
            return []

        if is_structured and not _RE_IAC_YAML_OR_JSON_HINT.search(content):
            return []

        lines = content.splitlines()
        in_block_comment = False

        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped:
                continue

            if is_hcl:
                if in_block_comment:
                    if "*/" in stripped:
                        in_block_comment = False
                    continue
                if stripped.startswith("#") or stripped.startswith("//"):
                    continue
                if stripped.startswith("/*"):
                    if "*/" not in stripped:
                        in_block_comment = True
                    continue
            else:
                if stripped.startswith("#"):
                    continue

            if _RE_IAC_001.search(raw_line):
                add_finding("IAC-001", idx, raw_line)

            if _RE_IAC_002.search(raw_line):
                add_finding("IAC-002", idx, raw_line)

            if _RE_IAC_003.search(raw_line):
                add_finding("IAC-003", idx, raw_line)

            if _RE_IAC_004.search(raw_line):
                add_finding("IAC-004", idx, raw_line)

            if is_hcl and _RE_IAC_005.search(raw_line):
                add_finding("IAC-005", idx, raw_line)

            if _RE_IAC_006.search(raw_line):
                add_finding("IAC-006", idx, raw_line)

            if _RE_IAC_007.search(raw_line):
                add_finding("IAC-007", idx, raw_line)

            if _RE_IAC_008.search(raw_line):
                add_finding("IAC-008", idx, raw_line)

            m_sec = _RE_IAC_009.search(raw_line)
            if m_sec:
                val = m_sec.group(1).strip()
                if not PLACEHOLDER_VALUES.match(val):
                    add_finding("IAC-009", idx, raw_line)

            if _RE_IAC_010.search(raw_line):
                add_finding("IAC-010", idx, raw_line)

            if _RE_IAC_011.search(raw_line):
                add_finding("IAC-011", idx, raw_line)

            if _RE_IAC_012.search(raw_line):
                add_finding("IAC-012", idx, raw_line)

        return findings

    def audit_file(
        self, path: Path, base_dir: Path | None = None
    ) -> List[IaCFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> IaCAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[IaCFinding] = []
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

        return IaCAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_iac_repository(target_path: str | Path) -> IaCAuditReport:
    """Convenience entrypoint for auditing Terraform, CloudFormation, and Ansible IaC."""
    return IaCTerraformAnsibleAuditor().audit_directory(target_path)
