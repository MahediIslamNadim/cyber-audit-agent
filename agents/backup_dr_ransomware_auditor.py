"""RT-72: Backup, Disaster Recovery, Object Storage & Ransomware Resilience Security Auditor.

Deterministic static Red Team auditor for backup & disaster-recovery stacks
including Velero, Restic, BorgBackup/Borgmatic, Rclone, pgBackRest, AWS Backup /
S3 / RDS / EBS Terraform & CloudFormation, Veeam/PBS configs, and backup scripts.
Detects missing WORM/Object Lock immutability, publicly exposed backup buckets
and snapshots, unencrypted backups, hardcoded repository passphrases and storage
keys, over-privileged IAM delete permissions (T1490 Inhibit System Recovery),
insecure TLS / plaintext backup transfers, disabled versioning/MFA Delete,
disabled cross-region/offsite replication, unlocked/read-write backup vaults,
disabled backup audit logging, insufficient retention (< 7 days), and skipped
restore/integrity verification.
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
    "target",
    ".tox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:RESTIC_PASSWORD|BORG_PASSPHRASE|RCLONE_CONFIG_PASS|cipher-pass|repo1-cipher-pass|AWS_SECRET_ACCESS_KEY|BACKUP_ENCRYPTION_KEY|backup_password)\s*[:=]\s*["\']?)([^\s"\';,#]{4,})(["\']?)',
    re.IGNORECASE,
)


@dataclass
class BackupRule:
    """Metadata for a single Backup / DR / Ransomware resilience security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class BackupFinding:
    """A single deduplicated Backup / DR security finding."""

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
class BackupAuditReport:
    """Aggregated Backup, DR & Ransomware Resilience security audit report."""

    target: str
    scanned_files: int
    findings: List[BackupFinding] = field(default_factory=list)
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
        lines = [
            "# Backup, Disaster Recovery & Ransomware Resilience Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No backup, disaster recovery, or ransomware resilience issues detected.")
            return "\n".join(lines)

        lines.append("## Findings by Severity")
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            count = self.summary_by_severity.get(sev, 0)
            if count:
                lines.append(f"- **{sev}:** {count}")
        lines.append("")
        lines.append("## Detailed Findings")
        for finding in self.findings:
            lines.extend(
                [
                    f"### [{finding.severity}] {finding.rule_id}: {finding.title}",
                    f"- **Location:** `{finding.file_path}:{finding.line_number}`",
                    f"- **CWE / MITRE ATT&CK:** {finding.cwe} / {finding.mitre_attack}",
                    f"- **Category:** {finding.category}",
                    f"- **Evidence:** `{finding.evidence}`",
                    f"- **Remediation:** {finding.remediation}",
                    "",
                ]
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rules_meta: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for finding in self.findings:
            if finding.rule_id not in rules_meta:
                rule_obj = RULES.get(finding.rule_id)
                rules_meta[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.title,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {
                        "text": rule_obj.description if rule_obj else finding.title
                    },
                    "help": {"text": finding.remediation},
                    "properties": {
                        "cwe": finding.cwe,
                        "mitre_attack": finding.mitre_attack,
                        "category": finding.category,
                        "severity": finding.severity,
                    },
                }

            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": SARIF_LEVELS.get(finding.severity, "warning"),
                    "message": {
                        "text": f"{finding.title}: {finding.evidence} — {finding.remediation}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.file_path},
                                "region": {"startLine": max(1, finding.line_number)},
                            }
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/backup-dr-ransomware-auditor",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/MahediIslamNadim/cyber-audit-agent",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, BackupRule] = {
    "BDR-001": BackupRule(
        rule_id="BDR-001",
        title="Backup Immutability / Object Lock (WORM) Disabled",
        severity="CRITICAL",
        cwe="CWE-732",
        mitre_attack="T1490",
        category="Ransomware Immutability",
        description=(
            "Disabling S3 Object Lock (`object_lock_enabled = false`), WORM mode, or "
            "immutable backup vaults allows ransomware operators with stolen admin "
            "credentials to wipe or encrypt recovery points."
        ),
        remediation=(
            "Enable Object Lock in `COMPLIANCE` mode (or AWS Backup Vault Lock) with "
            "a minimum immutable retention window."
        ),
    ),
    "BDR-002": BackupRule(
        rule_id="BDR-002",
        title="Publicly Accessible Backup Bucket or Database Snapshot",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre_attack="T1530",
        category="Backup Exposure",
        description=(
            "Configuring `public-read`, `block_public_acls = false`, `allUsers`, or "
            "`publicly_accessible = true` on backup buckets or snapshots exposes full "
            "production databases and secrets to the internet."
        ),
        remediation=(
            "Enable full Block Public Access on all backup buckets, set private ACLs, "
            "and isolate backup storage in a dedicated security account."
        ),
    ),
    "BDR-003": BackupRule(
        rule_id="BDR-003",
        title="Unencrypted Backup Repository or Cloud Snapshot",
        severity="CRITICAL",
        cwe="CWE-311",
        mitre_attack="T1530",
        category="Data-at-Rest Encryption",
        description=(
            "Disabling backup encryption (`encrypted = false`, `storage_encrypted = false`, "
            "`cipher-type=none`, `--no-encryption`, `encryption: none`) exposes full "
            "historical PII and credentials if backup media or storage is leaked."
        ),
        remediation=(
            "Enforce client-side AES-256 / ChaCha20 encryption (Restic/Borg/pgBackRest) "
            "and KMS customer-managed keys (CMK) on all backup vaults and snapshots."
        ),
    ),
    "BDR-004": BackupRule(
        rule_id="BDR-004",
        title="Hardcoded Backup Passphrase or Cloud Storage Credentials",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Hardcoding `RESTIC_PASSWORD`, `BORG_PASSPHRASE`, `repo1-cipher-pass`, or "
            "`AWS_SECRET_ACCESS_KEY` in backup scripts or configs lets attackers decrypt "
            "or delete entire backup archives."
        ),
        remediation=(
            "Inject backup passphrases via a secrets manager, KMS envelope encryption, "
            "or root-only 0400 password files excluded from version control."
        ),
    ),
    "BDR-005": BackupRule(
        rule_id="BDR-005",
        title="Over-Privileged Backup IAM Policy Allowing Destructive Deletion",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre_attack="T1490",
        category="Least-Privilege Recovery",
        description=(
            "Granting backup writer workloads `s3:DeleteObjectVersion`, `s3:DeleteBucket`, "
            "`backup:DeleteRecoveryPoint`, `backup:DeleteBackupVault`, or "
            "`ec2:DeleteSnapshot` enables a compromised server to destroy its own backups."
        ),
        remediation=(
            "Follow append-only backup IAM policies for production hosts and delegate "
            "lifecycle pruning exclusively to storage-side immutable lifecycle rules."
        ),
    ),
    "BDR-006": BackupRule(
        rule_id="BDR-006",
        title="Unencrypted Backup Transfer or Disabled TLS Verification",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description=(
            "Transferring backups over plaintext `http://` / `ftp://` or disabling TLS "
            "certificate checks (`insecureSkipTLSVerify: true`, `no_check_certificate = true`, "
            "`repo1-s3-verify-tls=n`) allows interception and backup poisoning."
        ),
        remediation=(
            "Require HTTPS/SFTP with strict TLS certificate validation (`verify-tls=y`) "
            "for all backup uploads and replications."
        ),
    ),
    "BDR-007": BackupRule(
        rule_id="BDR-007",
        title="Backup Bucket Versioning or MFA Delete Disabled",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1490",
        category="Ransomware Immutability",
        description=(
            "Disabling bucket versioning (`status = \"Disabled\"`/`Suspended`) or "
            "`mfa_delete = false` removes point-in-time recovery against accidental "
            "overwrites and malicious object deletion."
        ),
        remediation=(
            "Enable object versioning (`status = \"Enabled\"`) and enforce MFA Delete "
            "or Object Lock on all backup buckets."
        ),
    ),
    "BDR-008": BackupRule(
        rule_id="BDR-008",
        title="Cross-Region or Offsite Backup Replication Disabled",
        severity="HIGH",
        cwe="CWE-693",
        mitre_attack="T1490",
        category="Disaster Recovery Architecture",
        description=(
            "Disabling cross-region or offsite replication (`cross_region_replication: false`, "
            "`offsite_copy: false`, `replication_enabled = false`) violates the 3-2-1 "
            "backup rule and leaves recovery vulnerable to regional outages or account takeover."
        ),
        remediation=(
            "Enable automated asynchronous replication to an isolated secondary region "
            "and separate cloud/air-gapped backup account."
        ),
    ),
    "BDR-009": BackupRule(
        rule_id="BDR-009",
        title="Unlocked Backup Vault or Zero Minimum Retention Lock",
        severity="HIGH",
        cwe="CWE-732",
        mitre_attack="T1490",
        category="Ransomware Immutability",
        description=(
            "Configuring `vault_lock: false` or `min_retention_days: 0` leaves the "
            "backup vault mutable so an attacker can shorten retention and purge backups."
        ),
        remediation=(
            "Enable Backup Vault Lock with a non-zero `min_retention_days` (>= 14 days)."
        ),
    ),
    "BDR-010": BackupRule(
        rule_id="BDR-010",
        title="Backup Audit & Access Logging Disabled",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.001",
        category="Auditability & Forensics",
        description=(
            "Disabling backup access/audit logging (`backup_audit_log: false`, "
            "`logging_enabled = false`, `log-level-file=off`) hides reconnaissance "
            "and early tampering attempts against backup repositories."
        ),
        remediation=(
            "Enable S3/vault access logging and backup client audit logs, and alert "
            "immediately on any delete or policy-change event."
        ),
    ),
    "BDR-011": BackupRule(
        rule_id="BDR-011",
        title="Insufficient Backup Retention Period (< 7 Days)",
        severity="MEDIUM",
        cwe="CWE-404",
        mitre_attack="T1490",
        category="Retention & Recovery Window",
        description=(
            "Retaining backups for fewer than 7 days (`backup_retention_period < 7`, "
            "`retention_days < 7`, `keep_daily < 7`) risks rolling over clean snapshots "
            "before slow-burn ransomware or data corruption is discovered."
        ),
        remediation=(
            "Configure at least 14–30 days of daily immutable retention plus weekly/"
            "monthly long-term recovery points."
        ),
    ),
    "BDR-012": BackupRule(
        rule_id="BDR-012",
        title="Backup Restore Verification or Integrity Checks Disabled",
        severity="MEDIUM",
        cwe="CWE-693",
        mitre_attack="T1490",
        category="DR Testing & Integrity",
        description=(
            "Disabling automated integrity checks (`skip_integrity_check = true`, "
            "`verify_restore: false`, `--no-check`) leaves silent archive corruption "
            "undiscovered until an emergency recovery fails."
        ),
        remediation=(
            "Schedule automated `restic check` / `borg check` integrity scans and "
            "periodic isolated restore drills."
        ),
    ),
}


BDR_FILE_KEYWORDS = (
    "backup",
    "velero",
    "restic",
    "borg",
    "rclone",
    "pgbackrest",
    "veeam",
    "snapshot",
    "restore",
    "disaster",
    "dr_",
    "dr-",
    "vault",
    "archive",
    "s3_backup",
)

BDR_EXTENSIONS = {".yml", ".yaml", ".tf", ".hcl", ".conf", ".cfg", ".ini", ".sh", ".json", ".toml"}

CONTENT_MARKERS = re.compile(
    r"(?i)(?:BackupStorageLocation|velero|RESTIC_PASSWORD|BORG_PASSPHRASE|pgbackrest|"
    r"repo1-cipher|object_lock_enabled|backup_retention_period|aws_backup_vault|"
    r"mfa_delete|DeleteRecoveryPoint|DeleteBackupVault|rclone|cross_region_replication|"
    r"verify_restore|keep_daily)"
)

PLACEHOLDER_VALUES = re.compile(
    r"(?i)^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|env\(|<[^>]+>|YOUR_|REPLACE_|EXAMPLE|REDACTED|\*{3,}|none|null|true|false)$"
)


# Compiled rule regexes
_RE_BDR_001 = re.compile(
    r"(?i)(?:\b(?:object_lock_enabled|immutability|worm_enabled)\s*[:=]\s*[\"']?false[\"']?|"
    r"\bretention_mode\s*[:=]\s*[\"']?NONE[\"']?\b)"
)

_RE_BDR_002 = re.compile(
    r"(?i)(?:\bacl\s*[:=]\s*[\"']?public-read(?:-write)?[\"']?|"
    r"\b(?:block_public_acls|public_access_block)\s*[:=]\s*[\"']?false[\"']?|"
    r"\bpublicly_accessible\s*[:=]\s*[\"']?true[\"']?|"
    r"\ballUsers\b)"
)

_RE_BDR_003 = re.compile(
    r"(?i)(?:\b(?:encrypted|storage_encrypted)\s*[:=]\s*[\"']?false[\"']?|"
    r"\b(?:repo1-)?cipher-type\s*=\s*none\b|"
    r"\bencryption\s*[:=]\s*[\"']?none[\"']?\b|"
    r"--no-encryption\b)"
)

_RE_BDR_004 = re.compile(
    r"(?i)(?:RESTIC_PASSWORD|BORG_PASSPHRASE|RCLONE_CONFIG_PASS|repo1-cipher-pass|cipher-pass|AWS_SECRET_ACCESS_KEY|BACKUP_ENCRYPTION_KEY|backup_password)\s*[:=]\s*[\"']?([^\s\"';,#]+)[\"']?"
)

_RE_BDR_005 = re.compile(
    r"(?i)(?:s3:DeleteObjectVersion|s3:DeleteBucket|backup:DeleteRecoveryPoint|backup:DeleteBackupVault|ec2:DeleteSnapshot)"
)

_RE_BDR_006 = re.compile(
    r"(?i)(?:\binsecureSkipTLSVerify\s*[:=]\s*[\"']?true[\"']?|"
    r"\bno_check_certificate\s*[:=]\s*[\"']?true[\"']?|"
    r"\brepo1-s3-verify-tls\s*=\s*n\b|"
    r"\bs3Url\s*[:=]\s*[\"']?http://(?!(?:localhost|127\.0\.0\.1))[^\s\"']+|"
    r"\bftp://(?!(?:localhost|127\.0\.0\.1))[^\s\"']+)"
)

_RE_BDR_007 = re.compile(
    r"(?i)(?:\bmfa_delete\s*[:=]\s*[\"']?(?:false|Disabled)[\"']?|"
    r"\bversioning_status\s*[:=]\s*[\"']?(?:Disabled|Suspended)[\"']?|"
    r"\bstatus\s*[:=]\s*[\"']?(?:Disabled|Suspended)[\"']?)"
)
_RE_BDR_007_VER_CTX = re.compile(r"(?i)(?:versioning|mfa_delete)")

_RE_BDR_008 = re.compile(
    r"(?i)\b(?:cross_region_replication|offsite_copy|replication_enabled)\s*[:=]\s*[\"']?false[\"']?"
)

_RE_BDR_009 = re.compile(
    r"(?i)(?:\bvault_lock\s*[:=]\s*[\"']?false[\"']?|"
    r"\bmin_retention_days\s*[:=]\s*0\b)"
)

_RE_BDR_010 = re.compile(
    r"(?i)(?:\b(?:backup_audit_log|logging_enabled)\s*[:=]\s*[\"']?false[\"']?|"
    r"\blog-level-file\s*=\s*off\b)"
)

_RE_BDR_011 = re.compile(
    r"(?i)\b(?:backup_retention_period|retention_days|keep_daily)\s*[:=]\s*[0-6]\b"
)

_RE_BDR_012 = re.compile(
    r"(?i)(?:\b(?:verify_restore)\s*[:=]\s*[\"']?false[\"']?|"
    r"\b(?:skip_integrity_check|check_disabled)\s*[:=]\s*[\"']?true[\"']?|"
    r"--no-check\b)"
)


def _redact_evidence(snippet: str) -> str:
    cleaned = snippet.strip()
    if len(cleaned) > 180:
        cleaned = cleaned[:177] + "..."

    def _mask(match: re.Match[str]) -> str:
        prefix, secret, suffix = match.group(1), match.group(2), match.group(3)
        if PLACEHOLDER_VALUES.match(secret):
            return match.group(0)
        return f"{prefix}[REDACTED]{suffix}"

    return SECRET_REDACT_REGEX.sub(_mask, cleaned)


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("#", "//", ";"))


def _compute_risk_and_grade(findings: List[BackupFinding]) -> Tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in findings))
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
    return score, grade


class BackupDRRansomwareAuditor:
    """Static security auditor for Backup, DR, Object Storage & Ransomware resilience."""

    def is_candidate_file(self, path: Path) -> bool:
        name_lower = path.name.lower()
        if any(kw in name_lower for kw in BDR_FILE_KEYWORDS):
            return True
        if path.suffix.lower() in BDR_EXTENSIONS:
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    return False
                head = path.read_text(encoding="utf-8", errors="ignore")[:8192]
                return bool(CONTENT_MARKERS.search(head))
            except OSError:
                return False
        return False

    def audit_content(self, content: str, file_path: str) -> List[BackupFinding]:
        findings: List[BackupFinding] = []
        seen: set[str] = set()
        lines = content.splitlines()

        def add_finding(rule_id: str, line_no: int, raw_line: str) -> None:
            rule = RULES[rule_id]
            evidence = _redact_evidence(raw_line)
            finding = BackupFinding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                cwe=rule.cwe,
                mitre_attack=rule.mitre_attack,
                category=rule.category,
                file_path=file_path,
                line_number=line_no,
                evidence=evidence,
                remediation=rule.remediation,
            )
            if finding.fingerprint not in seen:
                seen.add(finding.fingerprint)
                findings.append(finding)

        def recent_context(idx_zero: int, window: int = 5) -> str:
            start = max(0, idx_zero - window)
            return "\n".join(lines[start : idx_zero + 1])

        for idx, line in enumerate(lines, start=1):
            if not line.strip() or _is_comment_line(line):
                continue

            ctx = recent_context(idx - 1)

            if _RE_BDR_001.search(line):
                add_finding("BDR-001", idx, line)

            if _RE_BDR_002.search(line):
                add_finding("BDR-002", idx, line)

            if _RE_BDR_003.search(line):
                add_finding("BDR-003", idx, line)

            m_sec = _RE_BDR_004.search(line)
            if m_sec:
                val = m_sec.group(1).strip()
                if len(val) >= 6 and not PLACEHOLDER_VALUES.match(val):
                    add_finding("BDR-004", idx, line)

            if _RE_BDR_005.search(line):
                add_finding("BDR-005", idx, line)

            if _RE_BDR_006.search(line):
                add_finding("BDR-006", idx, line)

            if _RE_BDR_007.search(line) and _RE_BDR_007_VER_CTX.search(ctx):
                add_finding("BDR-007", idx, line)

            if _RE_BDR_008.search(line):
                add_finding("BDR-008", idx, line)

            if _RE_BDR_009.search(line):
                add_finding("BDR-009", idx, line)

            if _RE_BDR_010.search(line):
                add_finding("BDR-010", idx, line)

            if _RE_BDR_011.search(line):
                add_finding("BDR-011", idx, line)

            if _RE_BDR_012.search(line):
                add_finding("BDR-012", idx, line)

        return findings

    def audit_file(self, path: Path, base_dir: Path | None = None) -> List[BackupFinding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> BackupAuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[BackupFinding] = []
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

        return BackupAuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_backup_dr_stack(target_path: str | Path) -> BackupAuditReport:
    """Convenience entrypoint for auditing a Backup/DR directory or file."""
    return BackupDRRansomwareAuditor().audit_directory(target_path)
