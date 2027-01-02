"""RT-97: Enterprise SMB/NFS File Share, NAS/SAN, iSCSI & CUPS Print Service Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for Samba (smb.conf), NFS
(/etc/exports, nfs.conf), iSCSI targets/initiators (iscsid.conf, targets.conf),
and CUPS print daemons (cupsd.conf, cups-browsed.conf).
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".conf",
        ".cfg",
        ".ini",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".env",
        ".sh",
        ".py",
        ".tf",
        ".hcl",
        ".exports",
    }
)

SUPPORTED_FILENAMES: frozenset[str] = frozenset(
    {
        "exports",
        "smb.conf",
        "nfs.conf",
        "iscsid.conf",
        "targets.conf",
        "cupsd.conf",
        "cups-browsed.conf",
        "fstab",
    }
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
        "target",
    }
)

_CRED_REDACT_RE = re.compile(
    r"(?i)(\b(?:node\.session\.auth\.password|iscsi_?chap_?secret|"
    r"smb_?password|cifs_?password|nas_?admin_?password)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class StoragePrintRule:
    """Declarative rule definition for SMB, NFS, iSCSI & CUPS auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    description: str
    remediation: str
    patterns: tuple[re.Pattern[str], ...]
    safe_patterns: tuple[re.Pattern[str], ...] = ()


@dataclass
class StoragePrintFinding:
    """Single deduplicated security finding emitted by SmbNfsCupsStorageAuditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    file_path: str
    line_number: int
    evidence: str
    description: str
    remediation: str
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file_path}|{self.line_number}|{self.evidence}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class StoragePrintAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[StoragePrintFinding] = field(default_factory=list)
    risk_score: int = 0
    risk_grade: str = "A"
    summary_by_severity: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "risk_score": self.risk_score,
            "risk_grade": self.risk_grade,
            "summary_by_severity": dict(self.summary_by_severity),
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_markdown(self) -> str:
        lines: list[str] = [
            "# SMB/NFS File Share, NAS/SAN, iSCSI & CUPS Print Service Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No SMB, NFS, iSCSI, or CUPS security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Title |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | {f.mitre} | {loc} | {f.title} |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> dict[str, Any]:
        """Export findings in SARIF 2.1.0 format for CI/CD code scanning."""
        severity_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        rules_meta: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for f in self.findings:
            if f.rule_id not in rules_meta:
                rules_meta[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "cwe": f.cwe,
                        "mitre": f.mitre,
                        "severity": f.severity,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": severity_map.get(f.severity, "warning"),
                    "message": {
                        "text": f"{f.title} ({f.cwe}, {f.mitre}): {f.evidence}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "fingerprints": {"primaryLocationLineHash": f.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/SmbNfsCupsStorageAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


DEFAULT_RULES: tuple[StoragePrintRule, ...] = (
    StoragePrintRule(
        rule_id="NAS-001",
        title="Legacy SMBv1 / NT1 Protocol Enabled",
        severity="CRITICAL",
        cwe="CWE-327",
        mitre="T1210",
        description=(
            "Samba or CIFS configuration permits legacy SMBv1/NT1/LANMAN protocols, "
            "exposing hosts to wormable RCE and downgrade attacks."
        ),
        remediation=(
            "Set server min protocol = SMB3_02 (or SMB2_10 minimum) and client min "
            "protocol = SMB3_02; disable SMBv1 completely."
        ),
        patterns=(
            _compile(r"\b(?:server|client)\s+min\s+protocol\s*=\s*(?:NT1|LANMAN1|LANMAN2|CORE)\b"),
            _compile(r"\bsmb1_?enabled\s*[:=]\s*true\b"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-002",
        title="SMB Packet Signing Disabled or Optional (NTLM Relay Risk)",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1557",
        description=(
            "SMB server or client signing is disabled, enabling NTLM relay and "
            "man-in-the-middle session hijacking on internal networks."
        ),
        remediation=(
            "Enforce server signing = mandatory and client signing = mandatory in smb.conf."
        ),
        patterns=(
            _compile(r"\b(?:server|client)\s+signing\s*=\s*(?:disabled|off|no)\b"),
            _compile(r"\bsmb_?signing_?required\s*[:=]\s*false\b"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-003",
        title="Anonymous / Unauthenticated SMB Guest Share Enabled",
        severity="HIGH",
        cwe="CWE-306",
        mitre="T1135",
        description=(
            "Samba share allows unauthenticated guest access (guest ok = yes or map "
            "to guest), exposing sensitive files and lateral movement staging paths."
        ),
        remediation=(
            "Set guest ok = no, restrict users via valid users, and set map to guest = Never."
        ),
        patterns=(
            _compile(r"\b(?:guest\s+ok|public)\s*=\s*(?:yes|true)\b"),
            _compile(r"\bmap\s+to\s+guest\s*=\s*(?:Bad\s+User|Bad\s+Password)\b"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-004",
        title="SMB3 Transport Encryption Disabled",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "SMB transport encryption is explicitly disabled, transmitting file "
            "contents and metadata in cleartext over the LAN."
        ),
        remediation=(
            "Set smb encrypt = required (or desired for legacy transition) in smb.conf."
        ),
        patterns=(
            _compile(r"\bsmb\s+encrypt\s*=\s*(?:off|disabled|no)\b"),
            _compile(r"\bsmb_?encryption\s*[:=]\s*false\b"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-005",
        title="NFS Export Configured with no_root_squash (Remote Root Escalation)",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre="T1068",
        description=(
            "NFS export specifies no_root_squash, allowing remote root clients to "
            "create SUID binaries or overwrite host files as UID 0."
        ),
        remediation=(
            "Replace no_root_squash with root_squash (or all_squash) on every NFS export."
        ),
        patterns=(
            _compile(r"\bno_root_squash\b"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-006",
        title="World-Accessible Wildcard NFS Export (* or 0.0.0.0/0)",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1135",
        description=(
            "NFS export grants read-write access to wildcard hosts (* or 0.0.0.0/0), "
            "allowing any network host to mount and modify shared storage."
        ),
        remediation=(
            "Restrict NFS exports to explicit static IP addresses or private management "
            "CIDR subnets with read-only permissions where write access is unnecessary."
        ),
        patterns=(
            _compile(r"^\s*/\S+\s+(?:\*|0\.0\.0\.0/0)\s*\([^\)]*\brw\b"),
            _compile(r"\bnfs_?allowed_?clients\s*[:=]\s*['\"]?\*['\"]?"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-007",
        title="Unencrypted NFSv3 or Weak sec=sys Without Kerberos (krb5p)",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "NFS configuration relies on unauthenticated UID/GID trust (sec=sys) or "
            "legacy NFSv3 without TLS/Kerberos privacy (krb5p)."
        ),
        remediation=(
            "Enforce NFSv4.2 with sec=krb5p (or NFS-over-TLS) for sensitive enterprise shares."
        ),
        patterns=(
            _compile(r"\bsec\s*=\s*sys\b"),
            _compile(r"\bnfs_?tls_?enabled\s*[:=]\s*false\b"),
        ),
        safe_patterns=(
            _compile(r"\bsec\s*=\s*krb5p\b"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-008",
        title="Unauthenticated iSCSI Target or CHAP Authentication Disabled",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre="T1190",
        description=(
            "iSCSI initiator/target configuration disables CHAP authentication, "
            "allowing unauthorized hosts on the SAN/VLAN to mount raw block LUNs."
        ),
        remediation=(
            "Enable mutual CHAP authentication on all iSCSI targets and isolate SAN "
            "traffic on a dedicated non-routable VLAN."
        ),
        patterns=(
            _compile(r"\b(?:node\.session\.auth\.authmethod|discovery\.sendtargets\.auth\.authmethod)\s*=\s*None\b"),
            _compile(r"\biscsi_?chap_?enabled\s*[:=]\s*false\b"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-009",
        title="Hardcoded SMB, iSCSI CHAP, or NAS Admin Password",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext SMB/CIFS password, iSCSI CHAP secret, or NAS admin password "
            "is hardcoded in configuration or deployment scripts."
        ),
        remediation=(
            "Store storage credentials in a secrets manager or root-only (0600) "
            "credentials file outside version control and rotate exposed secrets."
        ),
        patterns=(
            _compile(
                r"\b(?:node\.session\.auth\.password|iscsi_?chap_?secret|"
                r"smb_?password|cifs_?password|nas_?admin_?password)\s*[:=]\s*"
                r"['\"]?[^\s'\",;}{]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-010",
        title="Exposed CUPS Network Listener or Unauthenticated cups-browsed",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "CUPS print daemon listens on all network interfaces (*:631 / 0.0.0.0:631) "
            "or enables unauthenticated BrowseRemoteProtocols cups / BrowseAllow all, "
            "exposing the host to remote printer-injection RCE."
        ),
        remediation=(
            "Bind CUPS strictly to localhost:631, disable cups-browsed on servers, "
            "and set BrowseRemoteProtocols none."
        ),
        patterns=(
            _compile(r"^\s*Listen\s+(?:\*|0\.0\.0\.0):631\b"),
            _compile(r"^\s*BrowseAllow\s+all\b"),
            _compile(r"^\s*BrowseRemoteProtocols\s+[^\n]*\bcups\b"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-011",
        title="SMB Wide Symlinks Traversal or World-Writable Share Mask (0777)",
        severity="HIGH",
        cwe="CWE-269",
        mitre="T1548",
        description=(
            "Samba share enables wide links = yes (allowing symlink escape outside "
            "the share root) or sets world-writable 0777 file/directory masks."
        ),
        remediation=(
            "Set wide links = no and restrict create mask / directory mask to 0640 / 0750."
        ),
        patterns=(
            _compile(r"\bwide\s+links\s*=\s*(?:yes|true)\b"),
            _compile(r"\b(?:create|directory)\s+mask\s*=\s*0?777\b"),
        ),
    ),
    StoragePrintRule(
        rule_id="NAS-012",
        title="Disabled SMB Full-Audit, NFS Access, or CUPS Print Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Audit logging for SMB file operations, NFS access, or CUPS print jobs "
            "is explicitly disabled, impeding ransomware and data-exfiltration forensics."
        ),
        remediation=(
            "Enable Samba vfs_full_audit, NFS access auditing, and CUPS AccessLog/LogLevel "
            "info forwarding to a central SIEM."
        ),
        patterns=(
            _compile(r"\b(?:smb_?audit_?enabled|nfs_?audit_?log)\s*[:=]\s*false\b"),
            _compile(r"^\s*(?:AccessLog|LogLevel)\s+none\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive SMB/iSCSI/NAS credentials in evidence snippets."""
    redacted = _CRED_REDACT_RE.sub(r"\1[REDACTED]", line.strip())
    if len(redacted) > 220:
        return redacted[:217] + "..."
    return redacted


def _score_to_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 20:
        return "B"
    if score <= 45:
        return "C"
    if score <= 75:
        return "D"
    return "F"


class SmbNfsCupsStorageAuditor:
    """Static Red Team auditor for SMB/NFS file shares, iSCSI SANs & CUPS."""

    def __init__(
        self,
        rules: Iterable[StoragePrintRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[StoragePrintRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        if path.suffix.lower() in SUPPORTED_EXTENSIONS:
            return True
        return path.name.lower() in SUPPORTED_FILENAMES

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[StoragePrintFinding]:
        """Audit a single source or configuration file and return deduplicated findings."""
        path = Path(file_path)
        if not path.is_file():
            return []
        try:
            if path.stat().st_size > self.max_file_bytes:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        display_path = str(path.relative_to(base_dir)) if base_dir else str(path)
        findings: list[StoragePrintFinding] = []
        seen: set[str] = set()

        for line_number, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith(";"):
                continue
            for rule in self.rules:
                if rule.safe_patterns and any(sp.search(line) for sp in rule.safe_patterns):
                    continue
                if any(pat.search(line) for pat in rule.patterns):
                    evidence = _redact_evidence(line)
                    finding = StoragePrintFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre=rule.mitre,
                        file_path=display_path,
                        line_number=line_number,
                        evidence=evidence,
                        description=rule.description,
                        remediation=rule.remediation,
                    )
                    if finding.fingerprint not in seen:
                        seen.add(finding.fingerprint)
                        findings.append(finding)

        return findings

    def audit_directory(self, target_dir: str | Path) -> StoragePrintAuditReport:
        """Recursively audit a directory and produce a scored StoragePrintAuditReport."""
        root = Path(target_dir)
        all_findings: list[StoragePrintFinding] = []
        seen_fingerprints: set[str] = set()
        files_scanned = 0

        if root.is_file():
            files_scanned = 1
            for f in self.audit_file(root):
                if f.fingerprint not in seen_fingerprints:
                    seen_fingerprints.add(f.fingerprint)
                    all_findings.append(f)
        elif root.is_dir():
            for current_root, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
                for filename in sorted(filenames):
                    candidate = Path(current_root) / filename
                    if not self._is_supported_file(candidate):
                        continue
                    files_scanned += 1
                    for f in self.audit_file(candidate, base_dir=root):
                        if f.fingerprint not in seen_fingerprints:
                            seen_fingerprints.add(f.fingerprint)
                            all_findings.append(f)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        all_findings.sort(
            key=lambda f: (
                severity_order.get(f.severity, 99),
                f.file_path,
                f.line_number,
                f.rule_id,
            )
        )

        summary: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        raw_score = 0
        for f in all_findings:
            summary[f.severity] = summary.get(f.severity, 0) + 1
            raw_score += SEVERITY_WEIGHTS.get(f.severity, 5)

        risk_score = min(100, raw_score)
        return StoragePrintAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
