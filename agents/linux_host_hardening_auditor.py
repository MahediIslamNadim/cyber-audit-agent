"""RT-65: Linux Kernel, Sysctl, PAM, Sudoers & SSH Host Hardening Auditor.

Deterministic static Red Team auditor aligned with CIS Ubuntu/Linux Server
Benchmarks & MITRE ATT&CK Linux for sshd_config, sudoers, sysctl.conf,
pam.d/*, fstab, firewall rules (ufw/iptables), and systemd service units.
Detects root/empty-password SSH logins, passwordless sudo ALL and GTFOBins
escalation, PAM nullok/permit bypasses, weak SSH ciphers/MACs/KEX, disabled
kernel ASLR/ptrace/kptr protections, insecure kernel networking, dangerous
systemd capabilities, permissive firewall/tunneling settings, weak SSH
session guardrails, and insecure /tmp or /dev/shm mount options.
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
    ".tox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:password|passwd|secret|token)\s*[:=]\s*["\']?)([^\s"\';,#]{4,})(["\']?)',
    re.IGNORECASE,
)


@dataclass
class LinuxRule:
    """Metadata for a single Linux host hardening security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class LinuxFinding:
    """A single deduplicated Linux host hardening finding."""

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
class LinuxAuditReport:
    """Aggregated Linux host hardening security audit report."""

    target: str
    scanned_files: int
    findings: List[LinuxFinding] = field(default_factory=list)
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
            "# Linux Kernel, Sysctl, PAM, Sudoers & SSH Hardening Audit Report (RT-65)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No Linux host hardening issues detected.")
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
        rule_map: Dict[str, LinuxRule] = {r.rule_id: r for r in LINUX_RULES}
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
                            "name": "cyber-audit-agent-linux-hardening-auditor",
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


LINUX_RULES: Tuple[LinuxRule, ...] = (
    LinuxRule(
        rule_id="LNX-001",
        title="SSH Direct Root Login or Empty Passwords Permitted",
        severity="CRITICAL",
        cwe="CWE-250",
        mitre_attack="T1078.003",
        category="SSH Hardening",
        description=(
            "PermitRootLogin yes or PermitEmptyPasswords yes in sshd_config "
            "allows direct privileged remote login and eliminates account "
            "attribution."
        ),
        remediation=(
            "Set PermitRootLogin no and PermitEmptyPasswords no in sshd_config, "
            "and administer the host via a non-root user with sudo."
        ),
    ),
    LinuxRule(
        rule_id="LNX-002",
        title="Unrestricted Passwordless Sudo (NOPASSWD: ALL)",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre_attack="T1548.003",
        category="Privilege Escalation",
        description=(
            "Granting NOPASSWD: ALL in sudoers allows any compromised user "
            "process or stolen SSH key to escalate to full root immediately."
        ),
        remediation=(
            "Remove NOPASSWD: ALL and scope sudo rules to specific, non-interactive "
            "binaries with explicit argument restrictions."
        ),
    ),
    LinuxRule(
        rule_id="LNX-003",
        title="SSH Password or Keyboard-Interactive Authentication Enabled",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre_attack="T1110",
        category="SSH Hardening",
        description=(
            "Enabling PasswordAuthentication yes or ChallengeResponseAuthentication "
            "yes exposes SSH to credential stuffing and brute-force attacks."
        ),
        remediation=(
            "Set PasswordAuthentication no and KbdInteractiveAuthentication no, "
            "and enforce Ed25519 SSH key authentication with MFA."
        ),
    ),
    LinuxRule(
        rule_id="LNX-004",
        title="PAM Authentication Bypass (nullok or pam_permit.so)",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre_attack="T1556.003",
        category="PAM Authentication",
        description=(
            "Configuring pam_unix.so with nullok permits blank-password logins, "
            "and pam_permit.so in the auth stack unconditionally grants access."
        ),
        remediation=(
            "Remove nullok from pam_unix.so and replace pam_permit.so in auth "
            "stacks with pam_deny.so and pam_faillock.so."
        ),
    ),
    LinuxRule(
        rule_id="LNX-005",
        title="Sudoers GTFOBins Escalation or !authenticate Override",
        severity="CRITICAL",
        cwe="CWE-269",
        mitre_attack="T1548.003",
        category="Privilege Escalation",
        description=(
            "Allowing sudo execution of shell-spawning binaries (vim, nano, "
            "find, awk, python, perl, tar, env, bash, systemctl) or setting "
            "Defaults !authenticate enables trivial root shell escape."
        ),
        remediation=(
            "Remove GTFOBins binaries from sudoers, enable NOEXEC where needed, "
            "and never disable Defaults authenticate."
        ),
    ),
    LinuxRule(
        rule_id="LNX-006",
        title="Deprecated / Weak SSH Ciphers, MACs, or Key Exchange Algorithms",
        severity="HIGH",
        cwe="CWE-327",
        mitre_attack="T1040",
        category="SSH Cryptography",
        description=(
            "Enabling legacy CBC/RC4/3DES ciphers, MD5/SHA1 MACs, or "
            "diffie-hellman-group1-sha1 weakens SSH transport confidentiality "
            "and integrity."
        ),
        remediation=(
            "Restrict sshd_config to chacha20-poly1305/aes256-gcm ciphers, "
            "hmac-sha2-512-etm MACs, and curve25519-sha256 KEX."
        ),
    ),
    LinuxRule(
        rule_id="LNX-007",
        title="Linux Kernel Exploit Mitigations Disabled in Sysctl",
        severity="HIGH",
        cwe="CWE-693",
        mitre_attack="T1014",
        category="Kernel Hardening",
        description=(
            "Disabling ASLR (kernel.randomize_va_space=0), kptr_restrict=0, "
            "dmesg_restrict=0, yama.ptrace_scope=0, or enabling suid_dumpable "
            "eases local privilege escalation and memory disclosure."
        ),
        remediation=(
            "Set kernel.randomize_va_space=2, kernel.kptr_restrict=2, "
            "kernel.dmesg_restrict=1, kernel.yama.ptrace_scope=1, and fs.suid_dumpable=0."
        ),
    ),
    LinuxRule(
        rule_id="LNX-008",
        title="Insecure Kernel Network Stack Parameters in Sysctl",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1557",
        category="Kernel Networking",
        description=(
            "Accepting ICMP redirects or source-routed packets, disabling SYN "
            "cookies (tcp_syncookies=0), or disabling reverse-path filtering "
            "(rp_filter=0) enables spoofing, MITM, and SYN flood attacks."
        ),
        remediation=(
            "Set accept_redirects=0, accept_source_route=0, tcp_syncookies=1, "
            "and rp_filter=1 in /etc/sysctl.d/99-hardening.conf."
        ),
    ),
    LinuxRule(
        rule_id="LNX-009",
        title="Over-Privileged Systemd Service Capabilities or Sandboxing Disabled",
        severity="HIGH",
        cwe="CWE-250",
        mitre_attack="T1543.002",
        category="Systemd Hardening",
        description=(
            "Granting dangerous Linux capabilities (CAP_SYS_ADMIN, CAP_SYS_PTRACE, "
            "CAP_DAC_OVERRIDE) or setting NoNewPrivileges=no / ProtectSystem=off "
            "lets compromised services escape to full root."
        ),
        remediation=(
            "Run services as a dedicated non-root User=, drop capabilities, and "
            "set NoNewPrivileges=yes, ProtectSystem=strict, and PrivateTmp=yes."
        ),
    ),
    LinuxRule(
        rule_id="LNX-010",
        title="Permissive Firewall Policy or SSH Tunneling / Forwarding Enabled",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1562.004",
        category="Network & Firewall",
        description=(
            "Allowing GatewayPorts yes, PermitTunnel yes, X11Forwarding yes, or "
            "default-accept firewall policies (ufw default allow incoming / "
            "iptables -P INPUT ACCEPT) widens lateral movement and ingress exposure."
        ),
        remediation=(
            "Set ufw default deny incoming (or iptables -P INPUT DROP) and disable "
            "GatewayPorts, PermitTunnel, and X11Forwarding in sshd_config."
        ),
    ),
    LinuxRule(
        rule_id="LNX-011",
        title="Weak SSH Brute-Force, Timeout, or Logging Guardrails",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562.001",
        category="SSH Hardening",
        description=(
            "High MaxAuthTries (>5), disabled LoginGraceTime (0), or LogLevel "
            "QUIET undermines brute-force throttling and forensic visibility."
        ),
        remediation=(
            "Set MaxAuthTries 3, LoginGraceTime 30, LogLevel VERBOSE, and "
            "ClientAliveInterval 300 in sshd_config."
        ),
    ),
    LinuxRule(
        rule_id="LNX-012",
        title="Insecure /tmp or /dev/shm Mount Options in fstab",
        severity="MEDIUM",
        cwe="CWE-732",
        mitre_attack="T1059.004",
        category="Filesystem Hardening",
        description=(
            "Mounting /tmp, /var/tmp, or /dev/shm without noexec,nosuid,nodev "
            "allows attackers to drop and execute payloads or SUID binaries in "
            "world-writable directories."
        ),
        remediation=(
            "Mount /tmp, /var/tmp, and /dev/shm with defaults,noexec,nosuid,nodev "
            "in /etc/fstab."
        ),
    ),
)

_RULE_BY_ID: Dict[str, LinuxRule] = {r.rule_id: r for r in LINUX_RULES}

_LINUX_FILENAME_HINTS = (
    "sshd_config",
    "sudoers",
    "sysctl",
    "fstab",
    "pam",
    "ufw",
    "iptables",
    "nftables",
    "login.defs",
)

_LINUX_EXTENSIONS = {
    ".conf",
    ".service",
    ".sh",
    ".rules",
    ".cfg",
}

_RE_SSH_ROOT = re.compile(
    r"^\s*(?:PermitRootLogin\s+yes|PermitEmptyPasswords\s+yes)\b",
    re.IGNORECASE,
)

_RE_SUDO_NOPASSWD_ALL = re.compile(
    r"\bNOPASSWD\s*:\s*ALL\b",
    re.IGNORECASE,
)

_RE_SSH_PASSWORD_AUTH = re.compile(
    r"^\s*(?:PasswordAuthentication|ChallengeResponseAuthentication|KbdInteractiveAuthentication)\s+yes\b",
    re.IGNORECASE,
)

_RE_PAM_BYPASS = re.compile(
    r"(?:\bpam_unix\.so\b[^\n#]*\bnullok\b|^\s*auth\s+\S+\s+pam_permit\.so\b)",
    re.IGNORECASE,
)

_RE_SUDO_GTFOBINS = re.compile(
    r"(?:\bDefaults\s+!authenticate\b|"
    r"\bNOPASSWD\s*:[^\n#]*/(?:vim|vi|nano|less|more|find|awk|python3?|perl|ruby|bash|sh|tar|env|docker|systemctl)\b)",
    re.IGNORECASE,
)

_RE_SSH_WEAK_CRYPTO = re.compile(
    r"^\s*(?:Ciphers|MACs|KexAlgorithms|HostKeyAlgorithms)\b[^\n#]*"
    r"\b(?:arcfour\d*|3des-cbc|aes\d+-cbc|hmac-md5|hmac-sha1\b|diffie-hellman-group1-sha1|ssh-dss)\b",
    re.IGNORECASE,
)

_RE_SYSCTL_KERNEL_WEAK = re.compile(
    r"^\s*(?:kernel\.randomize_va_space\s*=\s*0|"
    r"kernel\.kptr_restrict\s*=\s*0|"
    r"kernel\.dmesg_restrict\s*=\s*0|"
    r"kernel\.yama\.ptrace_scope\s*=\s*0|"
    r"fs\.suid_dumpable\s*=\s*[12])\b",
    re.IGNORECASE,
)

_RE_SYSCTL_NET_WEAK = re.compile(
    r"^\s*(?:net\.ipv4\.conf\.(?:all|default)\.accept_redirects\s*=\s*1|"
    r"net\.ipv4\.conf\.(?:all|default)\.accept_source_route\s*=\s*1|"
    r"net\.ipv4\.tcp_syncookies\s*=\s*0|"
    r"net\.ipv4\.conf\.(?:all|default)\.rp_filter\s*=\s*0)\b",
    re.IGNORECASE,
)

_RE_SYSTEMD_DANGEROUS = re.compile(
    r"^\s*(?:(?:AmbientCapabilities|CapabilityBoundingSet)\s*=[^\n#]*"
    r"\b(?:CAP_SYS_ADMIN|CAP_SYS_PTRACE|CAP_DAC_OVERRIDE|CAP_SYS_MODULE)\b|"
    r"NoNewPrivileges\s*=\s*(?:no|false)|"
    r"ProtectSystem\s*=\s*(?:no|false|off))\b",
    re.IGNORECASE,
)

_RE_FIREWALL_TUNNEL = re.compile(
    r"(?:^\s*(?:GatewayPorts|PermitTunnel|X11Forwarding)\s+yes\b|"
    r"\bufw\s+default\s+allow\s+incoming\b|"
    r"\biptables\s+-P\s+INPUT\s+ACCEPT\b)",
    re.IGNORECASE,
)

_RE_SSH_GUARDRAILS = re.compile(
    r"^\s*(?:MaxAuthTries\s+(?:[6-9]|[1-9]\d+)|"
    r"LoginGraceTime\s+0|"
    r"LogLevel\s+QUIET)\b",
    re.IGNORECASE,
)

_RE_FSTAB_TMP = re.compile(
    r"^\s*\S+\s+(/tmp|/var/tmp|/dev/shm)\s+\S+\s+(\S+)",
)


def redact_evidence(text: str, max_len: int = 160) -> str:
    """Redact inline password/token patterns from evidence lines."""
    redacted = SECRET_REDACT_REGEX.sub(r"\1***REDACTED***\3", text.strip())
    if len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return not stripped or stripped.startswith("#") or stripped.startswith(";")


def _is_linux_candidate(path: Path) -> bool:
    name_lower = path.name.lower()
    if any(hint in name_lower for hint in _LINUX_FILENAME_HINTS):
        return True
    if path.suffix.lower() in {".service"}:
        return True
    full_lower = str(path).lower()
    if any(seg in full_lower for seg in ("pam.d", "sudoers.d", "sysctl.d", "ssh", "systemd", "firewall")):
        return path.suffix.lower() in _LINUX_EXTENSIONS or path.suffix == ""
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


class LinuxHostHardeningAuditor:
    """Static Red Team auditor for Linux kernel, sysctl, PAM, sudoers, SSH, and systemd."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _make_finding(
        self, rule_id: str, file_path: str, line_number: int, evidence: str
    ) -> LinuxFinding:
        rule = _RULE_BY_ID[rule_id]
        return LinuxFinding(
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
        self, content: str, file_path: str = "sshd_config"
    ) -> List[LinuxFinding]:
        """Audit a single Linux host configuration file."""
        findings: List[LinuxFinding] = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue

            if _RE_SSH_ROOT.search(line):
                findings.append(self._make_finding("LNX-001", file_path, idx, line))

            if _RE_SUDO_NOPASSWD_ALL.search(line):
                findings.append(self._make_finding("LNX-002", file_path, idx, line))

            if _RE_SSH_PASSWORD_AUTH.search(line):
                findings.append(self._make_finding("LNX-003", file_path, idx, line))

            if _RE_PAM_BYPASS.search(line):
                findings.append(self._make_finding("LNX-004", file_path, idx, line))

            if _RE_SUDO_GTFOBINS.search(line):
                findings.append(self._make_finding("LNX-005", file_path, idx, line))

            if _RE_SSH_WEAK_CRYPTO.search(line):
                findings.append(self._make_finding("LNX-006", file_path, idx, line))

            if _RE_SYSCTL_KERNEL_WEAK.search(line):
                findings.append(self._make_finding("LNX-007", file_path, idx, line))

            if _RE_SYSCTL_NET_WEAK.search(line):
                findings.append(self._make_finding("LNX-008", file_path, idx, line))

            if _RE_SYSTEMD_DANGEROUS.search(line):
                findings.append(self._make_finding("LNX-009", file_path, idx, line))

            if _RE_FIREWALL_TUNNEL.search(line):
                findings.append(self._make_finding("LNX-010", file_path, idx, line))

            if _RE_SSH_GUARDRAILS.search(line):
                findings.append(self._make_finding("LNX-011", file_path, idx, line))

            m_fstab = _RE_FSTAB_TMP.search(line)
            if m_fstab:
                opts = {o.strip().lower() for o in m_fstab.group(2).split(",")}
                if not {"noexec", "nosuid", "nodev"}.issubset(opts):
                    findings.append(
                        self._make_finding("LNX-012", file_path, idx, line)
                    )

        return self._deduplicate(findings)

    def _deduplicate(self, findings: List[LinuxFinding]) -> List[LinuxFinding]:
        seen = set()
        unique: List[LinuxFinding] = []
        for f in findings:
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                unique.append(f)
        return unique

    def audit_directory(self, target_dir: str | os.PathLike[str]) -> LinuxAuditReport:
        """Recursively scan a directory for Linux host hardening configs."""
        root = Path(target_dir)
        all_findings: List[LinuxFinding] = []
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
                    if not _is_linux_candidate(fpath):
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
        self, target: str, scanned_files: int, findings: List[LinuxFinding]
    ) -> LinuxAuditReport:
        unique = self._deduplicate(findings)
        raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in unique)
        risk_score = min(100, raw_score)
        grade = _compute_grade(risk_score)

        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in unique:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return LinuxAuditReport(
            target=target,
            scanned_files=scanned_files,
            findings=unique,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_linux_host_hardening(target: str | os.PathLike[str]) -> LinuxAuditReport:
    """Convenience entrypoint to audit a Linux host config file or directory."""
    return LinuxHostHardeningAuditor().audit_directory(target)
