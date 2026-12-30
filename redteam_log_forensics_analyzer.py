"""RT-26: Log Forensics, Brute-Force & Web Attack Anomaly Analyzer.

Offline, Docker-free SOC log forensics engine for Nginx/Apache access logs,
Linux SSH auth.log, and application logs. Detects web exploit payloads (SQLi,
path traversal, RCE, Log4Shell), SSH/HTTP brute-force bursts, automated scanner
reconnaissance, privilege-escalation indicators, and log-injection/tampering.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
import re
from typing import Dict, Iterable, List, Optional, Tuple

MAX_FILE_BYTES = 2 * 1024 * 1024

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

# Common IPv4 extractor (non-greedy, bounded octets)
_IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

# LOG-001: Web exploit payload patterns
_WEB_EXPLOIT_PATTERNS: Tuple[Tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(
            r"(?:union(?:\s|%20|\+)+(?:all(?:\s|%20|\+)+)?select|(?:'|%27)(?:\s|%20|\+)*or(?:\s|%20|\+)+(?:1=1|'1'='1')|sleep\(\d+\)|benchmark\()",
            re.IGNORECASE,
        ),
        "SQL Injection payload detected in HTTP log",
        "Block offending IP via firewall/WAF and verify parameterized queries on targeted endpoints.",
    ),
    (
        re.compile(r"(?:\.\./|\.\.\\|%2e%2e%2f|%2e%2e/|\.\.%2f)", re.IGNORECASE),
        "Directory/Path Traversal attempt detected in HTTP log",
        "Enforce canonical path validation and block traversal patterns at Nginx/reverse proxy.",
    ),
    (
        re.compile(
            r"(?:\$\{jndi:(?:ldap|rmi|dns|iiop)://|(?:/etc/passwd|;cat\s+|`id`|\|\s*whoami|cmd=))",
            re.IGNORECASE,
        ),
        "Remote Code Execution / JNDI / Web-Shell probe detected",
        "Inspect targeted service for RCE exposure and isolate/block the source IP immediately.",
    ),
)

# LOG-002: Auth failure patterns (SSH & HTTP 401/403)
_SSH_FAIL_RE = re.compile(
    r"(?:Failed password for|Invalid user|authentication failure|Failed publickey)",
    re.IGNORECASE,
)
_HTTP_AUTH_FAIL_RE = re.compile(
    r'"(?:GET|POST|PUT|DELETE|PATCH|HEAD)\s+[^"]+"\s+(?:401|403)\b'
)

# LOG-003: Recon / sensitive path & scanner UA patterns
_SENSITIVE_PROBE_RE = re.compile(
    r"(?:/\.env\b|/\.git/(?:config|HEAD)|/wp-login\.php|/wp-admin|/phpmyadmin|/actuator/(?:env|heapdump)|/\.aws/credentials)",
    re.IGNORECASE,
)
_SCANNER_UA_RE = re.compile(
    r"\b(?:sqlmap|nikto|nuclei|masscan|zgrab|nmap|acunetix|dirbuster|gobuster|ffuf|wpscan)\b",
    re.IGNORECASE,
)

# LOG-004: Privilege escalation & root login patterns
_PRIV_ESC_PATTERNS: Tuple[Tuple[re.Pattern[str], str, str], ...] = (
    (
        re.compile(r"Accepted\s+password\s+for\s+root\b", re.IGNORECASE),
        "Direct root SSH password login succeeded",
        "Disable PermitRootLogin and PasswordAuthentication in /etc/ssh/sshd_config immediately.",
    ),
    (
        re.compile(
            r"sudo:.*(?:COMMAND=/bin/(?:sh|bash)|NOT in sudoers|3 incorrect password attempts)",
            re.IGNORECASE,
        ),
        "Suspicious sudo shell execution or unauthorized sudo attempt",
        "Review /etc/sudoers and verify user account integrity for potential privilege escalation.",
    ),
    (
        re.compile(r"\b(?:useradd|adduser|usermod\s+-aG\s+(?:sudo|wheel|docker))\b"),
        "Account creation or privileged group modification logged",
        "Verify whether the account/group change was authorized and audit recent host sessions.",
    ),
)

# LOG-005: Log injection / tampering indicators
_LOG_INJECTION_RE = re.compile(r"(?:%0d%0a|%0a%0d|\\r\\n|\x00)", re.IGNORECASE)


@dataclass(frozen=True)
class LogForensicsFinding:
    """Single forensic finding detected in server or application logs."""

    rule_id: str
    severity: str
    cwe: str
    mitre_technique: str
    source_file: str
    line_number: int
    source_ip: Optional[str]
    title: str
    description: str
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass
class LogForensicsReport:
    """Aggregated log forensics report with attacker IP risk ranking."""

    target: str
    lines_analyzed: int = 0
    files_analyzed: int = 0
    findings: List[LogForensicsFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def threat_score(self) -> int:
        """0 (clean) to 100 (severe active attack indicators)."""
        total = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
        return min(100, total)

    @property
    def risk_level(self) -> str:
        score = self.threat_score
        if score >= 70:
            return "CRITICAL"
        if score >= 40:
            return "HIGH"
        if score >= 15:
            return "MEDIUM"
        return "LOW"

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    def top_suspicious_ips(self, limit: int = 10) -> List[Dict[str, object]]:
        ip_scores: Dict[str, int] = defaultdict(int)
        ip_rules: Dict[str, set[str]] = defaultdict(set)
        ip_events: Counter[str] = Counter()

        for f in self.findings:
            if not f.source_ip:
                continue
            ip_scores[f.source_ip] += SEVERITY_WEIGHTS.get(f.severity, 1)
            ip_rules[f.source_ip].add(f.rule_id)
            ip_events[f.source_ip] += 1

        ranked = sorted(
            ip_scores.items(),
            key=lambda item: (-item[1], -ip_events[item[0]], item[0]),
        )[:limit]
        return [
            {
                "ip": ip,
                "risk_score": score,
                "finding_count": ip_events[ip],
                "rule_ids": sorted(ip_rules[ip]),
            }
            for ip, score in ranked
        ]

    def to_dict(self) -> Dict[str, object]:
        return {
            "target": self.target,
            "files_analyzed": self.files_analyzed,
            "lines_analyzed": self.lines_analyzed,
            "threat_score": self.threat_score,
            "risk_level": self.risk_level,
            "severity_counts": self.severity_counts(),
            "top_suspicious_ips": self.top_suspicious_ips(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
        }

    def to_markdown(self) -> str:
        counts = self.severity_counts()
        lines = [
            f"# SOC Log Forensics & Anomaly Report ({self.target})",
            f"- **Threat Score:** {self.threat_score}/100 (**{self.risk_level}**)",
            f"- **Files / Lines Analyzed:** {self.files_analyzed} / {self.lines_analyzed}",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, "
                f"MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
            ),
        ]
        top_ips = self.top_suspicious_ips(limit=5)
        if top_ips:
            lines.append("")
            lines.append("## Top Suspicious IPs")
            for entry in top_ips:
                lines.append(
                    f"- `{entry['ip']}` — Risk Score: {entry['risk_score']}, "
                    f"Findings: {entry['finding_count']} ({', '.join(entry['rule_ids'])})"
                )
        if self.findings:
            lines.append("")
            lines.append("## Findings")
            for f in self.findings:
                ip_part = f" [IP: {f.source_ip}]" if f.source_ip else ""
                lines.append(
                    f"- **[{f.severity}] {f.rule_id}** `{f.source_file}:{f.line_number}`"
                    f"{ip_part} ({f.cwe} / {f.mitre_technique}) — {f.title}"
                )
        return "\n".join(lines)


def _extract_ip(line: str) -> Optional[str]:
    match = _IPV4_RE.search(line)
    return match.group(0) if match else None


def analyze_log_lines(
    lines: Iterable[str],
    source_file: str = "<memory>",
    brute_force_threshold: int = 5,
) -> Tuple[List[LogForensicsFinding], int]:
    """Analyze an iterable of log lines and return (findings, line_count)."""
    findings: List[LogForensicsFinding] = []
    auth_fail_by_ip: Dict[str, List[int]] = defaultdict(list)
    line_count = 0

    for idx, raw_line in enumerate(lines, start=1):
        line_count += 1
        line = raw_line.rstrip("\r\n")
        if not line.strip():
            continue

        ip = _extract_ip(line)
        evidence = line.strip()[:200]

        # LOG-001: Web exploit payloads
        for pattern, title, remediation in _WEB_EXPLOIT_PATTERNS:
            if pattern.search(line):
                findings.append(
                    LogForensicsFinding(
                        rule_id="LOG-001",
                        severity="CRITICAL",
                        cwe="CWE-89",
                        mitre_technique="T1190",
                        source_file=source_file,
                        line_number=idx,
                        source_ip=ip,
                        title=title,
                        description="Active web exploitation payload observed in server access logs.",
                        evidence=evidence,
                        remediation=remediation,
                    )
                )
                break

        # Track LOG-002 brute-force candidates
        if ip and (_SSH_FAIL_RE.search(line) or _HTTP_AUTH_FAIL_RE.search(line)):
            auth_fail_by_ip[ip].append(idx)

        # LOG-003: Sensitive file probing or automated scanner UA
        if _SENSITIVE_PROBE_RE.search(line) or _SCANNER_UA_RE.search(line):
            findings.append(
                LogForensicsFinding(
                    rule_id="LOG-003",
                    severity="HIGH",
                    cwe="CWE-200",
                    mitre_technique="T1595",
                    source_file=source_file,
                    line_number=idx,
                    source_ip=ip,
                    title="Automated scanner or sensitive path reconnaissance detected",
                    description="Probing for secrets/config endpoints or known offensive scanner User-Agent observed.",
                    evidence=evidence,
                    remediation="Ensure hidden dotfiles (.env, .git) are denied at the web server and rate-limit probing IPs.",
                )
            )

        # LOG-004: Privilege escalation & root password login
        for pattern, title, remediation in _PRIV_ESC_PATTERNS:
            if pattern.search(line):
                findings.append(
                    LogForensicsFinding(
                        rule_id="LOG-004",
                        severity="CRITICAL",
                        cwe="CWE-269",
                        mitre_technique="T1548",
                        source_file=source_file,
                        line_number=idx,
                        source_ip=ip,
                        title=title,
                        description="High-risk host authentication or privilege-escalation activity detected.",
                        evidence=evidence,
                        remediation=remediation,
                    )
                )
                break

        # LOG-005: Log injection / tampering
        if _LOG_INJECTION_RE.search(line):
            findings.append(
                LogForensicsFinding(
                    rule_id="LOG-005",
                    severity="MEDIUM",
                    cwe="CWE-778",
                    mitre_technique="T1070",
                    source_file=source_file,
                    line_number=idx,
                    source_ip=ip,
                    title="Log injection or null-byte tampering sequence detected",
                    description="CRLF or null-byte escape sequence inside a log entry may indicate log forging.",
                    evidence=evidence,
                    remediation="Sanitize CR/LF and control characters before writing untrusted values to logs.",
                )
            )

    # Emit aggregated LOG-002 brute-force findings per offending IP
    for ip, fail_lines in sorted(auth_fail_by_ip.items()):
        if len(fail_lines) >= brute_force_threshold:
            findings.append(
                LogForensicsFinding(
                    rule_id="LOG-002",
                    severity="HIGH",
                    cwe="CWE-307",
                    mitre_technique="T1110",
                    source_file=source_file,
                    line_number=fail_lines[0],
                    source_ip=ip,
                    title=f"Authentication brute-force burst ({len(fail_lines)} failures)",
                    description=(
                        f"Source IP {ip} generated {len(fail_lines)} failed auth events "
                        f"(threshold: {brute_force_threshold})."
                    ),
                    evidence=f"First seen on line {fail_lines[0]}, last seen on line {fail_lines[-1]}",
                    remediation="Apply fail2ban/UFW block for this IP and enforce key-only SSH + API rate limits.",
                )
            )

    return findings, line_count


def audit_log_path(
    target_path: str | Path,
    brute_force_threshold: int = 5,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> LogForensicsReport:
    """Audit a single log file or directory of .log/.txt files."""
    root = Path(target_path)
    report = LogForensicsReport(target=str(root))

    if not root.exists():
        report.errors.append(f"Target path does not exist: {root}")
        return report

    if root.is_file():
        files = [root]
    else:
        files = sorted(
            p
            for p in root.rglob("*")
            if p.is_file() and p.suffix.lower() in {".log", ".txt"}
        )

    for file_path in files:
        try:
            size = file_path.stat().st_size
        except OSError as exc:
            report.errors.append(f"Failed to stat {file_path}: {exc}")
            continue

        if size > max_file_bytes:
            report.errors.append(
                f"Skipped oversized log file ({size} bytes > {max_file_bytes}): {file_path}"
            )
            continue

        try:
            content = file_path.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            report.errors.append(f"Failed to read {file_path}: {exc}")
            continue

        rel = str(file_path.relative_to(root)) if root.is_dir() else file_path.name
        findings, count = analyze_log_lines(
            content.splitlines(),
            source_file=rel,
            brute_force_threshold=brute_force_threshold,
        )
        report.files_analyzed += 1
        report.lines_analyzed += count
        report.findings.extend(findings)

    return report
