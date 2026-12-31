"""RT-56: DNS Infrastructure, Zone File, Resolver & Subdomain Takeover Security Auditor.

Deterministic static Red Team auditor for BIND (named.conf / zone files), CoreDNS
(Corefile), Unbound, dnsmasq, Terraform/OpenTofu DNS resources, and JSON/YAML
DNS manifests. Detects zone-transfer exposure, open recursion, dangling CNAME
subdomain takeover vectors, unauthenticated DDNS updates, DNSSEC bypass, weak
SPF/DMARC policies, plaintext upstream forwarding, and internal IP leakage.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Sequence, Tuple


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

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap for safe offline scanning

# Known cloud/SaaS CNAME targets frequently abused for dangling subdomain takeovers
TAKEOVER_PROVIDER_DOMAINS = (
    r"s3(?:-[a-z0-9-]+)?\.amazonaws\.com",
    r"s3-website[.-][a-z0-9-]+\.amazonaws\.com",
    r"azurewebsites\.net",
    r"cloudapp\.net",
    r"cloudapp\.azure\.com",
    r"trafficmanager\.net",
    r"herokuapp\.com",
    r"herokudns\.com",
    r"github\.io",
    r"pantheonsite\.io",
    r"zendesk\.com",
    r"myshopify\.com",
    r"fastly\.net",
    r"ghost\.io",
    r"bitbucket\.io",
    r"surge\.sh",
    r"netlify\.app",
    r"vercel-dns\.com",
    r"wordpress\.com",
    r"unbouncepages\.com",
)

TAKEOVER_REGEX = re.compile(
    r"(?:CNAME|ALIAS|value|records?|target|cname)\b[^\n]{0,120}?("
    + "|".join(TAKEOVER_PROVIDER_DOMAINS)
    + r")\.?",
    re.IGNORECASE,
)

SECRET_MASK_REGEX = re.compile(
    r'(secret\s+"?)([A-Za-z0-9+/=_-]{8,})("?)',
    re.IGNORECASE,
)


@dataclass
class DNSRule:
    """Metadata for a single DNS security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class DNSFinding:
    """A single deduplicated DNS/domain security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    file_path: str
    line_number: int
    evidence: str
    description: str
    remediation: str
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file_path}|{self.line_number}|{self.evidence[:120]}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class DNSAuditReport:
    """Aggregated report for an RT-56 DNS & Domain Security Audit."""

    target_dir: str
    scanned_files: int
    findings: List[DNSFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: Dict[str, int] = field(default_factory=dict)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "auditor": "RT-56 DNSDomainAuditor",
            "target_dir": self.target_dir,
            "scanned_files": self.scanned_files,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "generated_at": self.generated_at,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines = [
            "# RT-56 DNS, Resolver & Subdomain Takeover Security Audit",
            "",
            f"- **Target:** `{self.target_dir}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Findings:** {len(self.findings)} "
            f"(CRITICAL: {self.severity_counts.get('CRITICAL', 0)}, "
            f"HIGH: {self.severity_counts.get('HIGH', 0)}, "
            f"MEDIUM: {self.severity_counts.get('MEDIUM', 0)}, "
            f"LOW: {self.severity_counts.get('LOW', 0)})",
            "",
        ]
        if not self.findings:
            lines.append("No DNS or domain security issues detected.")
            return "\n".join(lines)

        lines.append("## Findings")
        for f in self.findings:
            lines.extend(
                [
                    f"### [{f.severity}] {f.rule_id}: {f.title}",
                    f"- **Location:** `{f.file_path}:{f.line_number}`",
                    f"- **Taxonomy:** {f.cwe} | MITRE ATT&CK {f.mitre_attack} | {f.category}",
                    f"- **Evidence:** `{f.evidence}`",
                    f"- **Remediation:** {f.remediation}",
                    "",
                ]
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rules_map: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []
        for f in self.findings:
            if f.rule_id not in rules_map:
                rules_map[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "cwe": f.cwe,
                        "mitre_attack": f.mitre_attack,
                        "category": f.category,
                        "severity": f.severity,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": SARIF_LEVELS.get(f.severity, "warning"),
                    "message": {"text": f"{f.title}: {f.evidence}"},
                    "fingerprints": {"primaryLocationLineHash": f.fingerprint},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": max(1, f.line_number)},
                            }
                        }
                    ],
                }
            )
        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/dns-domain-auditor",
                            "version": "1.0.0",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, DNSRule] = {
    "DNS-001": DNSRule(
        rule_id="DNS-001",
        title="Unrestricted DNS Zone Transfer (AXFR/IXFR)",
        severity="CRITICAL",
        cwe="CWE-200",
        mitre_attack="T1590.002",
        category="Zone Exposure",
        description="DNS zone transfers are permitted to any host, exposing all internal hostnames, IPs, and service topology.",
        remediation="Restrict allow-transfer to explicit secondary nameserver IPs authenticated with TSIG keys, or set allow-transfer { none; };.",
    ),
    "DNS-002": DNSRule(
        rule_id="DNS-002",
        title="Open Recursive DNS Resolver Exposure",
        severity="CRITICAL",
        cwe="CWE-400",
        mitre_attack="T1498.002",
        category="Resolver Hardening",
        description="DNS recursion or queries are allowed from 0.0.0.0/0 or any source, enabling DNS amplification DDoS and cache poisoning.",
        remediation="Disable recursion on authoritative servers (recursion no;) or restrict allow-recursion / access-control strictly to trusted internal subnets.",
    ),
    "DNS-003": DNSRule(
        rule_id="DNS-003",
        title="Potential Dangling Subdomain Takeover CNAME/ALIAS",
        severity="HIGH",
        cwe="CWE-350",
        mitre_attack="T1584.001",
        category="Subdomain Takeover",
        description="A DNS CNAME/ALIAS points to a cloud or SaaS domain commonly vulnerable to dangling subdomain takeover if the backing resource is deprovisioned.",
        remediation="Verify the target cloud/SaaS resource is actively owned and bound; remove unused CNAME/ALIAS records immediately.",
    ),
    "DNS-004": DNSRule(
        rule_id="DNS-004",
        title="Unauthenticated Dynamic DNS (DDNS) Updates",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1557",
        category="Zone Integrity",
        description="Dynamic DNS updates are permitted without TSIG/SIG(0) cryptographic authentication, allowing unauthorized DNS record hijacking.",
        remediation="Set allow-update { none; }; or require TSIG key-based update-policy rules.",
    ),
    "DNS-005": DNSRule(
        rule_id="DNS-005",
        title="DNSSEC Signing or Validation Disabled",
        severity="HIGH",
        cwe="CWE-345",
        mitre_attack="T1557.004",
        category="Cryptographic Integrity",
        description="DNSSEC validation or permissive bypass is configured, weakening protection against spoofed DNS responses and cache poisoning.",
        remediation="Enable dnssec-validation auto; in BIND and remove val-permissive-mode: yes in Unbound.",
    ),
    "DNS-006": DNSRule(
        rule_id="DNS-006",
        title="Permissive SPF Record Allows Domain Spoofing",
        severity="HIGH",
        cwe="CWE-290",
        mitre_attack="T1566.002",
        category="Email Authentication",
        description="SPF record terminates with '+all' or '?all', permitting unauthorized servers to pass or bypass sender validation.",
        remediation="Replace '+all' or '?all' with '-all' (hard fail) or '~all' paired with enforcing DMARC.",
    ),
    "DNS-007": DNSRule(
        rule_id="DNS-007",
        title="Non-Enforcing DMARC Policy (p=none or pct=0)",
        severity="HIGH",
        cwe="CWE-290",
        mitre_attack="T1566.002",
        category="Email Authentication",
        description="DMARC policy is set to monitor-only (p=none) or zero enforcement percentage (pct=0), leaving the domain exposed to phishing spoofing.",
        remediation="Upgrade DMARC policy to p=quarantine or p=reject with pct=100 and configure rua reporting.",
    ),
    "DNS-008": DNSRule(
        rule_id="DNS-008",
        title="Wildcard DNS Record Exposure",
        severity="MEDIUM",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="Attack Surface",
        description="Wildcard DNS records (*.domain) route arbitrary subdomains and can mask dangling hosts or broaden certificate/cookie scope.",
        remediation="Replace wildcard DNS entries with explicit host records where possible and enforce strict CAA records.",
    ),
    "DNS-009": DNSRule(
        rule_id="DNS-009",
        title="DNS Server Version / Identity Fingerprinting Enabled",
        severity="MEDIUM",
        cwe="CWE-200",
        mitre_attack="T1590.002",
        category="Information Disclosure",
        description="Server version or identity hiding is explicitly disabled, aiding attackers in targeting version-specific DNS CVEs.",
        remediation="Set hide-version: yes and hide-identity: yes in Unbound, or version \"none\"; in BIND options.",
    ),
    "DNS-010": DNSRule(
        rule_id="DNS-010",
        title="Plaintext Upstream DNS Forwarding (No DoT/DoH)",
        severity="MEDIUM",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description="Upstream DNS queries are forwarded in cleartext over UDP/TCP port 53 to public resolvers, exposing queries to interception or tampering.",
        remediation="Use DNS-over-TLS (tls:// in CoreDNS or forward-tls-upstream: yes in Unbound) for external recursive forwarding.",
    ),
    "DNS-011": DNSRule(
        rule_id="DNS-011",
        title="DNS Response Rate Limiting (RRL) Disabled",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T1498",
        category="Availability & DDoS",
        description="Response Rate Limiting is explicitly disabled or configured with an excessive slip/rate threshold, weakening amplification defenses.",
        remediation="Enable BIND rate-limit { responses-per-second 10; window 5; }; or equivalent resolver rate-limiting.",
    ),
    "DNS-012": DNSRule(
        rule_id="DNS-012",
        title="Internal RFC1918 Private IP Exposed in Public DNS Config",
        severity="HIGH",
        cwe="CWE-200",
        mitre_attack="T1590.002",
        category="Topology Leakage",
        description="A public DNS zone or cloud DNS resource publishes an RFC1918 private IP address, leaking internal network architecture.",
        remediation="Move private host records to a split-horizon internal zone or private hosted zone.",
    ),
}

# Patterns for each deterministic rule
PATTERN_SPECS: Sequence[Tuple[str, re.Pattern[str]]] = (
    (
        "DNS-001",
        re.compile(
            r"(?:allow-transfer\s*\{[^}]*\b(?:any|0\.0\.0\.0/0|::/0)\b"
            r"|transfer\s+\*\s*$)",
            re.IGNORECASE,
        ),
    ),
    (
        "DNS-002",
        re.compile(
            r"(?:allow-recursion\s*\{[^}]*\b(?:any|0\.0\.0\.0/0|::/0)\b"
            r"|access-control:\s*(?:0\.0\.0\.0/0|::0/0)\s+allow\b"
            r"|listen-address=0\.0\.0\.0\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DNS-004",
        re.compile(
            r"allow-update\s*\{[^}]*\b(?:any|0\.0\.0\.0/0|::/0)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "DNS-005",
        re.compile(
            r"(?:dnssec-(?:enable|validation)\s+no\b"
            r"|val-permissive-mode:\s*yes\b"
            r"|dnssec_status\s*=\s*[\"']?disabled[\"']?)",
            re.IGNORECASE,
        ),
    ),
    (
        "DNS-006",
        re.compile(
            r"v=spf1\b[^\n\"']*(?:\+all|\?all)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "DNS-007",
        re.compile(
            r"v=DMARC1\b[^\n\"']*(?:;\s*p=none\b|;\s*pct=0\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DNS-008",
        re.compile(
            r"(?:^\s*\*\s+(?:\d+\s+)?(?:IN\s+)?(?:A|AAAA|CNAME)\b"
            r"|name\s*=\s*[\"']\*(?:\.[^\"']*)?[\"'])",
            re.IGNORECASE,
        ),
    ),
    (
        "DNS-009",
        re.compile(
            r"(?:hide-(?:version|identity):\s*no\b"
            r"|version\s+[\"']BIND\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DNS-010",
        re.compile(
            r"(?:forward\s+\.\s+(?:8\.8\.8\.8|8\.8\.4\.4|1\.1\.1\.1|1\.0\.0\.1|9\.9\.9\.9)\b(?!.*tls://)"
            r"|forward-tls-upstream:\s*no\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "DNS-011",
        re.compile(
            r"(?:rate-limit\s*\{[^}]*responses-per-second\s+0\b"
            r"|ratelimit:\s*0\b)",
            re.IGNORECASE,
        ),
    ),
)

PUBLIC_RFC1918_REGEX = re.compile(
    r"(?:IN\s+A\s+|records\s*=\s*\[\s*[\"']|value\s*=\s*[\"'])"
    r"(10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[0-1])\.\d{1,3}\.\d{1,3})\b",
    re.IGNORECASE,
)

DNS_FILENAME_MARKERS = (
    "named.conf",
    "corefile",
    "unbound.conf",
    "dnsmasq",
    "resolv.conf",
    "route53",
    "cloudflare_record",
    "dns",
    "zone",
)

DNS_EXTENSIONS = {".zone", ".db", ".conf", ".tf", ".yaml", ".yml", ".json"}


def _is_dns_candidate_file(path: Path) -> bool:
    name_low = path.name.lower()
    if name_low == "corefile" or name_low.startswith("named.conf") or name_low.startswith("db."):
        return True
    if path.suffix.lower() in {".zone", ".db"}:
        return True
    if path.suffix.lower() in DNS_EXTENSIONS:
        if any(marker in name_low for marker in DNS_FILENAME_MARKERS):
            return True
    return False


def _sanitize_evidence(line: str) -> str:
    masked = SECRET_MASK_REGEX.sub(r"\1***REDACTED***\3", line.strip())
    return masked[:220]


def _compute_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 15:
        return "B"
    if score <= 35:
        return "C"
    if score <= 65:
        return "D"
    return "F"


class DNSDomainAuditor:
    """Offline static Red Team auditor for DNS infrastructure and domain records."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def discover_files(self, target_dir: str | Path) -> List[Path]:
        root = Path(target_dir)
        if not root.exists():
            return []
        if root.is_file():
            return [root]

        found: List[Path] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if not _is_dns_candidate_file(fpath):
                    continue
                try:
                    if fpath.stat().st_size <= self.max_file_bytes:
                        found.append(fpath)
                except OSError:
                    continue
        return found

    def audit_content(self, file_label: str, content: str) -> List[DNSFinding]:
        findings: List[DNSFinding] = []
        seen_fps: set[str] = set()
        lines = content.splitlines()
        is_private_zone = any(
            tok in file_label.lower()
            for tok in ("internal", "private", "corp", "lan", "intranet")
        ) or bool(re.search(r"\bvpc\s*\{|\bprivate_zone\s*=\s*true\b", content, re.IGNORECASE))

        def _add(rule_id: str, line_no: int, line_text: str) -> None:
            rule = RULES[rule_id]
            finding = DNSFinding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                cwe=rule.cwe,
                mitre_attack=rule.mitre_attack,
                category=rule.category,
                file_path=file_label,
                line_number=line_no,
                evidence=_sanitize_evidence(line_text),
                description=rule.description,
                remediation=rule.remediation,
            )
            if finding.fingerprint not in seen_fps:
                seen_fps.add(finding.fingerprint)
                findings.append(finding)

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", ";")):
                continue

            for rule_id, pattern in PATTERN_SPECS:
                if pattern.search(line):
                    _add(rule_id, idx, line)

            if TAKEOVER_REGEX.search(line):
                _add("DNS-003", idx, line)

            if not is_private_zone and PUBLIC_RFC1918_REGEX.search(line):
                _add("DNS-012", idx, line)

        # Multi-line BIND recursion yes without allow-recursion restriction
        if re.search(r"\brecursion\s+yes\s*;", content, re.IGNORECASE) and not re.search(
            r"\ballow-recursion\s*\{", content, re.IGNORECASE
        ):
            for idx, line in enumerate(lines, start=1):
                if re.search(r"\brecursion\s+yes\s*;", line, re.IGNORECASE):
                    _add("DNS-002", idx, line)
                    break

        return findings

    def audit_directory(self, target_dir: str | Path) -> DNSAuditReport:
        root = Path(target_dir)
        files = self.discover_files(root)
        all_findings: List[DNSFinding] = []
        seen_global: set[str] = set()

        for fpath in files:
            try:
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue
            rel = str(fpath.relative_to(root)) if root.is_dir() else fpath.name
            for finding in self.audit_content(rel, text):
                if finding.fingerprint not in seen_global:
                    seen_global.add(finding.fingerprint)
                    all_findings.append(finding)

        # Sort by severity weight descending, then file_path and line_number
        all_findings.sort(
            key=lambda f: (
                -SEVERITY_WEIGHTS.get(f.severity, 0),
                f.file_path,
                f.line_number,
            )
        )

        counts: Dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        raw_score = 0
        for f in all_findings:
            counts[f.severity] = counts.get(f.severity, 0) + 1
            raw_score += SEVERITY_WEIGHTS.get(f.severity, 0)

        risk_score = min(100, raw_score)
        return DNSAuditReport(
            target_dir=str(target_dir),
            scanned_files=len(files),
            findings=all_findings,
            risk_score=risk_score,
            grade=_compute_grade(risk_score),
            severity_counts=counts,
        )


def run_dns_domain_audit(target_dir: str | Path) -> Dict[str, Any]:
    """Convenience entry point returning a JSON-serializable RT-56 audit dictionary."""
    auditor = DNSDomainAuditor()
    return auditor.audit_directory(target_dir).to_dict()
