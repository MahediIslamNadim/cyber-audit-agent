"""RT-32: DNS, Email Auth (SPF/DKIM/DMARC) & Subdomain Takeover Posture Auditor.

Offline, Docker-free external attack-surface auditor for DNS zone snapshots,
JSON domain inventories, and BIND/named configuration files. Evaluates SPF
(RFC 7208 lookup limits & qualifiers), DMARC enforcement, DKIM hygiene,
dangling CNAME subdomain takeover fingerprints, unrestricted AXFR zone
transfers, and missing CAA records.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from pathlib import Path
import re
from typing import Dict, List, Sequence, Tuple

MAX_FILE_BYTES = 512 * 1024
RFC7208_MAX_SPF_LOOKUPS = 10

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 22,
    "HIGH": 14,
    "MEDIUM": 7,
    "LOW": 2,
}

# Known cloud/SaaS suffixes susceptible to dangling CNAME subdomain takeover
TAKEOVER_CNAME_SUFFIXES: Tuple[str, ...] = (
    ".github.io",
    ".herokuapp.com",
    ".herokudns.com",
    ".s3.amazonaws.com",
    ".s3-website-us-east-1.amazonaws.com",
    ".azurewebsites.net",
    ".cloudapp.net",
    ".trafficmanager.net",
    ".cloudfront.net",
    ".fastly.net",
    ".pantheonsite.io",
    ".netlify.app",
    ".vercel.app",
    ".ghost.io",
    ".myshopify.com",
)

_SPF_LOOKUP_MECHANISM_RE = re.compile(
    r"\b(?:include:|a(?::|/|\b)|mx(?::|/|\b)|ptr(?::|\b)|exists:|redirect=)",
    re.IGNORECASE,
)
_DMARC_TAG_RE = re.compile(r"\b([a-zA-Z]+)\s*=\s*([^;\s]+)")
_AXFR_UNRESTRICTED_RE = re.compile(
    r"allow-transfer\s*\{[^}]*(?:\bany\b|0\.0\.0\.0/0)[^}]*\}",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class DnsEmailFinding:
    """Single DNS, email-authentication, or subdomain-takeover finding."""

    rule_id: str
    severity: str
    cwe: str
    mitre_technique: str
    domain: str
    title: str
    description: str
    evidence: str
    remediation: str

    def to_dict(self) -> Dict[str, object]:
        return asdict(self)


@dataclass(frozen=True)
class CnameRecord:
    """Represents a subdomain CNAME entry and optional dangling/NXDOMAIN status."""

    host: str
    target: str
    dangling: bool = False


@dataclass(frozen=True)
class DomainDnsSnapshot:
    """Offline DNS/email-auth posture snapshot for a single domain."""

    domain: str
    txt_records: Sequence[str] = ()
    dmarc_records: Sequence[str] = ()
    dkim_records: Sequence[str] = ()
    caa_records: Sequence[str] = ()
    cnames: Sequence[CnameRecord] = ()
    named_conf: str = ""


@dataclass
class DnsEmailAuditReport:
    """Aggregated DNS, email-auth & subdomain-takeover posture report."""

    target: str
    domains_audited: int = 0
    findings: List[DnsEmailFinding] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def posture_score(self) -> int:
        penalty = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def risk_grade(self) -> str:
        score = self.posture_score
        if score >= 90:
            return "A"
        if score >= 75:
            return "B"
        if score >= 60:
            return "C"
        if score >= 40:
            return "D"
        return "F"

    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {
            "target": self.target,
            "domains_audited": self.domains_audited,
            "posture_score": self.posture_score,
            "risk_grade": self.risk_grade,
            "severity_counts": self.severity_counts(),
            "findings": [f.to_dict() for f in self.findings],
            "errors": list(self.errors),
        }

    def to_markdown(self) -> str:
        counts = self.severity_counts()
        lines = [
            f"# DNS, Email Auth & Subdomain Takeover Audit Report ({self.target})",
            f"- **Posture Score:** {self.posture_score}/100 (Grade **{self.risk_grade}**)",
            f"- **Domains Audited:** {self.domains_audited}",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(CRITICAL: {counts['CRITICAL']}, HIGH: {counts['HIGH']}, "
                f"MEDIUM: {counts['MEDIUM']}, LOW: {counts['LOW']})"
            ),
        ]
        if self.findings:
            lines.append("")
            lines.append("## Findings")
            for f in self.findings:
                lines.append(
                    f"- **[{f.severity}] {f.rule_id}** `{f.domain}` "
                    f"({f.cwe} / {f.mitre_technique}) — {f.title}: {f.remediation}"
                )
        return "\n".join(lines)


def _audit_spf(domain: str, txt_records: Sequence[str]) -> List[DnsEmailFinding]:
    findings: List[DnsEmailFinding] = []
    spf_records = [
        r.strip() for r in txt_records if r.strip().lower().startswith("v=spf1")
    ]

    if not spf_records:
        findings.append(
            DnsEmailFinding(
                rule_id="DNS-001",
                severity="HIGH",
                cwe="CWE-290",
                mitre_technique="T1586.002",
                domain=domain,
                title="Missing SPF record (v=spf1)",
                description="Without an SPF record, receivers cannot verify authorized mail senders for this domain.",
                evidence="No TXT record starting with 'v=spf1'",
                remediation="Publish a single TXT record starting with 'v=spf1' ending in '-all' (hardfail).",
            )
        )
        return findings

    if len(spf_records) > 1:
        findings.append(
            DnsEmailFinding(
                rule_id="DNS-001",
                severity="HIGH",
                cwe="CWE-290",
                mitre_technique="T1586.002",
                domain=domain,
                title=f"Multiple SPF records detected ({len(spf_records)})",
                description="RFC 7208 mandates at most one v=spf1 record; multiple records cause PermError.",
                evidence="; ".join(spf_records)[:180],
                remediation="Merge all authorized senders into a single valid v=spf1 TXT record.",
            )
        )

    for spf in spf_records:
        lower = spf.lower()
        if "+all" in lower or "?all" in lower:
            findings.append(
                DnsEmailFinding(
                    rule_id="DNS-001",
                    severity="CRITICAL",
                    cwe="CWE-290",
                    mitre_technique="T1586.002",
                    domain=domain,
                    title="Permissive SPF qualifier (+all or ?all) allows global spoofing",
                    description="Using '+all' or '?all' authorizes or stays neutral on arbitrary third-party senders.",
                    evidence=spf[:180],
                    remediation="Replace '+all'/'?all' with '-all' (or '~all' paired with DMARC p=reject).",
                )
            )
        lookups = len(_SPF_LOOKUP_MECHANISM_RE.findall(spf))
        if lookups > RFC7208_MAX_SPF_LOOKUPS:
            findings.append(
                DnsEmailFinding(
                    rule_id="DNS-001",
                    severity="HIGH",
                    cwe="CWE-290",
                    mitre_technique="T1586.002",
                    domain=domain,
                    title=f"SPF DNS lookup count exceeds RFC 7208 limit ({lookups} > 10)",
                    description="Exceeding 10 DNS-querying mechanisms triggers SPF PermError and breaks validation.",
                    evidence=spf[:180],
                    remediation="Flatten unused includes/mechanisms so total DNS lookups stay <= 10.",
                )
            )

    return findings


def _audit_dmarc(domain: str, dmarc_records: Sequence[str]) -> List[DnsEmailFinding]:
    findings: List[DnsEmailFinding] = []
    valid = [
        r.strip() for r in dmarc_records if r.strip().lower().startswith("v=dmarc1")
    ]
    if not valid:
        findings.append(
            DnsEmailFinding(
                rule_id="DNS-002",
                severity="HIGH",
                cwe="CWE-290",
                mitre_technique="T1566",
                domain=domain,
                title="Missing DMARC record (_dmarc)",
                description="Without DMARC, spoofed emails failing SPF/DKIM alignment are not rejected or reported.",
                evidence="No v=DMARC1 record found",
                remediation="Publish '_dmarc.<domain>' with 'v=DMARC1; p=reject; rua=mailto:dmarc@<domain>; adkim=s; aspf=s'.",
            )
        )
        return findings

    for rec in valid:
        tags = {k.lower(): v.lower() for k, v in _DMARC_TAG_RE.findall(rec)}
        policy = tags.get("p", "")
        if policy in {"", "none"}:
            findings.append(
                DnsEmailFinding(
                    rule_id="DNS-002",
                    severity="HIGH",
                    cwe="CWE-290",
                    mitre_technique="T1566",
                    domain=domain,
                    title="DMARC policy is not enforced (p=none)",
                    description="A 'p=none' DMARC policy only monitors and does not block spoofed phishing mail.",
                    evidence=rec[:180],
                    remediation="Transition DMARC policy to 'p=quarantine' and then 'p=reject'.",
                )
            )
        if "rua" not in tags:
            findings.append(
                DnsEmailFinding(
                    rule_id="DNS-002",
                    severity="MEDIUM",
                    cwe="CWE-778",
                    mitre_technique="T1566",
                    domain=domain,
                    title="DMARC record missing aggregate reporting URI (rua=)",
                    description="Without 'rua=', domain owners have no visibility into spoofing or auth failures.",
                    evidence=rec[:180],
                    remediation="Add 'rua=mailto:dmarc-reports@<domain>' to the DMARC TXT record.",
                )
            )
        pct_raw = tags.get("pct")
        if pct_raw and pct_raw.isdigit() and int(pct_raw) < 100:
            findings.append(
                DnsEmailFinding(
                    rule_id="DNS-002",
                    severity="MEDIUM",
                    cwe="CWE-290",
                    mitre_technique="T1566",
                    domain=domain,
                    title=f"Partial DMARC enforcement (pct={pct_raw} < 100)",
                    description="Applying DMARC to less than 100% of messages allows spoofed emails to slip through.",
                    evidence=rec[:180],
                    remediation="Increase 'pct=100' once legitimate senders pass SPF/DKIM alignment.",
                )
            )

    return findings


def _audit_dkim(domain: str, dkim_records: Sequence[str]) -> List[DnsEmailFinding]:
    findings: List[DnsEmailFinding] = []
    for rec in dkim_records:
        stripped = rec.strip()
        lower = stripped.lower()
        if re.search(r"\bt\s*=\s*y\b", lower):
            findings.append(
                DnsEmailFinding(
                    rule_id="DNS-003",
                    severity="MEDIUM",
                    cwe="CWE-347",
                    mitre_technique="T1566",
                    domain=domain,
                    title="DKIM record left in testing mode (t=y)",
                    description="Testing mode tells receivers to treat DKIM verification failures as non-fatal.",
                    evidence=stripped[:180],
                    remediation="Remove 't=y' from production DKIM TXT records.",
                )
            )
        if re.search(r"\bh\s*=\s*sha1\b", lower):
            findings.append(
                DnsEmailFinding(
                    rule_id="DNS-003",
                    severity="MEDIUM",
                    cwe="CWE-328",
                    mitre_technique="T1566",
                    domain=domain,
                    title="DKIM record allows deprecated SHA-1 hash algorithm",
                    description="SHA-1 is cryptographically weak and deprecated for DKIM signatures (RFC 8301).",
                    evidence=stripped[:180],
                    remediation="Use 'h=sha256' with >= 2048-bit RSA or Ed25519 DKIM keys.",
                )
            )
    return findings


def audit_domain_snapshot(snapshot: DomainDnsSnapshot) -> List[DnsEmailFinding]:
    """Audit a single DomainDnsSnapshot for SPF, DMARC, DKIM, CNAME takeover, AXFR & CAA."""
    domain = snapshot.domain.strip().lower().rstrip(".")
    findings: List[DnsEmailFinding] = []

    findings.extend(_audit_spf(domain, snapshot.txt_records))
    findings.extend(_audit_dmarc(domain, snapshot.dmarc_records))
    findings.extend(_audit_dkim(domain, snapshot.dkim_records))

    # DNS-004: Dangling CNAME subdomain takeover
    for cname in snapshot.cnames:
        target_clean = cname.target.strip().lower().rstrip(".")
        matches_provider = any(
            target_clean.endswith(suffix) for suffix in TAKEOVER_CNAME_SUFFIXES
        )
        if cname.dangling and matches_provider:
            findings.append(
                DnsEmailFinding(
                    rule_id="DNS-004",
                    severity="CRITICAL",
                    cwe="CWE-350",
                    mitre_technique="T1584.001",
                    domain=cname.host,
                    title="Dangling CNAME points to takeover-prone cloud/SaaS provider",
                    description=(
                        f"Subdomain '{cname.host}' CNAMEs to unclaimed resource '{target_clean}', "
                        "allowing attackers to claim the resource and host malicious content/cookies."
                    ),
                    evidence=f"{cname.host} CNAME {target_clean} (dangling=True)",
                    remediation="Remove the stale DNS CNAME record immediately or reclaim the backing cloud resource.",
                )
            )

    # DNS-005: Unrestricted BIND/named zone transfer (AXFR)
    if snapshot.named_conf and _AXFR_UNRESTRICTED_RE.search(snapshot.named_conf):
        findings.append(
            DnsEmailFinding(
                rule_id="DNS-005",
                severity="CRITICAL",
                cwe="CWE-200",
                mitre_technique="T1590.002",
                domain=domain,
                title="Unrestricted DNS Zone Transfer (AXFR allow-transfer any)",
                description="Allowing arbitrary AXFR transfers leaks the full internal/external DNS zone inventory.",
                evidence="allow-transfer permits 'any' or '0.0.0.0/0'",
                remediation="Restrict allow-transfer to authorized secondary nameserver IPs with TSIG keys.",
            )
        )

    # DNS-006: Missing CAA record
    if not snapshot.caa_records:
        findings.append(
            DnsEmailFinding(
                rule_id="DNS-006",
                severity="MEDIUM",
                cwe="CWE-295",
                mitre_technique="T1588.004",
                domain=domain,
                title="Missing DNS CAA (Certification Authority Authorization) record",
                description="Without a CAA record, any public CA is permitted to issue TLS certificates for this domain.",
                evidence="No CAA records published",
                remediation="Publish CAA records restricting issuance to your chosen CA (e.g., 0 issue \"letsencrypt.org\").",
            )
        )

    return findings


def audit_dns_inventory_file(
    file_path: str | Path,
    max_file_bytes: int = MAX_FILE_BYTES,
) -> DnsEmailAuditReport:
    """Audit a JSON DNS inventory file containing one or more domain snapshots."""
    path = Path(file_path)
    report = DnsEmailAuditReport(target=str(path))

    if not path.exists():
        report.errors.append(f"Inventory file does not exist: {path}")
        return report

    try:
        size = path.stat().st_size
    except OSError as exc:
        report.errors.append(f"Failed to stat {path}: {exc}")
        return report

    if size > max_file_bytes:
        report.errors.append(
            f"Skipped oversized inventory file ({size} bytes > {max_file_bytes}): {path}"
        )
        return report

    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        report.errors.append(f"Failed to parse JSON inventory {path}: {exc}")
        return report

    entries = raw if isinstance(raw, list) else raw.get("domains", [])
    if not isinstance(entries, list):
        report.errors.append("Inventory JSON must be a list or an object with a 'domains' list.")
        return report

    for entry in entries:
        if not isinstance(entry, dict) or not entry.get("domain"):
            report.errors.append("Skipped malformed domain entry missing 'domain' field.")
            continue
        cnames = [
            CnameRecord(
                host=str(c.get("host", "")),
                target=str(c.get("target", "")),
                dangling=bool(c.get("dangling", False)),
            )
            for c in entry.get("cnames", [])
            if isinstance(c, dict)
        ]
        snap = DomainDnsSnapshot(
            domain=str(entry["domain"]),
            txt_records=tuple(entry.get("txt_records", ())),
            dmarc_records=tuple(entry.get("dmarc_records", ())),
            dkim_records=tuple(entry.get("dkim_records", ())),
            caa_records=tuple(entry.get("caa_records", ())),
            cnames=tuple(cnames),
            named_conf=str(entry.get("named_conf", "")),
        )
        report.domains_audited += 1
        report.findings.extend(audit_domain_snapshot(snap))

    return report
