"""RT-58: Message Queue, Event Bus & Streaming Broker Security Auditor.

Deterministic static Red Team auditor for Apache Kafka, RabbitMQ, NATS,
ActiveMQ/Artemis, Redis broker configs, and Celery task queues. Detects
unauthenticated plaintext listeners, unsafe pickle/Java deserialization, default
or hardcoded broker credentials, disabled TLS verification, wildcard ACLs,
exposed management consoles, weak SASL_PLAINTEXT, auto-created topics, and
disabled audit logging.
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

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:password|default_pass|keystore\.password|truststore\.password)\s*[:=]\s*["\']?)([^\s"\';,}]{4,})(["\']?)'
    r'|((?:amqps?|rediss?|nats)://[^:\s/@]+:)([^@\s]+)(@)',
    re.IGNORECASE,
)


@dataclass
class MQRulespec:
    """Metadata for a single message-broker security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class MQFinding:
    """A single deduplicated message-queue security finding."""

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
class MQAuditReport:
    """Aggregated report for an RT-58 Message Queue & Streaming Broker Audit."""

    target_dir: str
    scanned_files: int
    findings: List[MQFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    severity_counts: Dict[str, int] = field(default_factory=dict)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "auditor": "RT-58 MessageQueueAuditor",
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
            "# RT-58 Message Queue, Event Bus & Streaming Broker Security Audit",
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
            lines.append("No message queue or event broker security issues detected.")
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
                            "name": "cyber-audit-agent/message-queue-auditor",
                            "version": "1.0.0",
                            "rules": list(rules_map.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, MQRulespec] = {
    "MQ-001": MQRulespec(
        rule_id="MQ-001",
        title="Unauthenticated or Open-Access Broker Listener / ACL Fallback",
        severity="CRITICAL",
        cwe="CWE-306",
        mitre_attack="T1190",
        category="Authentication & Access Control",
        description="Broker exposes an unauthenticated PLAINTEXT listener on 0.0.0.0, permits anonymous/guest remote access, or falls back to allow-everyone when ACLs are missing.",
        remediation="Enforce SASL_SSL or mTLS listeners, set allow.everyone.if.no.acl.found=false, and restrict RabbitMQ guest user to loopback only.",
    ),
    "MQ-002": MQRulespec(
        rule_id="MQ-002",
        title="Unsafe Deserialization Enabled in Task Queue or Broker",
        severity="CRITICAL",
        cwe="CWE-502",
        mitre_attack="T1059",
        category="Deserialization RCE",
        description="Queue consumer accepts Python pickle or unrestricted Java ObjectMessage deserialization, enabling remote code execution via poisoned messages.",
        remediation="Restrict Celery serializers strictly to JSON (CELERY_ACCEPT_CONTENT=['json']) and set trustAllPackages=false in ActiveMQ.",
    ),
    "MQ-003": MQRulespec(
        rule_id="MQ-003",
        title="Default or Hardcoded Broker Credentials in Configuration",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1078.001",
        category="Credential Hygiene",
        description="Default credentials (guest:guest, admin:admin) or hardcoded broker connection passwords are present in configuration or code.",
        remediation="Remove default accounts, rotate passwords, and inject broker credentials via secrets manager or chmod-600 environment variables.",
    ),
    "MQ-004": MQRulespec(
        rule_id="MQ-004",
        title="TLS Certificate or Hostname Verification Disabled on Broker",
        severity="CRITICAL",
        cwe="CWE-295",
        mitre_attack="T1557",
        category="TLS Verification",
        description="TLS peer verification or hostname identification is explicitly disabled, allowing man-in-the-middle interception of broker traffic.",
        remediation="Set ssl.endpoint.identification.algorithm=https, verify_peer=verify_peer, and ssl_cert_reqs=ssl.CERT_REQUIRED.",
    ),
    "MQ-005": MQRulespec(
        rule_id="MQ-005",
        title="Plaintext Inter-Broker or External Client Transport",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description="Broker replication or external client connection uses cleartext PLAINTEXT/AMQP without TLS encryption.",
        remediation="Switch inter-broker protocol to SSL/SASL_SSL and use amqps://, rediss://, or tls:// for non-localhost endpoints.",
    ),
    "MQ-006": MQRulespec(
        rule_id="MQ-006",
        title="Overly Broad Wildcard Queue / Topic / Subject ACLs",
        severity="HIGH",
        cwe="CWE-732",
        mitre_attack="T1078",
        category="Least Privilege",
        description="Wildcard permissions ('.*', '>', allow_all_topics) grant unrestricted publish/subscribe/configure access across all queues or subjects.",
        remediation="Scope ACLs to explicit topic/exchange prefixes per service identity following least-privilege principles.",
    ),
    "MQ-007": MQRulespec(
        rule_id="MQ-007",
        title="Broker Management Console Exposed on 0.0.0.0 or Plaintext HTTP",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1190",
        category="Management Surface",
        description="Broker management UI or monitoring port is bound to all interfaces (0.0.0.0) or plaintext HTTP, exposing administrative controls.",
        remediation="Bind management interfaces to 127.0.0.1 or a private admin VLAN and enforce HTTPS with MFA/SSO.",
    ),
    "MQ-008": MQRulespec(
        rule_id="MQ-008",
        title="Weak Cleartext SASL_PLAINTEXT Authentication",
        severity="HIGH",
        cwe="CWE-287",
        mitre_attack="T1552",
        category="Authentication Hardening",
        description="SASL_PLAINTEXT transmits authentication credentials without TLS transport encryption.",
        remediation="Upgrade security.protocol to SASL_SSL with SCRAM-SHA-512 or OAUTHBEARER/mTLS.",
    ),
    "MQ-009": MQRulespec(
        rule_id="MQ-009",
        title="Kafka Auto-Create Topics Enabled",
        severity="MEDIUM",
        cwe="CWE-284",
        mitre_attack="T1565",
        category="Topic Governance",
        description="auto.create.topics.enable=true allows any producer to create arbitrary shadow topics, risking resource exhaustion and data misrouting.",
        remediation="Set auto.create.topics.enable=false and provision topics declaratively via IaC.",
    ),
    "MQ-010": MQRulespec(
        rule_id="MQ-010",
        title="Unbounded Broker Payload or Pending Queue Limits",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T1499",
        category="Availability & DoS",
        description="Negative or zero sentinel values disable payload/connection limits, exposing the broker to memory exhaustion DoS.",
        remediation="Configure explicit bounded max_payload, max_connections, and queue max-length/TTL limits.",
    ),
    "MQ-011": MQRulespec(
        rule_id="MQ-011",
        title="ZooKeeper or Broker Cluster Control-Plane TLS Disabled",
        severity="MEDIUM",
        cwe="CWE-311",
        mitre_attack="T1530",
        category="Cluster Security",
        description="ZooKeeper client TLS is disabled or keystore passwords are stored in plaintext in broker configuration.",
        remediation="Enable zookeeper.ssl.client.enable=true (or migrate to KRaft with mTLS) and externalize keystore secrets.",
    ),
    "MQ-012": MQRulespec(
        rule_id="MQ-012",
        title="Broker Audit Logging Disabled",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre_attack="T1562",
        category="Observability & Forensics",
        description="Broker audit logging is explicitly disabled, creating blind spots for unauthorized topic reads, privilege changes, and replay attacks.",
        remediation="Enable broker audit logging and ship events to a tamper-evident SIEM.",
    ),
}

PATTERN_SPECS: Sequence[Tuple[str, re.Pattern[str]]] = (
    (
        "MQ-001",
        re.compile(
            r"(?:listeners\s*=\s*[^\n]*PLAINTEXT://(?:0\.0\.0\.0)?:\d+"
            r"|allow\.everyone\.if\.no\.acl\.found\s*=\s*true\b"
            r"|loopback_users(?:\.guest)?\s*=\s*none\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-002",
        re.compile(
            r"(?:(?:CELERY_ACCEPT_CONTENT|accept_content|task_serializer|CELERY_TASK_SERIALIZER|serializer)\s*[:=]\s*[^\n]*\bpickle\b"
            r"|trustAllPackages\s*[:=]\s*(?:true|True)\b"
            r"|SERIALIZABLE_PACKAGES\s*=\s*[\"']?\*[\"']?)",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-003",
        re.compile(
            r"(?:(?:amqp|redis|nats)://guest:guest@"
            r"|(?:default_pass|admin_password)\s*[:=]\s*[\"']?(?:guest|admin|password|123456)[\"']?\b"
            r"|sasl\.jaas\.config\s*=[^\n]*password\s*=\s*[\"'](?!\$\{)[^\"']{4,}[\"'])",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-004",
        re.compile(
            r"(?:ssl\.endpoint\.identification\.algorithm\s*=\s*(?:[\"'][\"']|\s*$)"
            r"|verify_peer\s*[:=]\s*verify_none\b"
            r"|ssl_cert_reqs\s*[:=]\s*(?:ssl\.)?CERT_NONE\b"
            r"|tls_verify\s*[:=]\s*(?:false|False)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-005",
        re.compile(
            r"(?:security\.inter\.broker\.protocol\s*=\s*PLAINTEXT\b"
            r"|security\.protocol\s*=\s*PLAINTEXT\b"
            r"|amqp://(?!localhost\b|127\.0\.0\.1\b)[^\s\"']+)",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-006",
        re.compile(
            r"(?:[\"'](?:configure|write|read)[\"']\s*:\s*[\"']\.\*[\"']"
            r"|(?:publish|subscribe)\s*[:=]\s*[\"']>[\"']"
            r"|allow_all_topics\s*[:=]\s*(?:true|True)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-007",
        re.compile(
            r"(?:management\.tcp\.ip\s*=\s*0\.0\.0\.0\b"
            r"|http\s*:\s*[\"']?0\.0\.0\.0:8222[\"']?"
            r"|management\.listener\.ssl\s*=\s*false\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-008",
        re.compile(
            r"(?:security\.(?:inter\.broker\.)?protocol\s*=\s*SASL_PLAINTEXT\b"
            r"|listeners\s*=\s*[^\n]*SASL_PLAINTEXT://)",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-009",
        re.compile(
            r"auto\.create\.topics\.enable\s*=\s*true\b",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-010",
        re.compile(
            r"(?:(?:max_payload|max_pending|max_connections)\s*[:=]\s*(?:-1|0)\b)",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-011",
        re.compile(
            r"(?:zookeeper\.ssl\.client\.enable\s*=\s*false\b"
            r"|ssl\.keystore\.password\s*=\s*(?!\$\{)[^\s#]{4,})",
            re.IGNORECASE,
        ),
    ),
    (
        "MQ-012",
        re.compile(
            r"(?:(?:audit\.log\.enabled|enable_audit_log)\s*[:=]\s*(?:false|False)\b)",
            re.IGNORECASE,
        ),
    ),
)

MQ_FILENAME_MARKERS = (
    "kafka",
    "server.properties",
    "rabbit",
    "amqp",
    "nats",
    "activemq",
    "broker",
    "celery",
    "queue",
    "pubsub",
    "definitions",
)

MQ_EXTENSIONS = {".properties", ".conf", ".json", ".yml", ".yaml", ".xml", ".py", ".ts", ".js", ".env"}


def _is_mq_candidate_file(path: Path) -> bool:
    if path.suffix.lower() not in MQ_EXTENSIONS:
        return False
    name_low = path.name.lower()
    return any(marker in name_low for marker in MQ_FILENAME_MARKERS)


def _sanitize_evidence(line: str) -> str:
    def _repl(match: re.Match[str]) -> str:
        if match.group(1) is not None:
            return f"{match.group(1)}***REDACTED***{match.group(3)}"
        return f"{match.group(4)}***REDACTED***{match.group(6)}"

    return SECRET_REDACT_REGEX.sub(_repl, line.strip())[:220]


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


class MessageQueueAuditor:
    """Offline static Red Team auditor for Kafka, RabbitMQ, NATS, ActiveMQ, and Celery."""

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
                if not _is_mq_candidate_file(fpath):
                    continue
                try:
                    if fpath.stat().st_size <= self.max_file_bytes:
                        found.append(fpath)
                except OSError:
                    continue
        return found

    def audit_content(self, file_label: str, content: str) -> List[MQFinding]:
        findings: List[MQFinding] = []
        seen_fps: set[str] = set()
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//")):
                continue

            for rule_id, pattern in PATTERN_SPECS:
                if pattern.search(line):
                    rule = RULES[rule_id]
                    finding = MQFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre_attack=rule.mitre_attack,
                        category=rule.category,
                        file_path=file_label,
                        line_number=idx,
                        evidence=_sanitize_evidence(line),
                        description=rule.description,
                        remediation=rule.remediation,
                    )
                    if finding.fingerprint not in seen_fps:
                        seen_fps.add(finding.fingerprint)
                        findings.append(finding)

        return findings

    def audit_directory(self, target_dir: str | Path) -> MQAuditReport:
        root = Path(target_dir)
        files = self.discover_files(root)
        all_findings: List[MQFinding] = []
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
        return MQAuditReport(
            target_dir=str(target_dir),
            scanned_files=len(files),
            findings=all_findings,
            risk_score=risk_score,
            grade=_compute_grade(risk_score),
            severity_counts=counts,
        )


def run_message_queue_audit(target_dir: str | Path) -> Dict[str, Any]:
    """Convenience entry point returning a JSON-serializable RT-58 audit dictionary."""
    return MessageQueueAuditor().audit_directory(target_dir).to_dict()
