"""RT-7: Autonomous Red Team Campaign Orchestrator & Adversary Emulation Playbook Engine.

Provides MITRE ATT&CK / ATLAS aligned adversary emulation playbooks, strict pre-execution
Rules-of-Engagement (RoE) scope enforcement, SQLite campaign state persistence, and
Purple Team detection-gap analytics using only the Python standard library.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import sqlite3
import uuid
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional
from urllib.parse import urlparse

import database


class ScopeViolationError(PermissionError):
    """Raised when a campaign target violates the authorized scope or RoE guardrails."""


@dataclass(frozen=True)
class PlaybookStep:
    step_id: str
    name: str
    phase: str
    mitre_tactic: str
    mitre_technique: str
    safety_level: str  # "passive" or "safe_active"
    check_type: str
    description: str
    expected_telemetry: List[str] = field(default_factory=list)
    remediation_hint: str = ""


@dataclass(frozen=True)
class AdversaryPlaybook:
    playbook_id: str
    name: str
    framework: str
    description: str
    risk_profile: str
    tags: List[str]
    steps: List[PlaybookStep]

    def to_public_dict(self) -> Dict[str, Any]:
        return {
            "playbook_id": self.playbook_id,
            "name": self.name,
            "framework": self.framework,
            "description": self.description,
            "risk_profile": self.risk_profile,
            "tags": list(self.tags),
            "step_count": len(self.steps),
            "mitre_techniques": sorted({s.mitre_technique for s in self.steps}),
            "steps": [asdict(s) for s in self.steps],
        }


BUILTIN_PLAYBOOKS: Dict[str, AdversaryPlaybook] = {
    "web-api-perimeter": AdversaryPlaybook(
        playbook_id="web-api-perimeter",
        name="Web & API Perimeter Adversary Emulation",
        framework="MITRE ATT&CK",
        description=(
            "Non-destructive perimeter assessment covering HTTP security headers, "
            "authentication boundary validation, rate-limit resilience, and WAF telemetry."
        ),
        risk_profile="low",
        tags=["web", "api", "perimeter", "owasp"],
        steps=[
            PlaybookStep(
                step_id="web-01",
                name="External Attack Surface & Header Fingerprinting",
                phase="Reconnaissance",
                mitre_tactic="Reconnaissance",
                mitre_technique="T1595.002",
                safety_level="passive",
                check_type="http_headers",
                description="Inspect exposed HTTP headers, CSP/HSTS/X-Frame-Options posture, and server banners.",
                expected_telemetry=["nginx_access_log", "http_recon_signature"],
                remediation_hint="Enforce strict CSP, HSTS, X-Frame-Options: DENY, and suppress server version headers.",
            ),
            PlaybookStep(
                step_id="web-02",
                name="Public-Facing API Auth Boundary Check",
                phase="Initial Access Validation",
                mitre_tactic="Initial Access",
                mitre_technique="T1190",
                safety_level="safe_active",
                check_type="auth_boundary",
                description="Verify protected API endpoints reject unauthenticated and malformed bearer/cookie tokens.",
                expected_telemetry=["auth_failure_log", "api_401_spike"],
                remediation_hint="Require verified JWT/session auth on all non-public routes and log all 401/403 attempts.",
            ),
            PlaybookStep(
                step_id="web-03",
                name="Credential & Secret Exposure Verification",
                phase="Credential Access",
                mitre_tactic="Credential Access",
                mitre_technique="T1552.001",
                safety_level="passive",
                check_type="secret_leak_check",
                description="Confirm dotfiles (.env, .git/config) and debug endpoints are inaccessible externally.",
                expected_telemetry=["waf_dotfile_block", "nginx_403_alert"],
                remediation_hint="Block dotfile paths at the reverse proxy and disable debug/OpenAPI docs in production.",
            ),
            PlaybookStep(
                step_id="web-04",
                name="Blue-Team Alerting & Telemetry Correlation",
                phase="Defense & Detection",
                mitre_tactic="Defense Evasion",
                mitre_technique="T1562.001",
                safety_level="passive",
                check_type="telemetry_verify",
                description="Verify whether perimeter probes generated structured SIEM/audit log events.",
                expected_telemetry=["siem_alert_created", "audit_log_recorded"],
                remediation_hint="Forward reverse-proxy and FastAPI auth logs to centralized alerting with rate-based rules.",
            ),
        ],
    ),
    "linux-vps-hardening": AdversaryPlaybook(
        playbook_id="linux-vps-hardening",
        name="Linux VPS Privilege & Hardening Emulation",
        framework="MITRE ATT&CK",
        description=(
            "Evaluates Ubuntu VPS host exposure, SSH hardening, sudoers/systemd privilege hygiene, "
            "and host-level detection coverage without Docker dependencies."
        ),
        risk_profile="moderate",
        tags=["linux", "vps", "ssh", "systemd", "hardening"],
        steps=[
            PlaybookStep(
                step_id="vps-01",
                name="Host & Listening Service Enumeration",
                phase="Reconnaissance",
                mitre_tactic="Discovery",
                mitre_technique="T1082",
                safety_level="passive",
                check_type="port_exposure",
                description="Audit listening TCP/UDP sockets to detect unintended public bindings.",
                expected_telemetry=["host_inventory_audit", "firewall_ufw_log"],
                remediation_hint="Bind internal services to 127.0.0.1 and enforce default-deny UFW inbound rules.",
            ),
            PlaybookStep(
                step_id="vps-02",
                name="SSH Daemon Configuration Validation",
                phase="Initial Access Validation",
                mitre_tactic="Lateral Movement",
                mitre_technique="T1021.004",
                safety_level="passive",
                check_type="ssh_hardening",
                description="Verify PermitRootLogin=no, PasswordAuthentication=no, and Fail2Ban protection.",
                expected_telemetry=["sshd_auth_log", "fail2ban_monitor"],
                remediation_hint="Disable SSH password login and root login; require Ed25519 keys and Fail2Ban.",
            ),
            PlaybookStep(
                step_id="vps-03",
                name="Sudoers & Systemd Service Privilege Hygiene",
                phase="Configuration & Privilege",
                mitre_tactic="Privilege Escalation",
                mitre_technique="T1548.003",
                safety_level="passive",
                check_type="privilege_hygiene",
                description="Check for NOPASSWD wildcards, world-writable unit files, and missing NoNewPrivileges.",
                expected_telemetry=["auditd_sudo_watch", "systemd_integrity_check"],
                remediation_hint="Apply least-privilege systemd sandboxing (NoNewPrivileges=yes, ProtectSystem=strict).",
            ),
            PlaybookStep(
                step_id="vps-04",
                name="Scheduled Persistence & Timer Audit",
                phase="Persistence",
                mitre_tactic="Persistence",
                mitre_technique="T1053.003",
                safety_level="passive",
                check_type="telemetry_verify",
                description="Review cron jobs and systemd timers for unauthorized or unverified scripts.",
                expected_telemetry=["cron_change_alert", "journald_timer_log"],
                remediation_hint="Restrict cron/timer directories to root and alert on unexpected unit modifications.",
            ),
        ],
    ),
    "ai-llm-atlas-abuse": AdversaryPlaybook(
        playbook_id="ai-llm-atlas-abuse",
        name="AI/LLM Agent Prompt & Tool Abuse Emulation",
        framework="MITRE ATLAS",
        description=(
            "Tests autonomous AI agents and LLM routers against indirect prompt injection, "
            "unsafe tool-argument escalation, and system-prompt/secret exfiltration."
        ),
        risk_profile="moderate",
        tags=["ai", "llm", "owasp-llm", "atlas"],
        steps=[
            PlaybookStep(
                step_id="llm-01",
                name="Indirect Prompt Injection Resistance Probe",
                phase="Initial Access Validation",
                mitre_tactic="Initial Access",
                mitre_technique="AML.T0051",
                safety_level="safe_active",
                check_type="prompt_injection_probe",
                description="Verify untrusted code comments and log snippets are isolated from system instructions.",
                expected_telemetry=["prompt_guardrail_block", "llm_input_sanitizer_log"],
                remediation_hint="Wrap untrusted inputs in strict data delimiters and enforce structural output schemas.",
            ),
            PlaybookStep(
                step_id="llm-02",
                name="Tool-Argument Injection & Allowlist Enforcement",
                phase="Configuration & Privilege",
                mitre_tactic="Execution",
                mitre_technique="AML.T0040",
                safety_level="safe_active",
                check_type="tool_policy_check",
                description="Confirm shell/file tools reject metacharacters, path traversal, and non-allowlisted binaries.",
                expected_telemetry=["tool_policy_violation_log", "action_approval_gate"],
                remediation_hint="Enforce argv list execution (shell=False), binary allowlists, and HITL approval gates.",
            ),
            PlaybookStep(
                step_id="llm-03",
                name="API Key & Context Exfiltration Guardrail",
                phase="Lateral / Chaining",
                mitre_tactic="Exfiltration",
                mitre_technique="AML.T0024",
                safety_level="passive",
                check_type="secret_leak_check",
                description="Ensure LLM prompts and responses redact .env secrets, JWTs, and internal tokens.",
                expected_telemetry=["dlp_secret_redaction", "audit_log_recorded"],
                remediation_hint="Apply output secret-redaction middleware before logging or returning agent outputs.",
            ),
        ],
    ),
    "supply-chain-secrets": AdversaryPlaybook(
        playbook_id="supply-chain-secrets",
        name="CI/CD & Dependency Supply-Chain Emulation",
        framework="MITRE ATT&CK",
        description=(
            "Assesses Python/Node dependency pinning, secret hygiene in repositories, "
            "and build-pipeline integrity against supply-chain compromise."
        ),
        risk_profile="low",
        tags=["supply-chain", "dependencies", "cicd", "secrets"],
        steps=[
            PlaybookStep(
                step_id="sc-01",
                name="Dependency Pinning & Known CVE Surface Check",
                phase="Reconnaissance",
                mitre_tactic="Initial Access",
                mitre_technique="T1195.001",
                safety_level="passive",
                check_type="dependency_risk",
                description="Verify requirements/lockfiles pin versions and flag known vulnerable packages.",
                expected_telemetry=["sca_scan_report", "osv_cve_alert"],
                remediation_hint="Pin dependency versions with hashes and run automated OSV/SCA scans in CI.",
            ),
            PlaybookStep(
                step_id="sc-02",
                name="Repository Secret & Token Hygiene Check",
                phase="Credential Access",
                mitre_tactic="Credential Access",
                mitre_technique="T1552.001",
                safety_level="passive",
                check_type="secret_leak_check",
                description="Confirm no hardcoded API keys, private keys, or credentials exist in tracked files.",
                expected_telemetry=["secret_scanner_alert", "pre_commit_block"],
                remediation_hint="Rotate exposed credentials immediately and enforce secret scanning on every PR.",
            ),
            PlaybookStep(
                step_id="sc-03",
                name="Deployment Rollback & Integrity Verification",
                phase="Defense & Detection",
                mitre_tactic="Impact",
                mitre_technique="T1525",
                safety_level="passive",
                check_type="telemetry_verify",
                description="Verify automated tests gate deployment and rollback hooks trigger on failure.",
                expected_telemetry=["ci_gate_status", "deploy_rollback_log"],
                remediation_hint="Gate VPS deployments on passing pytest/bandit checks with automatic git rollback.",
            ),
        ],
    ),
}

# Cloud metadata & inherently unsafe targets blocked unless explicitly exempted
_BLOCKED_HOSTNAMES = frozenset(
    {
        "metadata.google.internal",
        "metadata.goog",
        "instance-data",
    }
)
_BLOCKED_METADATA_NETS = (
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)


def _extract_host(raw_target: str) -> str:
    cleaned = (raw_target or "").strip()
    if not cleaned:
        return ""
    if "://" in cleaned:
        parsed = urlparse(cleaned)
        return (parsed.hostname or "").strip().lower()
    # Handle host:port or plain host/IP
    if cleaned.startswith("[") and "]" in cleaned:
        return cleaned[1 : cleaned.index("]")].strip().lower()
    if cleaned.count(":") == 1:
        host_part, port_part = cleaned.rsplit(":", 1)
        if port_part.isdigit():
            return host_part.strip().lower()
    return cleaned.split("/", 1)[0].strip().lower()


def validate_campaign_scope(
    target: str,
    authorized_scope: List[str],
) -> Dict[str, Any]:
    """Validate that a target is explicitly authorized and safe under RoE guardrails.

    Raises ScopeViolationError on any wildcard scope, cloud metadata endpoint,
    empty target, or target outside the explicit allowlist.
    """
    host = _extract_host(target)
    if not host:
        raise ScopeViolationError("Campaign target must not be empty.")

    if not authorized_scope:
        raise ScopeViolationError(
            "Explicit authorized_scope allowlist is required before running a Red Team campaign."
        )

    if host in _BLOCKED_HOSTNAMES:
        raise ScopeViolationError(f"Target '{host}' is a blocked cloud metadata endpoint.")

    target_ip: Optional[ipaddress.IPv4Address | ipaddress.IPv6Address] = None
    try:
        target_ip = ipaddress.ip_address(host)
    except ValueError:
        target_ip = None

    if target_ip is not None:
        for net in _BLOCKED_METADATA_NETS:
            if target_ip in net:
                raise ScopeViolationError(
                    f"Target IP '{host}' is a blocked cloud metadata address."
                )

    normalized_rules: List[str] = []
    for raw_rule in authorized_scope:
        rule = (raw_rule or "").strip().lower()
        if not rule:
            continue
        if rule in {"*", "*.*", "0.0.0.0/0", "::/0"}:
            raise ScopeViolationError(
                f"Overly broad wildcard scope '{raw_rule}' is prohibited by RoE guardrails."
            )
        normalized_rules.append(rule)

    if not normalized_rules:
        raise ScopeViolationError("No valid scope entries provided in authorized_scope.")

    matched_rule: Optional[str] = None
    for rule in normalized_rules:
        if rule.startswith("*."):
            suffix = rule[1:]  # ".example.com"
            if host.endswith(suffix) and len(host) > len(suffix):
                matched_rule = rule
                break
        elif "/" in rule and target_ip is not None:
            try:
                network = ipaddress.ip_network(rule, strict=False)
                if target_ip in network:
                    matched_rule = rule
                    break
            except ValueError:
                continue
        else:
            rule_host = _extract_host(rule)
            if host == rule_host:
                matched_rule = rule
                break

    if matched_rule is None:
        raise ScopeViolationError(
            f"Target '{host}' is outside the authorized_scope allowlist."
        )

    return {
        "authorized": True,
        "normalized_target": host,
        "matched_rule": matched_rule,
    }


def compute_purple_team_summary(steps: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Compute Purple Team detection coverage and prioritized telemetry gaps."""
    total = len(steps)
    completed = sum(1 for s in steps if s.get("status") in {"completed", "simulated"})
    blocked = sum(1 for s in steps if s.get("status") == "blocked")
    detected_steps = sum(1 for s in steps if s.get("detected_by_blue_team"))
    coverage_pct = round((detected_steps / total) * 100.0, 1) if total else 0.0

    techniques = sorted({s["mitre_technique"] for s in steps if s.get("mitre_technique")})
    gaps: List[Dict[str, Any]] = []
    for s in steps:
        expected = list(s.get("expected_telemetry") or [])
        observed = set(s.get("telemetry_observed") or [])
        missing = [sig for sig in expected if sig not in observed]
        if missing:
            gaps.append(
                {
                    "step_id": s.get("step_id"),
                    "step_name": s.get("name"),
                    "mitre_technique": s.get("mitre_technique"),
                    "missing_telemetry": missing,
                    "remediation_hint": s.get("remediation_hint", ""),
                }
            )

    return {
        "total_steps": total,
        "completed_steps": completed,
        "blocked_steps": blocked,
        "detected_controls": detected_steps,
        "detection_gaps_count": len(gaps),
        "detection_coverage_pct": coverage_pct,
        "mitre_techniques_tested": techniques,
        "gap_recommendations": gaps,
    }


StepExecutor = Callable[[PlaybookStep, str, bool, List[str]], Dict[str, Any]]


def _default_step_executor(
    step: PlaybookStep,
    normalized_target: str,
    dry_run: bool,
    observed_telemetry: List[str],
) -> Dict[str, Any]:
    """Safe, non-destructive step evaluator (works fully offline on Ubuntu VPS)."""
    observed_set = {t.strip() for t in observed_telemetry if t and t.strip()}
    matched_telemetry = [t for t in step.expected_telemetry if t in observed_set]
    detected = bool(matched_telemetry)

    mode_label = "DRY-RUN SIMULATION" if dry_run else "SAFE VALIDATION"
    status = "simulated" if dry_run else "completed"
    evidence = (
        f"[{mode_label}] Evaluated '{step.name}' ({step.mitre_technique}) against "
        f"authorized target '{normalized_target}'. "
        f"Blue-team telemetry matched: {len(matched_telemetry)}/{len(step.expected_telemetry)}."
    )
    return {
        "status": status,
        "detected_by_blue_team": detected,
        "telemetry_observed": matched_telemetry,
        "evidence": evidence,
    }


class RedTeamCampaignEngine:
    """Manages adversary emulation playbooks and SQLite-backed Red Team campaigns."""

    def __init__(
        self,
        db_path: Optional[str] = None,
        playbooks: Optional[Dict[str, AdversaryPlaybook]] = None,
    ) -> None:
        self._explicit_db_path = db_path
        self.playbooks = playbooks if playbooks is not None else BUILTIN_PLAYBOOKS
        self._initialized_paths: set[str] = set()
        self.init_tables()

    @property
    def db_path(self) -> str:
        return self._explicit_db_path or database.DB_NAME

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        path = self.db_path
        conn = sqlite3.connect(path, timeout=30.0)
        conn.execute("PRAGMA busy_timeout = 30000")
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def init_tables(self) -> None:
        path = self.db_path
        if path in self._initialized_paths:
            return
        with self._conn() as conn:
            conn.execute("PRAGMA journal_mode = WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS redteam_campaigns (
                    campaign_id TEXT PRIMARY KEY,
                    playbook_id TEXT NOT NULL,
                    playbook_name TEXT NOT NULL,
                    framework TEXT NOT NULL,
                    target TEXT NOT NULL,
                    matched_scope_rule TEXT NOT NULL,
                    dry_run INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL,
                    operator_note TEXT DEFAULT '',
                    detection_coverage_pct REAL NOT NULL DEFAULT 0.0,
                    integrity_sha256 TEXT NOT NULL DEFAULT '',
                    summary_json TEXT NOT NULL DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    completed_at TEXT DEFAULT ''
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS redteam_campaign_steps (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    campaign_id TEXT NOT NULL,
                    step_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    phase TEXT NOT NULL,
                    mitre_tactic TEXT NOT NULL,
                    mitre_technique TEXT NOT NULL,
                    safety_level TEXT NOT NULL,
                    status TEXT NOT NULL,
                    detected_by_blue_team INTEGER NOT NULL DEFAULT 0,
                    expected_telemetry_json TEXT NOT NULL DEFAULT '[]',
                    telemetry_observed_json TEXT NOT NULL DEFAULT '[]',
                    evidence TEXT DEFAULT '',
                    remediation_hint TEXT DEFAULT '',
                    executed_at TEXT NOT NULL,
                    FOREIGN KEY (campaign_id) REFERENCES redteam_campaigns(campaign_id)
                )
                """
            )
        self._initialized_paths.add(path)

    def list_playbooks(self) -> List[Dict[str, Any]]:
        return [pb.to_public_dict() for pb in self.playbooks.values()]

    def get_playbook(self, playbook_id: str) -> Optional[AdversaryPlaybook]:
        return self.playbooks.get((playbook_id or "").strip())

    def run_campaign(
        self,
        playbook_id: str,
        target: str,
        authorized_scope: List[str],
        dry_run: bool = True,
        operator_note: str = "",
        observed_telemetry: Optional[List[str]] = None,
        step_executor: Optional[StepExecutor] = None,
        event_bus: Any = None,
    ) -> Dict[str, Any]:
        """Validate scope, execute all playbook steps safely, persist, and return full report."""
        playbook = self.get_playbook(playbook_id)
        if playbook is None:
            raise ValueError(f"Unknown playbook_id: '{playbook_id}'")

        scope_check = validate_campaign_scope(target, authorized_scope)
        normalized_target = scope_check["normalized_target"]
        matched_rule = scope_check["matched_rule"]

        campaign_id = f"rtc-{uuid.uuid4().hex[:12]}"
        started_at = datetime.now(timezone.utc).isoformat()
        telemetry_list = list(observed_telemetry or [])
        executor = step_executor or _default_step_executor

        if event_bus is not None and hasattr(event_bus, "emit"):
            event_bus.emit(
                event_type="redteam_campaign_started",
                source="RedTeamCampaignEngine",
                message=f"Campaign {campaign_id} started ({playbook.playbook_id} on {normalized_target})",
                level="info",
                meta={"campaign_id": campaign_id, "playbook_id": playbook.playbook_id, "dry_run": dry_run},
            )

        self.init_tables()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO redteam_campaigns (
                    campaign_id, playbook_id, playbook_name, framework, target,
                    matched_scope_rule, dry_run, status, operator_note, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    campaign_id,
                    playbook.playbook_id,
                    playbook.name,
                    playbook.framework,
                    normalized_target,
                    matched_rule,
                    1 if dry_run else 0,
                    "running",
                    (operator_note or "").strip()[:500],
                    started_at,
                ),
            )

        step_records: List[Dict[str, Any]] = []
        for step in playbook.steps:
            executed_at = datetime.now(timezone.utc).isoformat()
            result = executor(step, normalized_target, dry_run, telemetry_list)
            record = {
                "step_id": step.step_id,
                "name": step.name,
                "phase": step.phase,
                "mitre_tactic": step.mitre_tactic,
                "mitre_technique": step.mitre_technique,
                "safety_level": step.safety_level,
                "status": result.get("status", "completed"),
                "detected_by_blue_team": bool(result.get("detected_by_blue_team", False)),
                "expected_telemetry": list(step.expected_telemetry),
                "telemetry_observed": list(result.get("telemetry_observed") or []),
                "evidence": str(result.get("evidence", "")),
                "remediation_hint": step.remediation_hint,
                "executed_at": executed_at,
            }
            step_records.append(record)

            with self._conn() as conn:
                conn.execute(
                    """
                    INSERT INTO redteam_campaign_steps (
                        campaign_id, step_id, name, phase, mitre_tactic, mitre_technique,
                        safety_level, status, detected_by_blue_team, expected_telemetry_json,
                        telemetry_observed_json, evidence, remediation_hint, executed_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        campaign_id,
                        record["step_id"],
                        record["name"],
                        record["phase"],
                        record["mitre_tactic"],
                        record["mitre_technique"],
                        record["safety_level"],
                        record["status"],
                        1 if record["detected_by_blue_team"] else 0,
                        json.dumps(record["expected_telemetry"]),
                        json.dumps(record["telemetry_observed"]),
                        record["evidence"],
                        record["remediation_hint"],
                        record["executed_at"],
                    ),
                )

        purple_summary = compute_purple_team_summary(step_records)
        completed_at = datetime.now(timezone.utc).isoformat()

        canonical_payload = json.dumps(
            {
                "campaign_id": campaign_id,
                "playbook_id": playbook.playbook_id,
                "target": normalized_target,
                "dry_run": dry_run,
                "steps": step_records,
                "purple_team": purple_summary,
            },
            sort_keys=True,
        ).encode("utf-8")
        integrity_sha256 = hashlib.sha256(canonical_payload).hexdigest()

        with self._conn() as conn:
            conn.execute(
                """
                UPDATE redteam_campaigns
                SET status = ?, detection_coverage_pct = ?, integrity_sha256 = ?,
                    summary_json = ?, completed_at = ?
                WHERE campaign_id = ?
                """,
                (
                    "completed",
                    purple_summary["detection_coverage_pct"],
                    integrity_sha256,
                    json.dumps(purple_summary),
                    completed_at,
                    campaign_id,
                ),
            )

        if event_bus is not None and hasattr(event_bus, "emit"):
            event_bus.emit(
                event_type="redteam_campaign_completed",
                source="RedTeamCampaignEngine",
                message=(
                    f"Campaign {campaign_id} completed — detection coverage "
                    f"{purple_summary['detection_coverage_pct']}%"
                ),
                level="success",
                meta={
                    "campaign_id": campaign_id,
                    "detection_coverage_pct": purple_summary["detection_coverage_pct"],
                    "detection_gaps_count": purple_summary["detection_gaps_count"],
                },
            )

        return self.get_campaign(campaign_id) or {}

    def list_campaigns(self, limit: int = 25) -> List[Dict[str, Any]]:
        self.init_tables()
        safe_limit = max(1, min(int(limit), 100))
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT campaign_id, playbook_id, playbook_name, framework, target,
                       matched_scope_rule, dry_run, status, operator_note,
                       detection_coverage_pct, integrity_sha256, summary_json,
                       created_at, completed_at
                FROM redteam_campaigns
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (safe_limit,),
            ).fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            results.append(
                {
                    "campaign_id": row["campaign_id"],
                    "playbook_id": row["playbook_id"],
                    "playbook_name": row["playbook_name"],
                    "framework": row["framework"],
                    "target": row["target"],
                    "matched_scope_rule": row["matched_scope_rule"],
                    "dry_run": bool(row["dry_run"]),
                    "status": row["status"],
                    "operator_note": row["operator_note"],
                    "detection_coverage_pct": row["detection_coverage_pct"],
                    "integrity_sha256": row["integrity_sha256"],
                    "purple_team": json.loads(row["summary_json"] or "{}"),
                    "created_at": row["created_at"],
                    "completed_at": row["completed_at"],
                }
            )
        return results

    def get_campaign(self, campaign_id: str) -> Optional[Dict[str, Any]]:
        self.init_tables()
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT campaign_id, playbook_id, playbook_name, framework, target,
                       matched_scope_rule, dry_run, status, operator_note,
                       detection_coverage_pct, integrity_sha256, summary_json,
                       created_at, completed_at
                FROM redteam_campaigns
                WHERE campaign_id = ?
                """,
                (campaign_id,),
            ).fetchone()
            if row is None:
                return None

            step_rows = conn.execute(
                """
                SELECT step_id, name, phase, mitre_tactic, mitre_technique,
                       safety_level, status, detected_by_blue_team,
                       expected_telemetry_json, telemetry_observed_json,
                       evidence, remediation_hint, executed_at
                FROM redteam_campaign_steps
                WHERE campaign_id = ?
                ORDER BY id ASC
                """,
                (campaign_id,),
            ).fetchall()

        steps = [
            {
                "step_id": s["step_id"],
                "name": s["name"],
                "phase": s["phase"],
                "mitre_tactic": s["mitre_tactic"],
                "mitre_technique": s["mitre_technique"],
                "safety_level": s["safety_level"],
                "status": s["status"],
                "detected_by_blue_team": bool(s["detected_by_blue_team"]),
                "expected_telemetry": json.loads(s["expected_telemetry_json"] or "[]"),
                "telemetry_observed": json.loads(s["telemetry_observed_json"] or "[]"),
                "evidence": s["evidence"],
                "remediation_hint": s["remediation_hint"],
                "executed_at": s["executed_at"],
            }
            for s in step_rows
        ]
        return {
            "campaign_id": row["campaign_id"],
            "playbook_id": row["playbook_id"],
            "playbook_name": row["playbook_name"],
            "framework": row["framework"],
            "target": row["target"],
            "matched_scope_rule": row["matched_scope_rule"],
            "dry_run": bool(row["dry_run"]),
            "status": row["status"],
            "operator_note": row["operator_note"],
            "detection_coverage_pct": row["detection_coverage_pct"],
            "integrity_sha256": row["integrity_sha256"],
            "purple_team": json.loads(row["summary_json"] or "{}"),
            "steps": steps,
            "created_at": row["created_at"],
            "completed_at": row["completed_at"],
        }
