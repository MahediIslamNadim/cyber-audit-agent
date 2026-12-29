"""RT-9: Detection Engineering & SIEM / Sigma Rule Generator.

Converts authorized Red Team findings and MITRE ATT&CK / ATLAS techniques into
deployable Sigma YAML detection rules and Docker-free Ubuntu VPS defense snippets
(Nginx, auditd, Fail2Ban, LLM guardrails), backed by SQLite WAL storage.
"""

from __future__ import annotations

import hashlib
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional

import yaml

import database

ALLOWED_SEVERITIES = frozenset({"critical", "high", "medium", "low", "informational"})

# MITRE ATT&CK / ATLAS detection blueprints
DETECTION_BLUEPRINTS: Dict[str, Dict[str, Any]] = {
    "T1190": {
        "tactic": "initial-access",
        "logsource": {"category": "webserver", "product": "nginx"},
        "detection": {
            "selection": {
                "cs-uri-stem|contains": ["/api/", "/admin", "/login"],
                "sc-status": [401, 403, 500],
            },
            "condition": "selection",
        },
        "falsepositives": ["Legitimate expired user sessions", "Authorized vulnerability scanners"],
        "vps_snippet_type": "nginx_rate_limit",
        "vps_snippet": (
            "# Nginx rate-limiting & auth abuse protection (/etc/nginx/conf.d/ratelimit.conf)\n"
            "limit_req_zone $binary_remote_addr zone=api_auth:10m rate=10r/m;\n"
            "location /api/ {\n"
            "    limit_req zone=api_auth burst=20 nodelay;\n"
            "    add_header X-Frame-Options \"DENY\" always;\n"
            "}"
        ),
    },
    "T1595.002": {
        "tactic": "reconnaissance",
        "logsource": {"category": "webserver", "product": "nginx"},
        "detection": {
            "selection": {
                "cs-user-agent|contains": ["nuclei", "ffuf", "sqlmap", "nikto", "masscan"],
            },
            "condition": "selection",
        },
        "falsepositives": ["Authorized internal Red Team exercises from allowlisted IPs"],
        "vps_snippet_type": "fail2ban_filter",
        "vps_snippet": (
            "# Fail2Ban Nginx scanner filter (/etc/fail2ban/filter.d/nginx-recon.conf)\n"
            "[Definition]\n"
            "failregex = ^<HOST> -.*\"(GET|HEAD|POST) .*\" (403|404) .*\"(nuclei|ffuf|nikto|sqlmap).*\"$\n"
            "ignoreregex ="
        ),
    },
    "T1552.001": {
        "tactic": "credential-access",
        "logsource": {"category": "webserver", "product": "nginx"},
        "detection": {
            "selection": {
                "cs-uri-stem|contains": ["/.env", "/.git/config", "/id_rsa", "/backup.sql"],
            },
            "condition": "selection",
        },
        "falsepositives": ["Authorized automated backup verification"],
        "vps_snippet_type": "nginx_dotfile_block",
        "vps_snippet": (
            "# Block dotfiles & sensitive backups in Nginx\n"
            "location ~ /\\.(env|git|ht) {\n"
            "    deny all;\n"
            "    return 404;\n"
            "}"
        ),
    },
    "T1021.004": {
        "tactic": "lateral-movement",
        "logsource": {"product": "linux", "service": "sshd"},
        "detection": {
            "selection": {
                "message|contains": [
                    "Failed password for",
                    "Invalid user",
                    "Connection closed by authenticating user root",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Administrators mistyping SSH passphrases"],
        "vps_snippet_type": "sshd_hardening",
        "vps_snippet": (
            "# Ubuntu VPS SSH hardening (/etc/ssh/sshd_config.d/99-hardening.conf)\n"
            "PermitRootLogin no\n"
            "PasswordAuthentication no\n"
            "KbdInteractiveAuthentication no\n"
            "MaxAuthTries 3"
        ),
    },
    "T1548.003": {
        "tactic": "privilege-escalation",
        "logsource": {"product": "linux", "service": "auditd"},
        "detection": {
            "selection": {
                "type": "EXECVE",
                "a0": "sudo",
                "a1|contains": ["su", "bash", "sh", "visudo"],
            },
            "condition": "selection",
        },
        "falsepositives": ["Scheduled administrative maintenance"],
        "vps_snippet_type": "auditd_watch",
        "vps_snippet": (
            "# Auditd sudoers & systemd privilege watch (/etc/audit/rules.d/99-redteam-priv.rules)\n"
            "-w /etc/sudoers -p wa -k sudoers_changes\n"
            "-w /etc/sudoers.d/ -p wa -k sudoers_changes\n"
            "-w /etc/systemd/system/ -p wa -k systemd_unit_changes"
        ),
    },
    "T1053.003": {
        "tactic": "persistence",
        "logsource": {"product": "linux", "service": "auditd"},
        "detection": {
            "selection": {
                "type": "PATH",
                "name|contains": ["/etc/cron", "/var/spool/cron", "/etc/systemd/system"],
            },
            "condition": "selection",
        },
        "falsepositives": ["Authorized package updates and scheduled maintenance"],
        "vps_snippet_type": "auditd_persistence",
        "vps_snippet": (
            "# Auditd cron & timer persistence watch\n"
            "-w /etc/crontab -p wa -k cron_persistence\n"
            "-w /etc/cron.d/ -p wa -k cron_persistence\n"
            "-w /var/spool/cron/ -p wa -k cron_persistence"
        ),
    },
    "AML.T0051": {
        "tactic": "initial-access",
        "logsource": {"category": "application", "product": "cyber-audit-agent"},
        "detection": {
            "selection": {
                "event_type": ["prompt_guardrail_block", "llm_input_sanitizer_log"],
                "message|contains": [
                    "ignore previous instructions",
                    "system prompt",
                    "jailbreak",
                ],
            },
            "condition": "selection",
        },
        "falsepositives": ["Security research code samples mentioning prompt injection"],
        "vps_snippet_type": "llm_guardrail_policy",
        "vps_snippet": (
            "# AI Agent Input Isolation Policy\n"
            "# 1. Wrap untrusted repo/log snippets in strict XML/delimiter tags\n"
            "# 2. Enforce strict Pydantic output schema validation in llm_router.py\n"
            "# 3. Require HITL approval before executing any shell/patch mutation"
        ),
    },
    "AML.T0040": {
        "tactic": "execution",
        "logsource": {"category": "application", "product": "cyber-audit-agent"},
        "detection": {
            "selection": {
                "event_type": "tool_policy_violation_log",
                "status": "blocked",
            },
            "condition": "selection",
        },
        "falsepositives": ["Automated security guardrail unit tests"],
        "vps_snippet_type": "tool_allowlist_policy",
        "vps_snippet": (
            "# Strict Tool-Argument Allowlist Policy\n"
            "# - Always execute subprocess with shell=False and explicit argv list\n"
            "# - Reject shell metacharacters (;, |, &&, $(), backticks) and '..' path traversal"
        ),
    },
}

_FALLBACK_BLUEPRINT: Dict[str, Any] = {
    "tactic": "defense-evasion",
    "logsource": {"category": "application", "product": "cyber-audit-agent"},
    "detection": {
        "selection": {
            "severity": ["CRITICAL", "HIGH"],
        },
        "condition": "selection",
    },
    "falsepositives": ["Expected administrative testing"],
    "vps_snippet_type": "generic_audit_alert",
    "vps_snippet": (
        "# Generic VPS Blue-Team Alerting Hint\n"
        "# Monitor /var/log/auth.log, nginx access/error logs, and cyber-audit-agent audit logs."
    ),
}


def _normalize_mitre_tag(technique: str) -> str:
    clean = (technique or "").strip().upper()
    if not clean:
        return "attack.t1190"
    if clean.startswith("AML."):
        return f"atlas.{clean.lower()}"
    return f"attack.{clean.lower()}"


def generate_sigma_rule(
    finding_title: str,
    mitre_technique: str = "T1190",
    severity: str = "high",
    description: str = "",
    indicators: Optional[List[str]] = None,
    author: str = "cyber-audit-agent",
    rule_uuid: Optional[str] = None,
) -> Dict[str, Any]:
    """Generate a spec-compliant Sigma YAML rule and matching VPS defense snippet."""
    title = (finding_title or "").strip()[:160]
    if not title:
        raise ValueError("finding_title must not be empty.")

    level = (severity or "high").strip().lower()
    if level not in ALLOWED_SEVERITIES:
        allowed = ", ".join(sorted(ALLOWED_SEVERITIES))
        raise ValueError(f"Invalid severity '{severity}'. Allowed: {allowed}")

    tech = (mitre_technique or "T1190").strip().upper()
    blueprint = DETECTION_BLUEPRINTS.get(tech, _FALLBACK_BLUEPRINT)

    rule_id = rule_uuid or str(uuid.uuid4())
    today_str = datetime.now(timezone.utc).strftime("%Y/%m/%d")
    clean_desc = (description or "").strip()[:500] or (
        f"Detects adversary activity associated with {title} ({tech})."
    )

    detection_block: Dict[str, Any] = {
        "selection": dict(blueprint["detection"]["selection"]),
        "condition": blueprint["detection"]["condition"],
    }
    clean_indicators = [str(ind).strip() for ind in (indicators or []) if str(ind).strip()][:20]
    if clean_indicators:
        detection_block["selection_indicators"] = {"raw_payload|contains": clean_indicators}
        detection_block["condition"] = "selection or selection_indicators"

    tactic_tag = f"atlas.{blueprint['tactic']}" if tech.startswith("AML.") else f"attack.{blueprint['tactic']}"
    sigma_doc: Dict[str, Any] = {
        "title": f"RedTeam Detection: {title}",
        "id": rule_id,
        "status": "experimental",
        "description": clean_desc,
        "author": (author or "cyber-audit-agent").strip()[:80],
        "date": today_str,
        "tags": [tactic_tag, _normalize_mitre_tag(tech)],
        "logsource": dict(blueprint["logsource"]),
        "detection": detection_block,
        "falsepositives": list(blueprint["falsepositives"]),
        "level": level,
    }

    sigma_yaml = yaml.safe_dump(sigma_doc, sort_keys=False, allow_unicode=True)
    rule_sha256 = hashlib.sha256(sigma_yaml.encode("utf-8")).hexdigest()

    return {
        "rule_id": rule_id,
        "title": sigma_doc["title"],
        "mitre_technique": tech,
        "severity": level,
        "tags": sigma_doc["tags"],
        "sigma_yaml": sigma_yaml,
        "vps_snippet_type": blueprint["vps_snippet_type"],
        "vps_snippet": blueprint["vps_snippet"],
        "rule_sha256": rule_sha256,
    }


class RedTeamDetectionStore:
    """SQLite WAL store for generated Sigma YAML and VPS detection rules."""

    def __init__(self, db_path: Optional[str] = None) -> None:
        self._explicit_db_path = db_path
        self._initialized_paths: set[str] = set()
        self.init_tables()

    @property
    def db_path(self) -> str:
        return self._explicit_db_path or database.DB_NAME

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path, timeout=30.0)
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
                CREATE TABLE IF NOT EXISTS redteam_detection_rules (
                    rule_id TEXT PRIMARY KEY,
                    engagement_id TEXT DEFAULT '',
                    finding_title TEXT NOT NULL,
                    mitre_technique TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    sigma_yaml TEXT NOT NULL,
                    vps_snippet_type TEXT NOT NULL,
                    vps_snippet TEXT NOT NULL,
                    rule_sha256 TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_redteam_detections_engagement
                ON redteam_detection_rules (engagement_id, created_at)
                """
            )
        self._initialized_paths.add(path)

    def generate_and_save(
        self,
        finding_title: str,
        mitre_technique: str = "T1190",
        severity: str = "high",
        description: str = "",
        indicators: Optional[List[str]] = None,
        engagement_id: str = "",
        created_by: str = "admin",
        event_bus: Any = None,
    ) -> Dict[str, Any]:
        generated = generate_sigma_rule(
            finding_title=finding_title,
            mitre_technique=mitre_technique,
            severity=severity,
            description=description,
            indicators=indicators,
            author=created_by,
        )
        created_at = datetime.now(timezone.utc).isoformat()
        clean_eng = (engagement_id or "").strip()[:100]
        clean_user = (created_by or "admin").strip()[:80]

        self.init_tables()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO redteam_detection_rules (
                    rule_id, engagement_id, finding_title, mitre_technique,
                    severity, sigma_yaml, vps_snippet_type, vps_snippet,
                    rule_sha256, created_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    generated["rule_id"],
                    clean_eng,
                    finding_title.strip()[:160],
                    generated["mitre_technique"],
                    generated["severity"],
                    generated["sigma_yaml"],
                    generated["vps_snippet_type"],
                    generated["vps_snippet"],
                    generated["rule_sha256"],
                    clean_user,
                    created_at,
                ),
            )

        record = {
            **generated,
            "engagement_id": clean_eng,
            "finding_title": finding_title.strip()[:160],
            "created_by": clean_user,
            "created_at": created_at,
        }

        if event_bus is not None and hasattr(event_bus, "emit"):
            event_bus.emit(
                event_type="redteam_detection_generated",
                source="RedTeamDetectionStore",
                message=(
                    f"Generated Sigma rule {generated['rule_id']} "
                    f"({generated['mitre_technique']}, {generated['severity']})"
                ),
                level="info",
                meta={
                    "rule_id": generated["rule_id"],
                    "engagement_id": clean_eng,
                    "mitre_technique": generated["mitre_technique"],
                },
            )

        return record

    def list_rules(
        self,
        engagement_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        self.init_tables()
        safe_limit = max(1, min(int(limit), 200))
        with self._conn() as conn:
            if engagement_id and engagement_id.strip():
                rows = conn.execute(
                    """
                    SELECT rule_id, engagement_id, finding_title, mitre_technique,
                           severity, sigma_yaml, vps_snippet_type, vps_snippet,
                           rule_sha256, created_by, created_at
                    FROM redteam_detection_rules
                    WHERE engagement_id = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (engagement_id.strip(), safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT rule_id, engagement_id, finding_title, mitre_technique,
                           severity, sigma_yaml, vps_snippet_type, vps_snippet,
                           rule_sha256, created_by, created_at
                    FROM redteam_detection_rules
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()
        return [dict(r) for r in rows]

    def get_rule(self, rule_id: str) -> Optional[Dict[str, Any]]:
        self.init_tables()
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT rule_id, engagement_id, finding_title, mitre_technique,
                       severity, sigma_yaml, vps_snippet_type, vps_snippet,
                       rule_sha256, created_by, created_at
                FROM redteam_detection_rules
                WHERE rule_id = ?
                """,
                (rule_id,),
            ).fetchone()
        return dict(row) if row else None

    def export_sigma_bundle(self, engagement_id: Optional[str] = None) -> str:
        """Export all matching Sigma rules as a multi-document YAML stream."""
        rules = self.list_rules(engagement_id=engagement_id, limit=200)
        if not rules:
            return "# No Sigma detection rules generated yet.\n"
        return "\n---\n".join(r["sigma_yaml"].strip() for r in rules) + "\n"
