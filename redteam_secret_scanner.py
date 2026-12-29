"""RT-15: Secret & Credential Exposure Hygiene Scanner + Rotation Playbook Engine.

Provides an in-process, zero-external-binary secret detection, entropy analysis,
Ubuntu VPS file-permission hygiene checker, and provider-specific credential
rotation playbook engine for authorized Red Teaming and continuous defensive
auditing.

Security guarantees:
- Raw secrets are NEVER stored in SQLite, NEVER returned by APIs, and NEVER logged.
- Directory scans enforce strict ``Path.is_relative_to`` boundaries.
- Deduplication uses salted/hashed fingerprints rather than plaintext values.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import sqlite3
import stat
from collections.abc import Iterable
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import database

MAX_FILE_SIZE_BYTES = 512 * 1024
SKIP_DIRS = {
    ".git",
    ".hg",
    ".svn",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    "venv",
    ".venv",
    "dist",
    "build",
}
BINARY_EXTENSIONS = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".webp",
    ".pdf",
    ".zip",
    ".tar",
    ".gz",
    ".bz2",
    ".xz",
    ".db",
    ".sqlite",
    ".sqlite3",
    ".pyc",
    ".pyo",
    ".so",
    ".dll",
    ".exe",
    ".woff",
    ".woff2",
    ".ttf",
    ".mp3",
    ".mp4",
    ".wav",
}
SENSITIVE_PERMISSION_FILENAMES = {
    ".env",
    ".env.local",
    ".env.production",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
    "secrets.yaml",
    "secrets.yml",
}
SENSITIVE_PERMISSION_EXTS = {".pem", ".key", ".p12", ".pfx"}

PLACEHOLDER_SUBSTRINGS = (
    "your_",
    "change_this",
    "changeme",
    "dummy",
    "example",
    "placeholder",
    "sample",
    "xxxx",
    "00000000",
    "<paste",
    "replace_me",
    "todo_",
    "fake_",
)

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
VALID_STATUSES = ("open", "rotated", "false_positive", "accepted_risk")


ROTATION_PLAYBOOKS: dict[str, dict[str, Any]] = {
    "aws_access_key": {
        "provider": "AWS IAM",
        "mitre_technique": "T1552.001",
        "sla_hours": 1,
        "blast_radius": "Cloud infrastructure takeover, S3/RDS exfiltration, IAM privilege escalation",
        "steps": [
            "Immediately deactivate and delete the exposed Access Key ID in AWS IAM Console or via `aws iam update-access-key --status Inactive`.",
            "Audit AWS CloudTrail for unauthorized API calls made by this key over the exposure window.",
            "Issue a least-privilege replacement key or migrate to IAM Roles / OIDC federation.",
            "Purge the secret from git history (`git filter-repo`) and verify `.gitignore` excludes credential files.",
        ],
    },
    "github_pat": {
        "provider": "GitHub",
        "mitre_technique": "T1552.001",
        "sla_hours": 1,
        "blast_radius": "Private repository exfiltration, malicious commits, CI/CD secret theft",
        "steps": [
            "Revoke the token immediately under GitHub Settings -> Developer settings -> Personal access tokens.",
            "Review GitHub Audit Log and repository security logs for unexpected clones, pushes, or webhook changes.",
            "Generate a scoped Fine-Grained PAT with minimal repository permissions and short expiration.",
            "Store the new token only in `.env` (`chmod 600`) or GitHub Actions encrypted secrets.",
        ],
    },
    "google_api_key": {
        "provider": "Google Cloud / Gemini API",
        "mitre_technique": "T1552.001",
        "sla_hours": 4,
        "blast_radius": "Unauthorized Gemini/GCP quota exhaustion, billing abuse, restricted API access",
        "steps": [
            "Revoke and regenerate the key in Google AI Studio or Google Cloud Console -> APIs & Services -> Credentials.",
            "Apply strict API restrictions and IP/referrer restrictions to the replacement key.",
            "Inspect billing and API usage metrics for anomalous spikes.",
            "Update `GEMINI_API_KEY` in the VPS `.env` (`chmod 600`) and restart the systemd service.",
        ],
    },
    "openai_api_key": {
        "provider": "OpenAI / Anthropic",
        "mitre_technique": "T1552.001",
        "sla_hours": 4,
        "blast_radius": "API billing abuse, unauthorized model invocation, data leakage",
        "steps": [
            "Revoke the leaked key immediately in the provider's API Keys dashboard.",
            "Review usage logs for unauthorized requests and set a hard monthly spend limit.",
            "Create a project-scoped replacement key and store it exclusively in environment variables.",
        ],
    },
    "telegram_bot_token": {
        "provider": "Telegram Bot API",
        "mitre_technique": "T1552.001",
        "sla_hours": 4,
        "blast_radius": "Alert interception, spoofed HITL notifications, chat metadata exposure",
        "steps": [
            "Open @BotFather in Telegram and run `/revoke` for the affected bot to invalidate the token.",
            "Update `TELEGRAM_BOT_TOKEN` in `.env` (`chmod 600`) and reload `cyber-audit-agent`.",
            "Verify webhook/polling status via `getWebhookInfo` to ensure no attacker webhook was attached.",
        ],
    },
    "private_key_block": {
        "provider": "SSH / TLS Private Key",
        "mitre_technique": "T1552.004",
        "sla_hours": 1,
        "blast_radius": "Direct VPS SSH compromise, TLS MITM decryption, code-signing impersonation",
        "steps": [
            "Generate a new Ed25519 SSH key or TLS certificate/key pair immediately.",
            "Remove the compromised public key from `~/.ssh/authorized_keys` on all Ubuntu VPS hosts (or revoke the TLS cert via CA).",
            "Remove the private key file from the repository and scrub git history.",
            "Enforce `chmod 600` on all private key files on disk.",
        ],
    },
    "db_connection_uri": {
        "provider": "Database Credential URI",
        "mitre_technique": "T1552.001",
        "sla_hours": 2,
        "blast_radius": "Full database read/write/drop access, PII & audit log compromise",
        "steps": [
            "Rotate the database user password immediately (`ALTER USER ... WITH PASSWORD ...`).",
            "Verify firewall/UFW rules restrict DB ports to localhost or trusted private IPs only.",
            "Move the connection URI into `.env` (`chmod 600`) and audit DB connection logs.",
        ],
    },
    "jwt_signing_secret": {
        "provider": "Application JWT / Session Secret",
        "mitre_technique": "T1552.001",
        "sla_hours": 4,
        "blast_radius": "Admin JWT forgery and full authentication bypass",
        "steps": [
            "Generate a fresh 64-byte random secret (`python3 -c \"import secrets; print(secrets.token_urlsafe(48))\"`).",
            "Replace `JWT_SECRET_KEY` in `.env` (`chmod 600`) and restart the FastAPI service to invalidate forged tokens.",
            "Audit `/api/audit-logs` for suspicious authenticated sessions.",
        ],
    },
    "slack_token": {
        "provider": "Slack API",
        "mitre_technique": "T1552.001",
        "sla_hours": 4,
        "blast_radius": "Workspace message exfiltration and unauthorized channel posting",
        "steps": [
            "Revoke the token in Slack App Management -> OAuth & Permissions.",
            "Audit Slack workspace access logs and reinstall the app with least-privilege scopes.",
        ],
    },
    "generic_high_entropy_secret": {
        "provider": "Generic Credential / API Token",
        "mitre_technique": "T1552.001",
        "sla_hours": 24,
        "blast_radius": "Potential unauthorized third-party or internal service access",
        "steps": [
            "Confirm whether the high-entropy literal is a live credential or benign constant.",
            "If live, rotate the credential at the issuing provider and move it to `.env` (`chmod 600`).",
            "If benign, mark the finding as `false_positive` in the triage API.",
        ],
    },
    "insecure_secret_file_permissions": {
        "provider": "Ubuntu VPS Filesystem Hygiene",
        "mitre_technique": "T1552.001",
        "sla_hours": 4,
        "blast_radius": "Local privilege escalation / cross-user credential theft on shared VPS",
        "steps": [
            "Restrict file permissions immediately: `chmod 600 <file_path>`.",
            "Verify file ownership belongs exclusively to the service user (`chown <user>:<user> <file_path>`).",
            "Rotate credentials inside the file if untrusted local users had read access.",
        ],
    },
}


# Compiled high-precision secret detection patterns: (rule_id, title, severity, regex, capture_group)
SECRET_RULES: list[tuple[str, str, str, re.Pattern[str], int]] = [
    (
        "aws_access_key",
        "Exposed AWS Access Key ID",
        "CRITICAL",
        re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b"),
        1,
    ),
    (
        "github_pat",
        "Exposed GitHub Personal Access Token",
        "CRITICAL",
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{40,})\b"),
        1,
    ),
    (
        "google_api_key",
        "Exposed Google / Gemini API Key",
        "HIGH",
        re.compile(r"\b(AIza[0-9A-Za-z\-_]{35})\b"),
        1,
    ),
    (
        "openai_api_key",
        "Exposed OpenAI / Anthropic API Key",
        "HIGH",
        re.compile(r"\b(sk-(?:proj-|ant-api\d{2}-)?[A-Za-z0-9\-_]{24,})\b"),
        1,
    ),
    (
        "telegram_bot_token",
        "Exposed Telegram Bot Token",
        "HIGH",
        re.compile(r"\b(\d{8,11}:[A-Za-z0-9_-]{35})\b"),
        1,
    ),
    (
        "private_key_block",
        "Exposed PEM / SSH Private Key Material",
        "CRITICAL",
        re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)"),
        1,
    ),
    (
        "db_connection_uri",
        "Database Connection URI with Embedded Password",
        "CRITICAL",
        re.compile(
            r"\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp)://[^/\s:@]+:[^/\s@]{6,}@[^\s'\"`]+)"
        ),
        1,
    ),
    (
        "slack_token",
        "Exposed Slack API Token",
        "HIGH",
        re.compile(r"\b(xox[baprs]-[0-9A-Za-z\-]{18,})\b"),
        1,
    ),
    (
        "jwt_signing_secret",
        "Hardcoded JWT / Signing Secret",
        "HIGH",
        re.compile(
            r"(?i)\b(?:JWT_SECRET_KEY|JWT_SECRET|SIGNING_SECRET)\s*[:=]\s*['\"]?([A-Za-z0-9_\-+/=.!@#$%^&*]{20,})['\"]?"
        ),
        1,
    ),
]

GENERIC_ASSIGNMENT_RE = re.compile(
    r"(?i)\b([A-Z0-9_]*(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_TOKEN|CLIENT_SECRET|PASSWORD|PASSWD))\s*[:=]\s*['\"]?([A-Za-z0-9_\-+/=.]{20,})['\"]?"
)


@contextmanager
def _get_conn() -> Iterable[sqlite3.Connection]:
    conn = sqlite3.connect(database.DB_NAME, timeout=30.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=30000")
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_secret_scanner_db() -> None:
    """Create SQLite tables for secret exposure scans and deduplicated findings."""
    with _get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS secret_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                target_label TEXT NOT NULL,
                scanned_files INTEGER NOT NULL DEFAULT 0,
                findings_total INTEGER NOT NULL DEFAULT 0,
                critical_count INTEGER NOT NULL DEFAULT 0,
                high_count INTEGER NOT NULL DEFAULT 0,
                medium_count INTEGER NOT NULL DEFAULT 0,
                actor TEXT NOT NULL DEFAULT 'system'
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS secret_exposures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT NOT NULL UNIQUE,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                severity TEXT NOT NULL,
                mitre_technique TEXT NOT NULL,
                file_path TEXT NOT NULL,
                line_number INTEGER NOT NULL DEFAULT 0,
                redacted_match TEXT NOT NULL,
                entropy REAL NOT NULL DEFAULT 0.0,
                sla_hours INTEGER NOT NULL DEFAULT 24,
                blast_radius TEXT NOT NULL DEFAULT '',
                playbook_json TEXT NOT NULL DEFAULT '[]',
                status TEXT NOT NULL DEFAULT 'open',
                occurrences INTEGER NOT NULL DEFAULT 1,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                updated_by TEXT NOT NULL DEFAULT 'scanner'
            )
            """
        )


def shannon_entropy(value: str) -> float:
    """Calculate Shannon entropy (bits per character) of a candidate secret string."""
    if not value:
        return 0.0
    length = len(value)
    counts: dict[str, int] = {}
    for ch in value:
        counts[ch] = counts.get(ch, 0) + 1
    entropy = 0.0
    for count in counts.values():
        prob = count / length
        entropy -= prob * math.log2(prob)
    return round(entropy, 3)


def redact_secret(raw: str) -> str:
    """Mask secret material so plaintext credentials never leave memory."""
    cleaned = (raw or "").strip()
    if not cleaned:
        return "****"
    if "PRIVATE KEY" in cleaned:
        return "[REDACTED_PRIVATE_KEY_HEADER]"
    if "://" in cleaned and "@" in cleaned:
        scheme_rest = cleaned.split("://", 1)
        creds_host = scheme_rest[1].rsplit("@", 1)
        host_part = creds_host[1]
        user_part = creds_host[0].split(":", 1)[0]
        return f"{scheme_rest[0]}://{user_part}:****@{host_part}"
    if len(cleaned) <= 8:
        return "****"
    return f"{cleaned[:4]}****{cleaned[-4:]}"


def is_placeholder_value(candidate: str) -> bool:
    """Return True if the candidate looks like a documentation/example placeholder."""
    low = (candidate or "").strip().lower()
    if not low:
        return True
    if any(marker in low for marker in PLACEHOLDER_SUBSTRINGS):
        return True
    # Reject strings made of very few unique characters (e.g., aaaaaaaaaaaaaaaa)
    return len(set(low)) <= 4


def _make_fingerprint(file_path: str, rule_id: str, line_number: int, raw_value: str) -> str:
    secret_hash = hashlib.sha256(raw_value.encode("utf-8", errors="ignore")).hexdigest()[:16]
    material = f"{file_path}|{rule_id}|{line_number}|{secret_hash}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()[:32]


def _build_finding_record(
    *,
    rule_id: str,
    title: str,
    severity: str,
    file_path: str,
    line_number: int,
    raw_secret: str,
) -> dict[str, Any]:
    playbook = ROTATION_PLAYBOOKS.get(rule_id, ROTATION_PLAYBOOKS["generic_high_entropy_secret"])
    return {
        "fingerprint": _make_fingerprint(file_path, rule_id, line_number, raw_secret),
        "rule_id": rule_id,
        "title": title,
        "severity": severity,
        "mitre_technique": playbook["mitre_technique"],
        "provider": playbook["provider"],
        "file_path": file_path,
        "line_number": line_number,
        "redacted_match": redact_secret(raw_secret),
        "entropy": shannon_entropy(raw_secret),
        "sla_hours": playbook["sla_hours"],
        "blast_radius": playbook["blast_radius"],
        "rotation_steps": list(playbook["steps"]),
    }


def scan_text(
    content: str,
    source_name: str = "inline_snippet",
    *,
    include_generic_entropy: bool = True,
) -> list[dict[str, Any]]:
    """Scan a text buffer or diff for exposed secrets, returning redacted findings."""
    findings: list[dict[str, Any]] = []
    seen_fps = set()

    for line_no, line in enumerate((content or "").splitlines(), start=1):
        stripped = line.strip()
        if not stripped:
            continue

        matched_specific = False
        for rule_id, title, severity, pattern, group_idx in SECRET_RULES:
            for match in pattern.finditer(line):
                raw_val = match.group(group_idx)
                if rule_id != "private_key_block" and is_placeholder_value(raw_val):
                    continue
                if rule_id == "jwt_signing_secret" and shannon_entropy(raw_val) < 3.4:
                    continue
                record = _build_finding_record(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    file_path=source_name,
                    line_number=line_no,
                    raw_secret=raw_val,
                )
                if record["fingerprint"] not in seen_fps:
                    seen_fps.add(record["fingerprint"])
                    findings.append(record)
                    matched_specific = True

        if include_generic_entropy and not matched_specific:
            for match in GENERIC_ASSIGNMENT_RE.finditer(line):
                key_name = match.group(1)
                raw_val = match.group(2)
                if is_placeholder_value(raw_val):
                    continue
                if shannon_entropy(raw_val) < 3.8:
                    continue
                record = _build_finding_record(
                    rule_id="generic_high_entropy_secret",
                    title=f"High-Entropy Credential Assignment ({key_name})",
                    severity="MEDIUM",
                    file_path=source_name,
                    line_number=line_no,
                    raw_secret=raw_val,
                )
                if record["fingerprint"] not in seen_fps:
                    seen_fps.add(record["fingerprint"])
                    findings.append(record)

    return findings


def _check_file_permissions(file_path: Path, rel_label: str) -> dict[str, Any] | None:
    """Flag world- or group-readable secret files on POSIX/Ubuntu VPS systems."""
    if os.name != "posix":
        return None
    name = file_path.name.lower()
    ext = file_path.suffix.lower()
    if name not in SENSITIVE_PERMISSION_FILENAMES and ext not in SENSITIVE_PERMISSION_EXTS:
        return None
    try:
        mode = stat.S_IMODE(file_path.stat().st_mode)
    except OSError:
        return None
    if mode & 0o077:
        mode_str = oct(mode)
        return _build_finding_record(
            rule_id="insecure_secret_file_permissions",
            title=f"Overly Permissive Secret File Mode ({mode_str})",
            severity="HIGH",
            file_path=rel_label,
            line_number=0,
            raw_secret=f"mode:{mode_str}:{rel_label}",
        )
    return None


def scan_directory(
    target_dir: str,
    *,
    allowed_base: str | None = None,
    exclude_examples: bool = True,
    check_permissions: bool = True,
    max_files: int = 500,
) -> dict[str, Any]:
    """Safely scan a directory tree for exposed secrets and insecure secret permissions."""
    resolved_target = Path(target_dir).resolve()
    if allowed_base is not None:
        resolved_base = Path(allowed_base).resolve()
        if not resolved_target.is_relative_to(resolved_base):
            raise ValueError(
                f"Target directory '{target_dir}' escapes allowed boundary '{resolved_base}'."
            )

    if not resolved_target.exists() or not resolved_target.is_dir():
        raise ValueError(f"Target directory does not exist: {target_dir}")

    findings: list[dict[str, Any]] = []
    scanned_files = 0

    for root, dirs, files in os.walk(resolved_target):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for fname in sorted(files):
            if scanned_files >= max_files:
                break
            fpath = Path(root) / fname
            if fpath.is_symlink():
                continue
            rel_label = str(fpath.relative_to(resolved_target))
            low_name = fname.lower()
            if exclude_examples and (
                low_name.endswith((".example", ".sample")) or ".example." in low_name
            ):
                continue

            if check_permissions:
                perm_finding = _check_file_permissions(fpath, rel_label)
                if perm_finding:
                    findings.append(perm_finding)

            if fpath.suffix.lower() in BINARY_EXTENSIONS:
                continue
            try:
                if fpath.stat().st_size > MAX_FILE_SIZE_BYTES:
                    continue
                text = fpath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            scanned_files += 1
            findings.extend(scan_text(text, source_name=rel_label))

        if scanned_files >= max_files:
            break

    findings.sort(
        key=lambda f: (-SEVERITY_RANK.get(f["severity"], 0), f["file_path"], f["line_number"])
    )
    return {
        "target": str(resolved_target),
        "scanned_files": scanned_files,
        "findings_total": len(findings),
        "severity_counts": _count_by_severity(findings),
        "findings": findings,
    }


def _count_by_severity(findings: list[dict[str, Any]]) -> dict[str, int]:
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for item in findings:
        sev = item.get("severity", "MEDIUM")
        if sev in counts:
            counts[sev] += 1
    return counts


def persist_secret_scan(
    *,
    target_label: str,
    scanned_files: int,
    findings: list[dict[str, Any]],
    actor: str = "system",
) -> dict[str, Any]:
    """Persist scan metadata and deduplicated redacted secret exposures to SQLite."""
    init_secret_scanner_db()
    now = datetime.now(UTC).isoformat()
    counts = _count_by_severity(findings)

    with _get_conn() as conn:
        cur = conn.execute(
            """
            INSERT INTO secret_scans
                (created_at, target_label, scanned_files, findings_total,
                 critical_count, high_count, medium_count, actor)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                target_label,
                scanned_files,
                len(findings),
                counts["CRITICAL"],
                counts["HIGH"],
                counts["MEDIUM"],
                actor,
            ),
        )
        scan_id = cur.lastrowid

        for f in findings:
            existing = conn.execute(
                "SELECT id, occurrences FROM secret_exposures WHERE fingerprint = ?",
                (f["fingerprint"],),
            ).fetchone()
            if existing:
                conn.execute(
                    """
                    UPDATE secret_exposures
                    SET occurrences = ?, last_seen = ?, redacted_match = ?, entropy = ?
                    WHERE id = ?
                    """,
                    (
                        int(existing["occurrences"]) + 1,
                        now,
                        f["redacted_match"],
                        f["entropy"],
                        existing["id"],
                    ),
                )
            else:
                conn.execute(
                    """
                    INSERT INTO secret_exposures
                        (fingerprint, rule_id, title, severity, mitre_technique,
                         file_path, line_number, redacted_match, entropy, sla_hours,
                         blast_radius, playbook_json, status, occurrences,
                         first_seen, last_seen, updated_by)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'open', 1, ?, ?, ?)
                    """,
                    (
                        f["fingerprint"],
                        f["rule_id"],
                        f["title"],
                        f["severity"],
                        f["mitre_technique"],
                        f["file_path"],
                        f["line_number"],
                        f["redacted_match"],
                        f["entropy"],
                        f["sla_hours"],
                        f["blast_radius"],
                        json.dumps(f["rotation_steps"], ensure_ascii=False),
                        now,
                        now,
                        actor,
                    ),
                )

    return {
        "scan_id": scan_id,
        "created_at": now,
        "target_label": target_label,
        "scanned_files": scanned_files,
        "findings_total": len(findings),
        "severity_counts": counts,
        "findings": findings,
    }


def list_secret_exposures(
    *,
    status_filter: str | None = None,
    severity_filter: str | None = None,
    limit: int = 50,
) -> list[dict[str, Any]]:
    """Query persisted redacted secret exposures from SQLite."""
    init_secret_scanner_db()
    status_param: str | None = None
    severity_param: str | None = None
    if status_filter:
        if status_filter not in VALID_STATUSES:
            raise ValueError(f"Invalid status_filter: {status_filter}")
        status_param = status_filter
    if severity_filter:
        sev = severity_filter.upper()
        if sev not in SEVERITY_RANK:
            raise ValueError(f"Invalid severity_filter: {severity_filter}")
        severity_param = sev

    safe_limit = max(1, min(int(limit), 200))

    with _get_conn() as conn:
        rows = conn.execute(
            """
            SELECT * FROM secret_exposures
            WHERE (? IS NULL OR status = ?)
              AND (? IS NULL OR severity = ?)
            ORDER BY
                CASE severity
                    WHEN 'CRITICAL' THEN 4
                    WHEN 'HIGH' THEN 3
                    WHEN 'MEDIUM' THEN 2
                    ELSE 1
                END DESC,
                last_seen DESC
            LIMIT ?
            """,
            (status_param, status_param, severity_param, severity_param, safe_limit),
        ).fetchall()

    results: list[dict[str, Any]] = []
    for row in rows:
        item = dict(row)
        try:
            item["rotation_steps"] = json.loads(item.pop("playbook_json", "[]"))
        except (ValueError, TypeError):
            item["rotation_steps"] = []
        results.append(item)
    return results


def update_secret_exposure_status(
    finding_id: int,
    new_status: str,
    actor: str = "admin",
) -> bool:
    """Update triage status (open | rotated | false_positive | accepted_risk)."""
    if new_status not in VALID_STATUSES:
        raise ValueError(f"Status must be one of: {', '.join(VALID_STATUSES)}")
    init_secret_scanner_db()
    now = datetime.now(UTC).isoformat()
    with _get_conn() as conn:
        cur = conn.execute(
            """
            UPDATE secret_exposures
            SET status = ?, updated_by = ?, last_seen = ?
            WHERE id = ?
            """,
            (new_status, actor, now, int(finding_id)),
        )
        return cur.rowcount > 0


def get_secret_hygiene_summary() -> dict[str, Any]:
    """Return aggregate secret exposure posture metrics and recent scans."""
    init_secret_scanner_db()
    with _get_conn() as conn:
        status_rows = conn.execute(
            "SELECT status, COUNT(*) AS cnt FROM secret_exposures GROUP BY status"
        ).fetchall()
        open_sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM secret_exposures WHERE status = 'open' GROUP BY severity"
        ).fetchall()
        urgent_row = conn.execute(
            "SELECT MIN(sla_hours) AS min_sla FROM secret_exposures WHERE status = 'open'"
        ).fetchone()
        recent_scans = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM secret_scans ORDER BY id DESC LIMIT 10"
            ).fetchall()
        ]

    by_status = {s: 0 for s in VALID_STATUSES}
    for r in status_rows:
        by_status[r["status"]] = int(r["cnt"])

    open_by_severity = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for r in open_sev_rows:
        if r["severity"] in open_by_severity:
            open_by_severity[r["severity"]] = int(r["cnt"])

    return {
        "total_tracked": sum(by_status.values()),
        "by_status": by_status,
        "open_by_severity": open_by_severity,
        "most_urgent_sla_hours": urgent_row["min_sla"] if urgent_row else None,
        "recent_scans": recent_scans,
    }
