"""RT-8: Red Team Engagement Evidence Vault & Cryptographic Chain-of-Custody Engine.

Provides automatic secret/PII redaction prior to storage, SQLite WAL-backed
tamper-evident SHA-256 hash-chained evidence artifacts per engagement, chain
verification, and verifiable JSON bundle export using only the Python stdlib.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional, Tuple

import database

GENESIS_HASH = "0" * 64

ALLOWED_ARTIFACT_TYPES = frozenset(
    {
        "http_trace",
        "cli_output",
        "config_snapshot",
        "code_snippet",
        "log_excerpt",
        "poc_note",
    }
)

# Ordered redaction patterns (most specific first)
_REDACTION_PATTERNS: List[Tuple[str, re.Pattern[str], str]] = [
    (
        "private_key_block",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.MULTILINE,
        ),
        "[REDACTED:PRIVATE_KEY]",
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        "[REDACTED:JWT]",
    ),
    (
        "authorization_header",
        re.compile(r"(?im)^(\s*Authorization\s*:\s*)(.+)$"),
        r"\1[REDACTED:AUTH_HEADER]",
    ),
    (
        "cookie_header",
        re.compile(r"(?im)^(\s*(?:Set-)?Cookie\s*:\s*)(.+)$"),
        r"\1[REDACTED:COOKIE]",
    ),
    (
        "aws_access_key",
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED:AWS_KEY]",
    ),
    (
        "github_token",
        re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"),
        "[REDACTED:GITHUB_TOKEN]",
    ),
    (
        "google_api_key",
        re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"),
        "[REDACTED:GOOGLE_API_KEY]",
    ),
    (
        "openai_api_key",
        re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
        "[REDACTED:API_KEY]",
    ),
    (
        "generic_secret_assignment",
        re.compile(
            r"(?i)\b(password|passwd|api_key|apikey|secret|token|client_secret)\s*([=:])\s*(['\"]?)([^\s'\",;]{6,})\3"
        ),
        r"\1\2\3[REDACTED:SECRET]\3",
    ),
]


def redact_sensitive_evidence(raw_text: str) -> Tuple[str, Dict[str, Any]]:
    """Redact live secrets, tokens, private keys, and auth headers from raw evidence.

    Returns (redacted_text, redaction_summary) without ever storing the original secrets.
    """
    text = raw_text or ""
    counts: Dict[str, int] = {}
    total_redactions = 0

    for category, pattern, replacement in _REDACTION_PATTERNS:
        text, n = pattern.subn(replacement, text)
        if n > 0:
            counts[category] = counts.get(category, 0) + n
            total_redactions += n

    return text, {
        "redacted": total_redactions > 0,
        "total_redactions": total_redactions,
        "categories": counts,
    }


def _compute_content_sha256(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def _compute_chain_hash(
    prev_chain_hash: str,
    evidence_id: str,
    engagement_id: str,
    artifact_type: str,
    title: str,
    content_sha256: str,
    collector: str,
    created_at: str,
) -> str:
    canonical = json.dumps(
        {
            "prev_chain_hash": prev_chain_hash,
            "evidence_id": evidence_id,
            "engagement_id": engagement_id,
            "artifact_type": artifact_type,
            "title": title,
            "content_sha256": content_sha256,
            "collector": collector,
            "created_at": created_at,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


class RedTeamEvidenceVault:
    """SQLite-backed cryptographic Chain-of-Custody vault for Red Team evidence."""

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
                CREATE TABLE IF NOT EXISTS redteam_evidence (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    evidence_id TEXT UNIQUE NOT NULL,
                    engagement_id TEXT NOT NULL,
                    finding_id TEXT DEFAULT '',
                    mitre_technique TEXT DEFAULT '',
                    artifact_type TEXT NOT NULL,
                    title TEXT NOT NULL,
                    content TEXT NOT NULL,
                    content_sha256 TEXT NOT NULL,
                    redaction_json TEXT NOT NULL DEFAULT '{}',
                    collector TEXT NOT NULL,
                    prev_chain_hash TEXT NOT NULL,
                    chain_hash TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_redteam_evidence_engagement
                ON redteam_evidence (engagement_id, id)
                """
            )
        self._initialized_paths.add(path)

    def add_evidence(
        self,
        engagement_id: str,
        artifact_type: str,
        title: str,
        content: str,
        collector: str = "admin",
        finding_id: str = "",
        mitre_technique: str = "",
        event_bus: Any = None,
    ) -> Dict[str, Any]:
        """Redact sensitive values, hash-chain the artifact, and persist to SQLite."""
        eng = (engagement_id or "").strip()
        if not eng or len(eng) > 100:
            raise ValueError("engagement_id must be a non-empty string (max 100 chars).")

        atype = (artifact_type or "").strip().lower()
        if atype not in ALLOWED_ARTIFACT_TYPES:
            allowed = ", ".join(sorted(ALLOWED_ARTIFACT_TYPES))
            raise ValueError(f"Unsupported artifact_type '{artifact_type}'. Allowed: {allowed}")

        clean_title = (title or "").strip()[:200]
        if not clean_title:
            raise ValueError("Evidence title must not be empty.")

        raw_content = content or ""
        if not raw_content.strip():
            raise ValueError("Evidence content must not be empty.")

        # Bound stored artifact size to 200 KB for VPS SQLite health
        if len(raw_content) > 200_000:
            raw_content = raw_content[:200_000] + "\n...[TRUNCATED]"

        redacted_content, redaction_summary = redact_sensitive_evidence(raw_content)
        content_sha256 = _compute_content_sha256(redacted_content)
        evidence_id = f"evd-{uuid.uuid4().hex[:12]}"
        created_at = datetime.now(timezone.utc).isoformat()
        clean_collector = (collector or "admin").strip()[:80]
        clean_finding = (finding_id or "").strip()[:80]
        clean_mitre = (mitre_technique or "").strip().upper()[:32]

        self.init_tables()
        with self._conn() as conn:
            last_row = conn.execute(
                """
                SELECT chain_hash FROM redteam_evidence
                WHERE engagement_id = ?
                ORDER BY id DESC
                LIMIT 1
                """,
                (eng,),
            ).fetchone()
            prev_hash = last_row["chain_hash"] if last_row else GENESIS_HASH

            chain_hash = _compute_chain_hash(
                prev_chain_hash=prev_hash,
                evidence_id=evidence_id,
                engagement_id=eng,
                artifact_type=atype,
                title=clean_title,
                content_sha256=content_sha256,
                collector=clean_collector,
                created_at=created_at,
            )

            conn.execute(
                """
                INSERT INTO redteam_evidence (
                    evidence_id, engagement_id, finding_id, mitre_technique,
                    artifact_type, title, content, content_sha256,
                    redaction_json, collector, prev_chain_hash, chain_hash, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    evidence_id,
                    eng,
                    clean_finding,
                    clean_mitre,
                    atype,
                    clean_title,
                    redacted_content,
                    content_sha256,
                    json.dumps(redaction_summary),
                    clean_collector,
                    prev_hash,
                    chain_hash,
                    created_at,
                ),
            )

        record = {
            "evidence_id": evidence_id,
            "engagement_id": eng,
            "finding_id": clean_finding,
            "mitre_technique": clean_mitre,
            "artifact_type": atype,
            "title": clean_title,
            "content": redacted_content,
            "content_sha256": content_sha256,
            "redaction": redaction_summary,
            "collector": clean_collector,
            "prev_chain_hash": prev_hash,
            "chain_hash": chain_hash,
            "created_at": created_at,
        }

        if event_bus is not None and hasattr(event_bus, "emit"):
            event_bus.emit(
                event_type="redteam_evidence_recorded",
                source="RedTeamEvidenceVault",
                message=f"Evidence {evidence_id} recorded for engagement '{eng}' ({atype})",
                level="info",
                meta={
                    "evidence_id": evidence_id,
                    "engagement_id": eng,
                    "artifact_type": atype,
                    "redactions": redaction_summary["total_redactions"],
                },
            )

        return record

    def list_evidence(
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
                    SELECT evidence_id, engagement_id, finding_id, mitre_technique,
                           artifact_type, title, content, content_sha256,
                           redaction_json, collector, prev_chain_hash, chain_hash, created_at
                    FROM redteam_evidence
                    WHERE engagement_id = ?
                    ORDER BY id ASC
                    LIMIT ?
                    """,
                    (engagement_id.strip(), safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT evidence_id, engagement_id, finding_id, mitre_technique,
                           artifact_type, title, content, content_sha256,
                           redaction_json, collector, prev_chain_hash, chain_hash, created_at
                    FROM redteam_evidence
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()

        return [
            {
                "evidence_id": r["evidence_id"],
                "engagement_id": r["engagement_id"],
                "finding_id": r["finding_id"],
                "mitre_technique": r["mitre_technique"],
                "artifact_type": r["artifact_type"],
                "title": r["title"],
                "content": r["content"],
                "content_sha256": r["content_sha256"],
                "redaction": json.loads(r["redaction_json"] or "{}"),
                "collector": r["collector"],
                "prev_chain_hash": r["prev_chain_hash"],
                "chain_hash": r["chain_hash"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def verify_chain(self, engagement_id: str) -> Dict[str, Any]:
        """Recompute SHA-256 content hashes and chain links to detect any tampering."""
        eng = (engagement_id or "").strip()
        if not eng:
            raise ValueError("engagement_id is required for chain verification.")

        self.init_tables()
        with self._conn() as conn:
            rows = conn.execute(
                """
                SELECT evidence_id, engagement_id, artifact_type, title, content,
                       content_sha256, collector, prev_chain_hash, chain_hash, created_at
                FROM redteam_evidence
                WHERE engagement_id = ?
                ORDER BY id ASC
                """,
                (eng,),
            ).fetchall()

        expected_prev = GENESIS_HASH
        for idx, row in enumerate(rows):
            actual_content_hash = _compute_content_sha256(row["content"])
            if actual_content_hash != row["content_sha256"]:
                return {
                    "engagement_id": eng,
                    "valid": False,
                    "checked_count": idx + 1,
                    "total_count": len(rows),
                    "broken_at": row["evidence_id"],
                    "reason": "content_sha256 mismatch (evidence content was modified)",
                }

            if row["prev_chain_hash"] != expected_prev:
                return {
                    "engagement_id": eng,
                    "valid": False,
                    "checked_count": idx + 1,
                    "total_count": len(rows),
                    "broken_at": row["evidence_id"],
                    "reason": "prev_chain_hash mismatch (broken chain linkage or deleted record)",
                }

            recomputed_chain = _compute_chain_hash(
                prev_chain_hash=row["prev_chain_hash"],
                evidence_id=row["evidence_id"],
                engagement_id=row["engagement_id"],
                artifact_type=row["artifact_type"],
                title=row["title"],
                content_sha256=row["content_sha256"],
                collector=row["collector"],
                created_at=row["created_at"],
            )
            if recomputed_chain != row["chain_hash"]:
                return {
                    "engagement_id": eng,
                    "valid": False,
                    "checked_count": idx + 1,
                    "total_count": len(rows),
                    "broken_at": row["evidence_id"],
                    "reason": "chain_hash mismatch (metadata or hash was tampered)",
                }

            expected_prev = row["chain_hash"]

        return {
            "engagement_id": eng,
            "valid": True,
            "checked_count": len(rows),
            "total_count": len(rows),
            "head_chain_hash": expected_prev,
            "broken_at": None,
            "reason": "Chain of custody verified intact",
        }

    def export_evidence_bundle(self, engagement_id: str) -> Dict[str, Any]:
        """Build a verifiable Chain-of-Custody JSON bundle with top-level SHA-256 digest."""
        eng = (engagement_id or "").strip()
        verification = self.verify_chain(eng)
        items = self.list_evidence(engagement_id=eng, limit=200)
        exported_at = datetime.now(timezone.utc).isoformat()

        core = {
            "schema_version": "1.0",
            "engagement_id": eng,
            "verification": verification,
            "artifact_count": len(items),
            "artifacts": items,
        }
        bundle_sha256 = hashlib.sha256(
            json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()

        return {
            **core,
            "exported_at": exported_at,
            "bundle_sha256": bundle_sha256,
        }
