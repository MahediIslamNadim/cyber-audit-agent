import hashlib
import os
import re
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

DB_NAME = "audit_reports.db"

VALID_EPISODIC_MEMORY_TYPES = (
    "false_positive",
    "approved_patch",
    "resolved_fix",
    "recurring_risk",
    "audit_lesson",
)


@contextmanager
def _db_conn(row_factory: bool = False) -> Iterator[sqlite3.Connection]:
    """Context manager guaranteeing SQLite connections always commit/rollback and close cleanly."""
    conn = sqlite3.connect(DB_NAME, timeout=30.0)
    conn.execute("PRAGMA busy_timeout = 30000")
    if row_factory:
        conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db() -> None:
    with _db_conn() as conn:
        conn.execute("PRAGMA journal_mode = WAL")
        conn.execute("PRAGMA synchronous = NORMAL")
        cursor = conn.cursor()

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS findings (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                iteration INTEGER NOT NULL,
                target TEXT NOT NULL,
                severity TEXT NOT NULL,
                tools_used TEXT DEFAULT '',
                agent_breakdown TEXT DEFAULT '',
                report TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS bug_issues (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE NOT NULL,
                title TEXT NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                file_path TEXT DEFAULT '',
                line_number INTEGER DEFAULT 0,
                description TEXT NOT NULL,
                remediation TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'open',
                occurrences INTEGER DEFAULT 1,
                first_cycle INTEGER DEFAULT 0,
                last_cycle INTEGER DEFAULT 0,
                patch_diff TEXT DEFAULT '',
                patch_generated_at TEXT DEFAULT '',
                updated_by TEXT DEFAULT '',
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS learned_patterns (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pattern_name TEXT UNIQUE NOT NULL,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                language TEXT DEFAULT 'any',
                regex_signature TEXT DEFAULT '',
                description TEXT NOT NULL,
                remediation TEXT NOT NULL,
                occurrences INTEGER DEFAULT 1,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS episodic_memories (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                project_key TEXT NOT NULL,
                memory_type TEXT NOT NULL,
                fingerprint TEXT UNIQUE NOT NULL,
                category TEXT NOT NULL DEFAULT 'General',
                file_path TEXT DEFAULT '',
                summary TEXT NOT NULL,
                resolution_note TEXT DEFAULT '',
                confidence REAL DEFAULT 0.8,
                hits INTEGER DEFAULT 1,
                last_cycle INTEGER DEFAULT 0,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_episodic_project_type
            ON episodic_memories (project_key, memory_type, updated_at)
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT DEFAULT 'admin',
                created_at TEXT NOT NULL,
                last_login_at TEXT DEFAULT ''
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS auth_audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                action TEXT NOT NULL,
                ip_address TEXT DEFAULT '',
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
        """)

        cursor.execute("""
            CREATE TABLE IF NOT EXISTS pending_actions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                cycle_num INTEGER DEFAULT 0,
                agent_name TEXT NOT NULL,
                action_type TEXT NOT NULL,
                target TEXT NOT NULL,
                reason TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'pending',
                decided_by TEXT DEFAULT '',
                execution_output TEXT DEFAULT '',
                created_at TEXT NOT NULL,
                decided_at TEXT DEFAULT ''
            )
        """)

        cursor.execute("PRAGMA table_info(findings)")
        existing_cols = {row[1] for row in cursor.fetchall()}
        if "tools_used" not in existing_cols:
            cursor.execute("ALTER TABLE findings ADD COLUMN tools_used TEXT DEFAULT ''")
        if "agent_breakdown" not in existing_cols:
            cursor.execute("ALTER TABLE findings ADD COLUMN agent_breakdown TEXT DEFAULT ''")


def save_finding(
    iteration: int,
    target: str,
    severity: str,
    report: str,
    tools_used: str = "",
    agent_breakdown: str = "",
) -> None:
    with _db_conn() as conn:
        conn.execute(
            """
            INSERT INTO findings (iteration, target, severity, tools_used, agent_breakdown, report, created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                iteration,
                target,
                severity,
                tools_used,
                agent_breakdown,
                report,
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )


def get_recent_findings(limit: int = 30) -> List[Dict]:
    with _db_conn(row_factory=True) as conn:
        cursor = conn.execute("SELECT * FROM findings ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(row) for row in cursor.fetchall()]


# --- Daily Maintenance, Retention & Digest Stats ---

def prune_old_records(retention_days: int = 30) -> Dict[str, int]:
    """Deletes old raw findings and auth logs beyond retention_days to protect VPS disk space."""
    days = max(3, int(retention_days))
    cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    with _db_conn() as conn:
        c1 = conn.execute("DELETE FROM findings WHERE created_at < ?", (cutoff,))
        c2 = conn.execute("DELETE FROM auth_audit_logs WHERE created_at < ?", (cutoff,))
        conn.execute("PRAGMA optimize")
        return {
            "retention_days": days,
            "findings_deleted": int(c1.rowcount or 0),
            "auth_logs_deleted": int(c2.rowcount or 0),
        }


def get_daily_summary_stats() -> Dict[str, Any]:
    """Collects 24-hour executive security metrics for the Daily Digest."""
    since_24h = (datetime.now() - timedelta(hours=24)).strftime("%Y-%m-%d %H:%M:%S")
    with _db_conn() as conn:
        cycles_24h = conn.execute(
            "SELECT COUNT(*) FROM findings WHERE created_at >= ?", (since_24h,)
        ).fetchone()[0]
        open_issues = conn.execute(
            "SELECT COUNT(*) FROM bug_issues WHERE status = 'open'"
        ).fetchone()[0]
        open_high = conn.execute(
            "SELECT COUNT(*) FROM bug_issues WHERE status = 'open' AND severity = 'HIGH'"
        ).fetchone()[0]
        open_medium = conn.execute(
            "SELECT COUNT(*) FROM bug_issues WHERE status = 'open' AND severity = 'MEDIUM'"
        ).fetchone()[0]
        pending_actions = conn.execute(
            "SELECT COUNT(*) FROM pending_actions WHERE status = 'pending'"
        ).fetchone()[0]
        total_patterns = conn.execute(
            "SELECT COUNT(*) FROM learned_patterns"
        ).fetchone()[0]

    return {
        "cycles_24h": int(cycles_24h),
        "open_issues": int(open_issues),
        "open_high": int(open_high),
        "open_medium": int(open_medium),
        "pending_actions": int(pending_actions),
        "total_patterns": int(total_patterns),
    }


# --- Deduplicated Findings, False Positive & Auto-Patch Helpers ---

def compute_finding_fingerprint(file_path: str, title: str, category: str) -> str:
    norm_file = (file_path or "general").strip().lower().replace("\\", "/")
    norm_title = " ".join((title or "").strip().lower().split())
    norm_cat = (category or "general").strip().lower()
    raw = f"{norm_file}|{norm_cat}|{norm_title}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:20]


def upsert_bug_issue(
    title: str,
    category: str,
    severity: str,
    description: str,
    remediation: str,
    file_path: str = "",
    line_number: int = 0,
    cycle_num: int = 0,
) -> Dict[str, Any]:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_title = title.strip()[:160]
    clean_cat = (category or "General").strip()[:60]
    clean_file = (file_path or "").strip().replace("\\", "/")[:200]
    clean_sev = (severity or "MEDIUM").strip().upper()[:16]
    if clean_sev not in ("HIGH", "MEDIUM", "LOW", "INFO"):
        clean_sev = "MEDIUM"

    fp = compute_finding_fingerprint(clean_file, clean_title, clean_cat)

    with _db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, status, occurrences FROM bug_issues WHERE fingerprint = ?",
            (fp,),
        )
        existing = cursor.fetchone()

        if existing:
            issue_id, current_status, occurrences = existing
            new_occ = int(occurrences) + 1

            if current_status == "false_positive":
                cursor.execute(
                    """
                    UPDATE bug_issues
                    SET occurrences = ?, last_cycle = ?, last_seen_at = ?
                    WHERE id = ?
                    """,
                    (new_occ, cycle_num, now, issue_id),
                )
                return {"id": issue_id, "fingerprint": fp, "status": "false_positive", "outcome": "suppressed_fp"}

            if current_status == "resolved":
                cursor.execute(
                    """
                    UPDATE bug_issues
                    SET status = 'open',
                        severity = ?,
                        line_number = ?,
                        description = ?,
                        remediation = ?,
                        occurrences = ?,
                        last_cycle = ?,
                        last_seen_at = ?
                    WHERE id = ?
                    """,
                    (clean_sev, int(line_number or 0), description.strip()[:1200], remediation.strip()[:1200], new_occ, cycle_num, now, issue_id),
                )
                return {"id": issue_id, "fingerprint": fp, "status": "open", "outcome": "regression"}

            cursor.execute(
                """
                UPDATE bug_issues
                SET severity = ?,
                    line_number = CASE WHEN ? > 0 THEN ? ELSE line_number END,
                    occurrences = ?,
                    last_cycle = ?,
                    last_seen_at = ?
                WHERE id = ?
                """,
                (clean_sev, int(line_number or 0), int(line_number or 0), new_occ, cycle_num, now, issue_id),
            )
            return {"id": issue_id, "fingerprint": fp, "status": "open", "outcome": "duplicate"}

        cursor.execute(
            """
            INSERT INTO bug_issues (
                fingerprint, title, category, severity, file_path, line_number,
                description, remediation, status, occurrences,
                first_cycle, last_cycle, first_seen_at, last_seen_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', 1, ?, ?, ?, ?)
            """,
            (
                fp,
                clean_title,
                clean_cat,
                clean_sev,
                clean_file,
                int(line_number or 0),
                description.strip()[:1200],
                remediation.strip()[:1200],
                cycle_num,
                cycle_num,
                now,
                now,
            ),
        )
        return {"id": int(cursor.lastrowid), "fingerprint": fp, "status": "open", "outcome": "new"}


def get_bug_issues(status_filter: Optional[str] = None, limit: int = 50) -> List[Dict]:
    with _db_conn(row_factory=True) as conn:
        if status_filter and status_filter in ("open", "false_positive", "resolved"):
            cursor = conn.execute(
                """
                SELECT * FROM bug_issues
                WHERE status = ?
                ORDER BY last_seen_at DESC, id DESC
                LIMIT ?
                """,
                (status_filter, limit),
            )
        else:
            cursor = conn.execute(
                """
                SELECT * FROM bug_issues
                ORDER BY
                    CASE status WHEN 'open' THEN 0 WHEN 'resolved' THEN 1 ELSE 2 END,
                    CASE severity WHEN 'HIGH' THEN 0 WHEN 'MEDIUM' THEN 1 WHEN 'LOW' THEN 2 ELSE 3 END,
                    last_seen_at DESC
                LIMIT ?
                """,
                (limit,),
            )
        return [dict(row) for row in cursor.fetchall()]


def get_bug_issue_counts() -> Dict[str, int]:
    counts = {"open": 0, "false_positive": 0, "resolved": 0}
    with _db_conn() as conn:
        cursor = conn.execute("SELECT status, COUNT(*) FROM bug_issues GROUP BY status")
        for st, cnt in cursor.fetchall():
            if st in counts:
                counts[st] = int(cnt)
    return counts


def get_bug_issue_by_id(issue_id: int) -> Optional[Dict]:
    with _db_conn(row_factory=True) as conn:
        row = conn.execute("SELECT * FROM bug_issues WHERE id = ?", (issue_id,)).fetchone()
        return dict(row) if row else None


def update_bug_issue_status(issue_id: int, status: str, updated_by: str) -> bool:
    if status not in ("open", "false_positive", "resolved"):
        return False
    with _db_conn() as conn:
        cursor = conn.execute(
            "UPDATE bug_issues SET status = ?, updated_by = ? WHERE id = ?",
            (status, updated_by[:80], issue_id),
        )
        return cursor.rowcount > 0


def save_bug_issue_patch(issue_id: int, patch_diff: str) -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_conn() as conn:
        conn.execute(
            "UPDATE bug_issues SET patch_diff = ?, patch_generated_at = ? WHERE id = ?",
            (patch_diff[:8000], now, issue_id),
        )


def get_false_positive_summaries(limit: int = 20) -> List[Dict]:
    with _db_conn(row_factory=True) as conn:
        cursor = conn.execute(
            """
            SELECT title, category, file_path, line_number
            FROM bug_issues
            WHERE status = 'false_positive'
            ORDER BY last_seen_at DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]


def get_resolved_patched_issues(limit: int = 20) -> List[Dict]:
    """Returns resolved issues or issues with generated/approved patch diffs for episodic memory distillation."""
    with _db_conn(row_factory=True) as conn:
        cursor = conn.execute(
            """
            SELECT id, title, category, severity, file_path, line_number,
                   remediation, status, patch_diff, updated_by, last_seen_at
            FROM bug_issues
            WHERE status = 'resolved' OR TRIM(COALESCE(patch_diff, '')) != ''
            ORDER BY last_seen_at DESC, id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]


# --- Context-Aware Episodic Memory Helpers ---

def normalize_project_key(target_dir: Optional[str] = None) -> str:
    """Derives a stable, normalized project identifier from TARGET_AUDIT_DIR or an explicit key."""
    raw = (target_dir or os.getenv("TARGET_AUDIT_DIR") or "default").strip()
    if not raw:
        return "default"
    try:
        name = Path(raw).name or raw
    except Exception:
        name = raw
    slug = re.sub(r"[^a-z0-9._-]+", "_", name.lower()).strip("_")
    return (slug or "default")[:80]


def compute_episodic_fingerprint(project_key: str, memory_type: str, file_path: str, summary: str) -> str:
    norm_proj = normalize_project_key(project_key)
    norm_type = (memory_type or "audit_lesson").strip().lower()
    norm_file = (file_path or "").strip().lower().replace("\\", "/")
    norm_summary = " ".join((summary or "").strip().lower().split())[:240]
    raw = f"{norm_proj}|{norm_type}|{norm_file}|{norm_summary}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:24]


def upsert_episodic_memory(
    project_key: str,
    memory_type: str,
    summary: str,
    category: str = "General",
    file_path: str = "",
    resolution_note: str = "",
    confidence: float = 0.8,
    cycle_num: int = 0,
) -> Dict[str, Any]:
    """Inserts or reinforces a project-scoped episodic memory entry."""
    clean_summary = (summary or "").strip()[:500]
    if not clean_summary:
        raise ValueError("Episodic memory summary must not be empty.")

    clean_type = (memory_type or "audit_lesson").strip().lower()
    if clean_type not in VALID_EPISODIC_MEMORY_TYPES:
        clean_type = "audit_lesson"

    clean_proj = normalize_project_key(project_key)
    clean_cat = (category or "General").strip()[:60]
    clean_file = (file_path or "").strip().replace("\\", "/")[:200]
    clean_note = (resolution_note or "").strip()[:800]
    clean_conf = round(max(0.1, min(1.0, float(confidence))), 3)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    fp = compute_episodic_fingerprint(clean_proj, clean_type, clean_file, clean_summary)

    with _db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, hits, confidence, resolution_note FROM episodic_memories WHERE fingerprint = ?",
            (fp,),
        )
        existing = cursor.fetchone()
        if existing:
            mem_id, hits, old_conf, old_note = existing
            new_hits = int(hits) + 1
            boosted_conf = round(min(1.0, max(float(old_conf), clean_conf) + 0.05), 3)
            final_note = clean_note or old_note or ""
            cursor.execute(
                """
                UPDATE episodic_memories
                SET category = ?,
                    resolution_note = ?,
                    confidence = ?,
                    hits = ?,
                    last_cycle = ?,
                    updated_at = ?
                WHERE id = ?
                """,
                (clean_cat, final_note[:800], boosted_conf, new_hits, int(cycle_num or 0), now, mem_id),
            )
            return {
                "id": int(mem_id),
                "fingerprint": fp,
                "is_new": False,
                "hits": new_hits,
                "confidence": boosted_conf,
            }

        cursor.execute(
            """
            INSERT INTO episodic_memories (
                project_key, memory_type, fingerprint, category, file_path,
                summary, resolution_note, confidence, hits, last_cycle,
                created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?)
            """,
            (
                clean_proj,
                clean_type,
                fp,
                clean_cat,
                clean_file,
                clean_summary,
                clean_note,
                clean_conf,
                int(cycle_num or 0),
                now,
                now,
            ),
        )
        return {
            "id": int(cursor.lastrowid),
            "fingerprint": fp,
            "is_new": True,
            "hits": 1,
            "confidence": clean_conf,
        }


def get_episodic_memories(
    project_key: Optional[str] = None,
    memory_types: Optional[List[str]] = None,
    limit: int = 20,
) -> List[Dict[str, Any]]:
    """Retrieves project-scoped episodic memories ranked by confidence, reinforcement hits, and recency."""
    safe_limit = max(1, int(limit))
    allowed_types = (
        {t.strip().lower() for t in memory_types if t.strip().lower() in VALID_EPISODIC_MEMORY_TYPES}
        if memory_types
        else set()
    )
    fetch_limit = safe_limit * 5 if allowed_types else safe_limit

    with _db_conn(row_factory=True) as conn:
        if project_key:
            cursor = conn.execute(
                """
                SELECT * FROM episodic_memories
                WHERE project_key = ?
                ORDER BY confidence DESC, hits DESC, updated_at DESC, id DESC
                LIMIT ?
                """,
                (normalize_project_key(project_key), fetch_limit),
            )
        else:
            cursor = conn.execute(
                """
                SELECT * FROM episodic_memories
                ORDER BY confidence DESC, hits DESC, updated_at DESC, id DESC
                LIMIT ?
                """,
                (fetch_limit,),
            )
        rows = [dict(row) for row in cursor.fetchall()]

    if allowed_types:
        rows = [r for r in rows if r.get("memory_type") in allowed_types]
    return rows[:safe_limit]


# --- Learned Patterns Helpers ---

def upsert_pattern(
    pattern_name: str,
    category: str,
    severity: str,
    description: str,
    remediation: str,
    language: str = "any",
    regex_signature: str = "",
) -> bool:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_name = pattern_name.strip()[:120]
    if not clean_name:
        return False

    with _db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute(
            "SELECT id, occurrences, regex_signature FROM learned_patterns WHERE LOWER(pattern_name) = LOWER(?)",
            (clean_name,),
        )
        existing = cursor.fetchone()

        if existing:
            pattern_id, occurrences, old_regex = existing
            final_regex = regex_signature.strip() or old_regex or ""
            cursor.execute(
                """
                UPDATE learned_patterns
                SET category = ?,
                    severity = ?,
                    language = ?,
                    regex_signature = ?,
                    description = ?,
                    remediation = ?,
                    occurrences = ?,
                    last_seen_at = ?
                WHERE id = ?
                """,
                (
                    category.strip()[:60],
                    severity.strip().upper()[:16],
                    language.strip()[:30],
                    final_regex[:300],
                    description.strip()[:800],
                    remediation.strip()[:800],
                    occurrences + 1,
                    now,
                    pattern_id,
                ),
            )
            return False

        cursor.execute(
            """
            INSERT INTO learned_patterns (
                pattern_name, category, severity, language, regex_signature,
                description, remediation, occurrences, first_seen_at, last_seen_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            """,
            (
                clean_name,
                category.strip()[:60],
                severity.strip().upper()[:16],
                language.strip()[:30],
                regex_signature.strip()[:300],
                description.strip()[:800],
                remediation.strip()[:800],
                now,
                now,
            ),
        )
        return True


def get_learned_patterns(limit: int = 50) -> List[Dict]:
    with _db_conn(row_factory=True) as conn:
        cursor = conn.execute(
            """
            SELECT * FROM learned_patterns
            ORDER BY occurrences DESC, last_seen_at DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]


def get_regex_patterns() -> List[Dict]:
    with _db_conn(row_factory=True) as conn:
        cursor = conn.execute(
            """
            SELECT pattern_name, category, severity, regex_signature
            FROM learned_patterns
            WHERE regex_signature IS NOT NULL AND TRIM(regex_signature) != ''
            ORDER BY occurrences DESC
            LIMIT 100
            """
        )
        return [dict(row) for row in cursor.fetchall()]


# --- User & Security Audit Trail Helpers (Phase 3) ---

def get_user_by_username(username: str) -> Optional[Dict]:
    with _db_conn(row_factory=True) as conn:
        row = conn.execute("SELECT * FROM users WHERE username = ?", (username.strip(),)).fetchone()
        return dict(row) if row else None


def count_users() -> int:
    with _db_conn() as conn:
        total = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        return int(total)


def create_user(username: str, password_hash: str, role: str = "admin") -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_conn() as conn:
        conn.execute(
            """
            INSERT INTO users (username, password_hash, role, created_at, last_login_at)
            VALUES (?, ?, ?, ?, '')
            """,
            (username.strip(), password_hash, role, now),
        )


def update_user_last_login(username: str) -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_conn() as conn:
        conn.execute("UPDATE users SET last_login_at = ? WHERE username = ?", (now, username))


def update_user_password(username: str, new_password_hash: str) -> None:
    with _db_conn() as conn:
        conn.execute("UPDATE users SET password_hash = ? WHERE username = ?", (new_password_hash, username))


def log_auth_event(username: str, action: str, ip_address: str, status: str) -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_conn() as conn:
        conn.execute(
            """
            INSERT INTO auth_audit_logs (username, action, ip_address, status, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (username[:80], action[:80], ip_address[:64], status[:40], now),
        )


def get_recent_auth_logs(limit: int = 20) -> List[Dict]:
    with _db_conn(row_factory=True) as conn:
        cursor = conn.execute("SELECT * FROM auth_audit_logs ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(row) for row in cursor.fetchall()]


# --- Human-in-the-Loop Pending Actions Helpers (Phase 5) ---

def create_pending_action(
    action_type: str,
    target: str,
    reason: str,
    severity: str = "HIGH",
    cycle_num: int = 0,
    agent_name: str = "ServerMonitorAgent",
) -> tuple[int, bool]:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_conn() as conn:
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id FROM pending_actions
            WHERE status = 'pending' AND action_type = ? AND target = ?
            """,
            (action_type.strip(), target.strip()),
        )
        existing = cursor.fetchone()
        if existing:
            return int(existing[0]), False

        cursor.execute(
            """
            INSERT INTO pending_actions (
                cycle_num, agent_name, action_type, target, reason, severity, status, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?)
            """,
            (
                cycle_num,
                agent_name[:60],
                action_type.strip()[:40],
                target.strip()[:120],
                reason.strip()[:600],
                severity.strip().upper()[:16],
                now,
            ),
        )
        return int(cursor.lastrowid), True


def get_pending_actions(limit: int = 30) -> List[Dict]:
    with _db_conn(row_factory=True) as conn:
        cursor = conn.execute(
            """
            SELECT * FROM pending_actions
            ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, id DESC
            LIMIT ?
            """,
            (limit,),
        )
        return [dict(row) for row in cursor.fetchall()]


def get_pending_action_by_id(action_id: int) -> Optional[Dict]:
    with _db_conn(row_factory=True) as conn:
        row = conn.execute("SELECT * FROM pending_actions WHERE id = ?", (action_id,)).fetchone()
        return dict(row) if row else None


def update_pending_action_status(
    action_id: int,
    status: str,
    decided_by: str,
    execution_output: str = "",
) -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _db_conn() as conn:
        conn.execute(
            """
            UPDATE pending_actions
            SET status = ?, decided_by = ?, execution_output = ?, decided_at = ?
            WHERE id = ?
            """,
            (status[:30], decided_by[:80], execution_output[:2000], now, action_id),
        )
