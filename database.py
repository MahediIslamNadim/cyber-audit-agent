import hashlib
import sqlite3
from datetime import datetime
from typing import Any, Dict, List, Optional

DB_NAME = "audit_reports.db"


def init_db() -> None:
    conn = sqlite3.connect(DB_NAME)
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

    # Safe schema migrations for existing SQLite databases
    cursor.execute("PRAGMA table_info(findings)")
    existing_cols = {row[1] for row in cursor.fetchall()}
    if "tools_used" not in existing_cols:
        cursor.execute("ALTER TABLE findings ADD COLUMN tools_used TEXT DEFAULT ''")
    if "agent_breakdown" not in existing_cols:
        cursor.execute("ALTER TABLE findings ADD COLUMN agent_breakdown TEXT DEFAULT ''")

    conn.commit()
    conn.close()


def save_finding(
    iteration: int,
    target: str,
    severity: str,
    report: str,
    tools_used: str = "",
    agent_breakdown: str = "",
) -> None:
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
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
    conn.commit()
    conn.close()


def get_recent_findings(limit: int = 30) -> List[Dict]:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM findings ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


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
    """
    Deduplicates findings via deterministic SHA-256 fingerprint hash.
    Handles:
      - 'new': brand-new finding
      - 'duplicate': already open, increments occurrences
      - 'suppressed_fp': previously marked false_positive (suppressed from alerts)
      - 'regression': previously resolved, reappeared -> automatically reopened
    """
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_title = title.strip()[:160]
    clean_cat = (category or "General").strip()[:60]
    clean_file = (file_path or "").strip().replace("\\", "/")[:200]
    clean_sev = (severity or "MEDIUM").strip().upper()[:16]
    if clean_sev not in ("HIGH", "MEDIUM", "LOW", "INFO"):
        clean_sev = "MEDIUM"

    fp = compute_finding_fingerprint(clean_file, clean_title, clean_cat)

    conn = sqlite3.connect(DB_NAME)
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
            conn.commit()
            conn.close()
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
            conn.commit()
            conn.close()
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
        conn.commit()
        conn.close()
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
    issue_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return {"id": int(issue_id), "fingerprint": fp, "status": "open", "outcome": "new"}


def get_bug_issues(status_filter: Optional[str] = None, limit: int = 50) -> List[Dict]:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    if status_filter and status_filter in ("open", "false_positive", "resolved"):
        cursor.execute(
            """
            SELECT * FROM bug_issues
            WHERE status = ?
            ORDER BY last_seen_at DESC, id DESC
            LIMIT ?
            """,
            (status_filter, limit),
        )
    else:
        cursor.execute(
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
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_bug_issue_counts() -> Dict[str, int]:
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT status, COUNT(*) FROM bug_issues GROUP BY status")
    counts = {"open": 0, "false_positive": 0, "resolved": 0}
    for st, cnt in cursor.fetchall():
        if st in counts:
            counts[st] = int(cnt)
    conn.close()
    return counts


def get_bug_issue_by_id(issue_id: int) -> Optional[Dict]:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM bug_issues WHERE id = ?", (issue_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None


def update_bug_issue_status(issue_id: int, status: str, updated_by: str) -> bool:
    if status not in ("open", "false_positive", "resolved"):
        return False
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE bug_issues SET status = ?, updated_by = ? WHERE id = ?",
        (status, updated_by[:80], issue_id),
    )
    changed = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return changed


def save_bug_issue_patch(issue_id: int, patch_diff: str) -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE bug_issues SET patch_diff = ?, patch_generated_at = ? WHERE id = ?",
        (patch_diff[:8000], now, issue_id),
    )
    conn.commit()
    conn.close()


def get_false_positive_summaries(limit: int = 20) -> List[Dict]:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT title, category, file_path, line_number
        FROM bug_issues
        WHERE status = 'false_positive'
        ORDER BY last_seen_at DESC
        LIMIT ?
        """,
        (limit,),
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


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
    """Inserts a newly learned bug pattern or reinforces an existing one. Returns True if new."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    clean_name = pattern_name.strip()[:120]
    if not clean_name:
        return False

    conn = sqlite3.connect(DB_NAME)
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
        conn.commit()
        conn.close()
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
    conn.commit()
    conn.close()
    return True


def get_learned_patterns(limit: int = 50) -> List[Dict]:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT * FROM learned_patterns
        ORDER BY occurrences DESC, last_seen_at DESC
        LIMIT ?
        """,
        (limit,),
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_regex_patterns() -> List[Dict]:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT pattern_name, category, severity, regex_signature
        FROM learned_patterns
        WHERE regex_signature IS NOT NULL AND TRIM(regex_signature) != ''
        ORDER BY occurrences DESC
        LIMIT 100
        """
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


# --- User & Security Audit Trail Helpers (Phase 3) ---

def get_user_by_username(username: str) -> Optional[Dict]:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users WHERE username = ?", (username.strip(),))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None


def count_users() -> int:
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM users")
    total = cursor.fetchone()[0]
    conn.close()
    return int(total)


def create_user(username: str, password_hash: str, role: str = "admin") -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO users (username, password_hash, role, created_at, last_login_at)
        VALUES (?, ?, ?, ?, '')
        """,
        (username.strip(), password_hash, role, now),
    )
    conn.commit()
    conn.close()


def update_user_last_login(username: str) -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET last_login_at = ? WHERE username = ?", (now, username))
    conn.commit()
    conn.close()


def update_user_password(username: str, new_password_hash: str) -> None:
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute("UPDATE users SET password_hash = ? WHERE username = ?", (new_password_hash, username))
    conn.commit()
    conn.close()


def log_auth_event(username: str, action: str, ip_address: str, status: str) -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO auth_audit_logs (username, action, ip_address, status, created_at)
        VALUES (?, ?, ?, ?, ?)
        """,
        (username[:80], action[:80], ip_address[:64], status[:40], now),
    )
    conn.commit()
    conn.close()


def get_recent_auth_logs(limit: int = 20) -> List[Dict]:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM auth_audit_logs ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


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
    conn = sqlite3.connect(DB_NAME)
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
        conn.close()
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
    action_id = cursor.lastrowid
    conn.commit()
    conn.close()
    return int(action_id), True


def get_pending_actions(limit: int = 30) -> List[Dict]:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute(
        """
        SELECT * FROM pending_actions
        ORDER BY CASE WHEN status = 'pending' THEN 0 ELSE 1 END, id DESC
        LIMIT ?
        """,
        (limit,),
    )
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows


def get_pending_action_by_id(action_id: int) -> Optional[Dict]:
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM pending_actions WHERE id = ?", (action_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None


def update_pending_action_status(
    action_id: int,
    status: str,
    decided_by: str,
    execution_output: str = "",
) -> None:
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        """
        UPDATE pending_actions
        SET status = ?, decided_by = ?, execution_output = ?, decided_at = ?
        WHERE id = ?
        """,
        (status[:30], decided_by[:80], execution_output[:2000], now, action_id),
    )
    conn.commit()
    conn.close()
