import sqlite3
from datetime import datetime
from typing import List, Dict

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
