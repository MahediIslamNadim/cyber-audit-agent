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
            report TEXT NOT NULL,
            created_at TEXT NOT NULL
        )
    """)

    # Migration safety for existing databases created before tools_used column existed
    cursor.execute("PRAGMA table_info(findings)")
    existing_cols = {row[1] for row in cursor.fetchall()}
    if "tools_used" not in existing_cols:
        cursor.execute("ALTER TABLE findings ADD COLUMN tools_used TEXT DEFAULT ''")

    conn.commit()
    conn.close()


def save_finding(
    iteration: int,
    target: str,
    severity: str,
    report: str,
    tools_used: str = "",
) -> None:
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()
    cursor.execute(
        """
        INSERT INTO findings (iteration, target, severity, tools_used, report, created_at)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            iteration,
            target,
            severity,
            tools_used,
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
