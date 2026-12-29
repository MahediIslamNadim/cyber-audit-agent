"""RT-10: Continuous Retesting, Remediation Verification & SLA Tracker.

Tracks authorized Red Team findings against severity-based remediation SLAs,
runs non-destructive retest verifications, detects regressions when previously
fixed vulnerabilities reappear, and computes live MTTR and SLA compliance metrics.
"""

from __future__ import annotations

import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from typing import Any, Callable, Dict, Iterator, List, Optional

import database

DEFAULT_SLA_HOURS: Dict[str, int] = {
    "CRITICAL": 24,
    "HIGH": 72,
    "MEDIUM": 336,
    "LOW": 720,
}

ALLOWED_SEVERITIES = frozenset(DEFAULT_SLA_HOURS.keys())
ALLOWED_STATUSES = frozenset({"open", "still_vulnerable", "verified_fixed", "regressed"})

RetestVerifier = Callable[[Dict[str, Any]], Dict[str, Any]]


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _parse_iso(ts: str) -> datetime:
    dt = datetime.fromisoformat(ts)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt


def compute_sla_state(
    sla_due_at: str,
    status: str,
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Evaluate whether a tracked finding has breached its remediation SLA."""
    current = now or _utc_now()
    due_dt = _parse_iso(sla_due_at)
    delta_hours = round((due_dt - current).total_seconds() / 3600.0, 2)
    is_closed = status == "verified_fixed"
    breached = (not is_closed) and (delta_hours < 0)
    return {
        "sla_due_at": sla_due_at,
        "hours_remaining": 0.0 if is_closed else delta_hours,
        "sla_breached": breached,
    }


class RedTeamRetestTracker:
    """SQLite WAL-backed remediation SLA & continuous retest verification engine."""

    def __init__(
        self,
        db_path: Optional[str] = None,
        sla_hours: Optional[Dict[str, int]] = None,
    ) -> None:
        self._explicit_db_path = db_path
        self.sla_hours = dict(sla_hours or DEFAULT_SLA_HOURS)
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
                CREATE TABLE IF NOT EXISTS redteam_retest_items (
                    item_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    finding_ref TEXT DEFAULT '',
                    title TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    target TEXT NOT NULL,
                    mitre_technique TEXT DEFAULT '',
                    verification_criteria TEXT DEFAULT '',
                    status TEXT NOT NULL DEFAULT 'open',
                    retest_count INTEGER NOT NULL DEFAULT 0,
                    regression_count INTEGER NOT NULL DEFAULT 0,
                    sla_due_at TEXT NOT NULL,
                    fixed_at TEXT DEFAULT '',
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS redteam_retest_runs (
                    run_id TEXT PRIMARY KEY,
                    item_id TEXT NOT NULL,
                    tester TEXT NOT NULL,
                    vulnerable INTEGER NOT NULL,
                    previous_status TEXT NOT NULL,
                    new_status TEXT NOT NULL,
                    evidence_note TEXT DEFAULT '',
                    executed_at TEXT NOT NULL,
                    FOREIGN KEY (item_id) REFERENCES redteam_retest_items(item_id)
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_retest_items_engagement
                ON redteam_retest_items (engagement_id, status)
                """
            )
        self._initialized_paths.add(path)

    def register_finding(
        self,
        engagement_id: str,
        title: str,
        severity: str,
        target: str,
        finding_ref: str = "",
        mitre_technique: str = "",
        verification_criteria: str = "",
        created_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Register a Red Team finding with an automatic severity-based SLA deadline."""
        eng = (engagement_id or "").strip()[:100]
        if not eng:
            raise ValueError("engagement_id must not be empty.")

        clean_title = (title or "").strip()[:200]
        if not clean_title:
            raise ValueError("Finding title must not be empty.")

        clean_target = (target or "").strip()[:200]
        if not clean_target:
            raise ValueError("Finding target must not be empty.")

        sev = (severity or "").strip().upper()
        if sev not in ALLOWED_SEVERITIES:
            allowed = ", ".join(sorted(ALLOWED_SEVERITIES))
            raise ValueError(f"Invalid severity '{severity}'. Allowed: {allowed}")

        created_dt = _parse_iso(created_at) if created_at else _utc_now()
        sla_window = self.sla_hours.get(sev, 72)
        due_dt = created_dt + timedelta(hours=sla_window)

        item_id = f"rti-{uuid.uuid4().hex[:12]}"
        created_iso = created_dt.isoformat()
        due_iso = due_dt.isoformat()

        self.init_tables()
        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO redteam_retest_items (
                    item_id, engagement_id, finding_ref, title, severity, target,
                    mitre_technique, verification_criteria, status, retest_count,
                    regression_count, sla_due_at, fixed_at, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 0, ?, '', ?, ?)
                """,
                (
                    item_id,
                    eng,
                    (finding_ref or "").strip()[:80],
                    clean_title,
                    sev,
                    clean_target,
                    (mitre_technique or "").strip().upper()[:32],
                    (verification_criteria or "").strip()[:500],
                    "open",
                    due_iso,
                    created_iso,
                    created_iso,
                ),
            )

        return self.get_finding(item_id) or {}

    def get_finding(self, item_id: str, now: Optional[datetime] = None) -> Optional[Dict[str, Any]]:
        self.init_tables()
        with self._conn() as conn:
            row = conn.execute(
                """
                SELECT item_id, engagement_id, finding_ref, title, severity, target,
                       mitre_technique, verification_criteria, status, retest_count,
                       regression_count, sla_due_at, fixed_at, created_at, updated_at
                FROM redteam_retest_items
                WHERE item_id = ?
                """,
                (item_id,),
            ).fetchone()
            if row is None:
                return None

            runs = conn.execute(
                """
                SELECT run_id, tester, vulnerable, previous_status, new_status,
                       evidence_note, executed_at
                FROM redteam_retest_runs
                WHERE item_id = ?
                ORDER BY executed_at ASC
                """,
                (item_id,),
            ).fetchall()

        data = dict(row)
        data.update(compute_sla_state(row["sla_due_at"], row["status"], now=now))
        data["retest_history"] = [
            {
                "run_id": r["run_id"],
                "tester": r["tester"],
                "vulnerable": bool(r["vulnerable"]),
                "previous_status": r["previous_status"],
                "new_status": r["new_status"],
                "evidence_note": r["evidence_note"],
                "executed_at": r["executed_at"],
            }
            for r in runs
        ]
        return data

    def list_findings(
        self,
        engagement_id: Optional[str] = None,
        status_filter: Optional[str] = None,
        limit: int = 50,
        now: Optional[datetime] = None,
    ) -> List[Dict[str, Any]]:
        self.init_tables()
        safe_limit = max(1, min(int(limit), 200))
        eng = (engagement_id or "").strip()
        st = (status_filter or "").strip().lower()
        if st and st not in ALLOWED_STATUSES:
            raise ValueError(f"Invalid status_filter '{status_filter}'.")

        with self._conn() as conn:
            if eng and st:
                rows = conn.execute(
                    """
                    SELECT item_id, engagement_id, finding_ref, title, severity, target,
                           mitre_technique, verification_criteria, status, retest_count,
                           regression_count, sla_due_at, fixed_at, created_at, updated_at
                    FROM redteam_retest_items
                    WHERE engagement_id = ? AND status = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (eng, st, safe_limit),
                ).fetchall()
            elif eng:
                rows = conn.execute(
                    """
                    SELECT item_id, engagement_id, finding_ref, title, severity, target,
                           mitre_technique, verification_criteria, status, retest_count,
                           regression_count, sla_due_at, fixed_at, created_at, updated_at
                    FROM redteam_retest_items
                    WHERE engagement_id = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (eng, safe_limit),
                ).fetchall()
            elif st:
                rows = conn.execute(
                    """
                    SELECT item_id, engagement_id, finding_ref, title, severity, target,
                           mitre_technique, verification_criteria, status, retest_count,
                           regression_count, sla_due_at, fixed_at, created_at, updated_at
                    FROM redteam_retest_items
                    WHERE status = ?
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (st, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT item_id, engagement_id, finding_ref, title, severity, target,
                           mitre_technique, verification_criteria, status, retest_count,
                           regression_count, sla_due_at, fixed_at, created_at, updated_at
                    FROM redteam_retest_items
                    ORDER BY created_at DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()

        results: List[Dict[str, Any]] = []
        for row in rows:
            item = dict(row)
            item.update(compute_sla_state(row["sla_due_at"], row["status"], now=now))
            results.append(item)
        return results

    def run_retest(
        self,
        item_id: str,
        vulnerable: Optional[bool] = None,
        evidence_note: str = "",
        tester: str = "admin",
        verifier: Optional[RetestVerifier] = None,
        event_bus: Any = None,
        executed_at: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Run or record a retest verification and update fix/regression state."""
        existing = self.get_finding(item_id)
        if existing is None:
            raise LookupError(f"Retest item '{item_id}' not found.")

        if verifier is not None:
            v_res = verifier(existing)
            is_vuln = bool(v_res.get("vulnerable", True))
            note = str(v_res.get("evidence_note") or evidence_note or "").strip()[:1000]
        else:
            if vulnerable is None:
                raise ValueError("Either 'vulnerable' boolean or a 'verifier' callback is required.")
            is_vuln = bool(vulnerable)
            note = (evidence_note or "").strip()[:1000]

        prev_status = existing["status"]
        regression_inc = 0
        if not is_vuln:
            new_status = "verified_fixed"
        elif prev_status == "verified_fixed":
            new_status = "regressed"
            regression_inc = 1
        else:
            new_status = "still_vulnerable"

        run_id = f"rtr-{uuid.uuid4().hex[:12]}"
        exec_iso = _parse_iso(executed_at).isoformat() if executed_at else _utc_now().isoformat()
        clean_tester = (tester or "admin").strip()[:80]
        fixed_at = exec_iso if new_status == "verified_fixed" else (
            "" if new_status == "regressed" else existing["fixed_at"]
        )

        with self._conn() as conn:
            conn.execute(
                """
                INSERT INTO redteam_retest_runs (
                    run_id, item_id, tester, vulnerable, previous_status,
                    new_status, evidence_note, executed_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run_id,
                    item_id,
                    clean_tester,
                    1 if is_vuln else 0,
                    prev_status,
                    new_status,
                    note,
                    exec_iso,
                ),
            )
            conn.execute(
                """
                UPDATE redteam_retest_items
                SET status = ?,
                    retest_count = retest_count + 1,
                    regression_count = regression_count + ?,
                    fixed_at = ?,
                    updated_at = ?
                WHERE item_id = ?
                """,
                (new_status, regression_inc, fixed_at, exec_iso, item_id),
            )

        updated = self.get_finding(item_id) or {}

        if event_bus is not None and hasattr(event_bus, "emit"):
            if new_status == "regressed":
                ev_type, level = "redteam_finding_regressed", "warning"
            elif new_status == "verified_fixed":
                ev_type, level = "redteam_finding_verified_fixed", "success"
            else:
                ev_type, level = "redteam_retest_recorded", "info"

            event_bus.emit(
                event_type=ev_type,
                source="RedTeamRetestTracker",
                message=f"Retest {run_id} for '{updated.get('title', item_id)}': {prev_status} -> {new_status}",
                level=level,
                meta={
                    "item_id": item_id,
                    "run_id": run_id,
                    "previous_status": prev_status,
                    "new_status": new_status,
                },
            )

        return updated

    def get_sla_summary(
        self,
        engagement_id: Optional[str] = None,
        now: Optional[datetime] = None,
    ) -> Dict[str, Any]:
        """Compute live SLA compliance %, MTTR (hours), and regression metrics."""
        items = self.list_findings(engagement_id=engagement_id, limit=200, now=now)
        total = len(items)
        status_counts: Dict[str, int] = {s: 0 for s in sorted(ALLOWED_STATUSES)}
        breached_items: List[str] = []
        total_regressions = 0
        remediation_durations: List[float] = []

        for item in items:
            st = item["status"]
            status_counts[st] = status_counts.get(st, 0) + 1
            total_regressions += int(item.get("regression_count", 0))
            if item.get("sla_breached"):
                breached_items.append(item["item_id"])
            if st == "verified_fixed" and item.get("fixed_at"):
                dur_h = (
                    _parse_iso(item["fixed_at"]) - _parse_iso(item["created_at"])
                ).total_seconds() / 3600.0
                if dur_h >= 0:
                    remediation_durations.append(dur_h)

        sla_compliance_pct = (
            round(((total - len(breached_items)) / total) * 100.0, 1) if total else 100.0
        )
        mttr_hours = (
            round(sum(remediation_durations) / len(remediation_durations), 2)
            if remediation_durations
            else None
        )

        return {
            "engagement_id": engagement_id or "all",
            "total_findings": total,
            "status_counts": status_counts,
            "sla_breached_count": len(breached_items),
            "sla_breached_item_ids": breached_items,
            "sla_compliance_pct": sla_compliance_pct,
            "total_regressions": total_regressions,
            "mttr_hours": mttr_hours,
        }
