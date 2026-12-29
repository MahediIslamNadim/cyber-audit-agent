"""RT-11: Attack Surface Drift Monitor & Asset Baseline Diff Engine.

Tracks point-in-time attack surface snapshots (ports, endpoints, subdomains,
security headers, TLS expiry) per authorized engagement/target, detects
configuration drift against prior baselines, scores drift risk, and persists
full history in SQLite WAL mode using only the Python standard library.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Dict, Iterator, List, Optional

import database

HIGH_RISK_PORTS = frozenset({23, 2375, 3306, 5432, 6379, 9200, 11211, 27017})
MEDIUM_RISK_PORTS = frozenset({21, 22, 25, 8080, 8443, 9000})

SENSITIVE_ENDPOINT_PREFIXES = (
    "/.env",
    "/.git",
    "/admin",
    "/debug",
    "/graphql",
    "/metrics",
    "/swagger",
    "/openapi",
    "/phpinfo",
    "/actuator",
)

CRITICAL_SECURITY_HEADERS = frozenset(
    {
        "content-security-policy",
        "strict-transport-security",
        "x-frame-options",
        "x-content-type-options",
    }
)

_SEVERITY_WEIGHT = {
    "CRITICAL": 35,
    "HIGH": 20,
    "MEDIUM": 10,
    "LOW": 5,
    "INFO": 0,
}
_SEVERITY_ORDER = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def _normalize_snapshot(
    ports: Optional[List[int]] = None,
    endpoints: Optional[List[str]] = None,
    subdomains: Optional[List[str]] = None,
    security_headers: Optional[Dict[str, str]] = None,
    tls_days_remaining: Optional[int] = None,
    services: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    clean_ports: List[int] = []
    for p in ports or []:
        port_int = int(p)
        if port_int < 1 or port_int > 65535:
            raise ValueError(f"Invalid TCP/UDP port number: {port_int}")
        clean_ports.append(port_int)
    clean_ports = sorted(set(clean_ports))

    clean_endpoints = sorted(
        {str(ep).strip() for ep in (endpoints or []) if str(ep).strip()}
    )
    clean_subdomains = sorted(
        {str(sd).strip().lower() for sd in (subdomains or []) if str(sd).strip()}
    )
    clean_headers = {
        str(k).strip().lower(): str(v).strip()
        for k, v in (security_headers or {}).items()
        if str(k).strip()
    }
    clean_services = {
        str(k).strip(): str(v).strip()
        for k, v in (services or {}).items()
        if str(k).strip()
    }

    tls_val: Optional[int] = None
    if tls_days_remaining is not None:
        tls_val = int(tls_days_remaining)

    return {
        "ports": clean_ports,
        "endpoints": clean_endpoints,
        "subdomains": clean_subdomains,
        "security_headers": clean_headers,
        "tls_days_remaining": tls_val,
        "services": clean_services,
    }


def _snapshot_digest(normalized: Dict[str, Any]) -> str:
    payload = json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def compute_surface_drift(
    baseline: Dict[str, Any],
    current: Dict[str, Any],
) -> Dict[str, Any]:
    """Compare a current normalized attack-surface snapshot against a baseline."""
    changes: List[Dict[str, Any]] = []

    base_ports = set(baseline.get("ports") or [])
    curr_ports = set(current.get("ports") or [])
    for p in sorted(curr_ports - base_ports):
        if p in HIGH_RISK_PORTS:
            sev = "CRITICAL"
            detail = f"High-risk datastore/management port {p} newly exposed"
        elif p in MEDIUM_RISK_PORTS:
            sev = "HIGH"
            detail = f"Sensitive administrative/service port {p} newly exposed"
        else:
            sev = "MEDIUM"
            detail = f"New listening port {p} exposed"
        changes.append({"category": "port_added", "item": str(p), "severity": sev, "detail": detail})

    for p in sorted(base_ports - curr_ports):
        changes.append(
            {
                "category": "port_removed",
                "item": str(p),
                "severity": "INFO",
                "detail": f"Previously exposed port {p} is no longer open",
            }
        )

    base_eps = set(baseline.get("endpoints") or [])
    curr_eps = set(current.get("endpoints") or [])
    for ep in sorted(curr_eps - base_eps):
        ep_low = ep.lower()
        sev = "HIGH" if any(ep_low.startswith(pref) for pref in SENSITIVE_ENDPOINT_PREFIXES) else "LOW"
        changes.append(
            {
                "category": "endpoint_added",
                "item": ep,
                "severity": sev,
                "detail": f"New endpoint discovered: {ep}",
            }
        )

    base_subs = set(baseline.get("subdomains") or [])
    curr_subs = set(current.get("subdomains") or [])
    for sd in sorted(curr_subs - base_subs):
        changes.append(
            {
                "category": "subdomain_added",
                "item": sd,
                "severity": "MEDIUM",
                "detail": f"New subdomain detected in attack surface: {sd}",
            }
        )

    base_hdrs = {k.lower(): v for k, v in (baseline.get("security_headers") or {}).items()}
    curr_hdrs = {k.lower(): v for k, v in (current.get("security_headers") or {}).items()}
    for hdr in sorted(set(base_hdrs.keys()) - set(curr_hdrs.keys())):
        sev = "HIGH" if hdr in CRITICAL_SECURITY_HEADERS else "MEDIUM"
        changes.append(
            {
                "category": "security_header_removed",
                "item": hdr,
                "severity": sev,
                "detail": f"Security header '{hdr}' was dropped from HTTP responses",
            }
        )

    tls_days = current.get("tls_days_remaining")
    base_tls = baseline.get("tls_days_remaining")
    if tls_days is not None and (base_tls is None or tls_days < base_tls or tls_days <= 14):
        if tls_days <= 7:
            changes.append(
                {
                    "category": "tls_expiry_risk",
                    "item": f"{tls_days}d",
                    "severity": "CRITICAL",
                    "detail": f"TLS certificate expires in {tls_days} days (critical renewal window)",
                }
            )
        elif tls_days <= 14:
            changes.append(
                {
                    "category": "tls_expiry_risk",
                    "item": f"{tls_days}d",
                    "severity": "HIGH",
                    "detail": f"TLS certificate expires in {tls_days} days",
                }
            )
        elif tls_days <= 30 and (base_tls is None or base_tls > 30):
            changes.append(
                {
                    "category": "tls_expiry_risk",
                    "item": f"{tls_days}d",
                    "severity": "MEDIUM",
                    "detail": f"TLS certificate entered 30-day renewal window ({tls_days} days left)",
                }
            )

    risk_score = min(100, sum(_SEVERITY_WEIGHT.get(c["severity"], 0) for c in changes))
    highest = "INFO"
    for c in changes:
        if _SEVERITY_ORDER[c["severity"]] > _SEVERITY_ORDER[highest]:
            highest = c["severity"]

    return {
        "drift_detected": len(changes) > 0,
        "change_count": len(changes),
        "risk_score": risk_score,
        "highest_severity": highest if changes else "NONE",
        "changes": changes,
    }


class RedTeamSurfaceDriftMonitor:
    """SQLite WAL-backed attack surface baseline and drift monitor."""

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
                CREATE TABLE IF NOT EXISTS redteam_surface_snapshots (
                    snapshot_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    snapshot_json TEXT NOT NULL,
                    snapshot_sha256 TEXT NOT NULL,
                    recorded_by TEXT NOT NULL,
                    created_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS redteam_surface_drifts (
                    drift_id TEXT PRIMARY KEY,
                    engagement_id TEXT NOT NULL,
                    target TEXT NOT NULL,
                    baseline_snapshot_id TEXT NOT NULL,
                    current_snapshot_id TEXT NOT NULL,
                    highest_severity TEXT NOT NULL,
                    risk_score INTEGER NOT NULL,
                    change_count INTEGER NOT NULL,
                    changes_json TEXT NOT NULL,
                    detected_at TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE INDEX IF NOT EXISTS idx_surface_snapshots_eng_target
                ON redteam_surface_snapshots (engagement_id, target, created_at)
                """
            )
        self._initialized_paths.add(path)

    def record_snapshot(
        self,
        engagement_id: str,
        target: str,
        ports: Optional[List[int]] = None,
        endpoints: Optional[List[str]] = None,
        subdomains: Optional[List[str]] = None,
        security_headers: Optional[Dict[str, str]] = None,
        tls_days_remaining: Optional[int] = None,
        services: Optional[Dict[str, str]] = None,
        recorded_by: str = "admin",
        event_bus: Any = None,
    ) -> Dict[str, Any]:
        """Store a new surface snapshot and automatically diff against the latest baseline."""
        eng = (engagement_id or "").strip()[:100]
        if not eng:
            raise ValueError("engagement_id must not be empty.")

        clean_target = (target or "").strip().lower()[:200]
        if not clean_target:
            raise ValueError("target must not be empty.")

        normalized = _normalize_snapshot(
            ports=ports,
            endpoints=endpoints,
            subdomains=subdomains,
            security_headers=security_headers,
            tls_days_remaining=tls_days_remaining,
            services=services,
        )
        digest = _snapshot_digest(normalized)
        snapshot_id = f"snp-{uuid.uuid4().hex[:12]}"
        created_at = datetime.now(timezone.utc).isoformat()
        actor = (recorded_by or "admin").strip()[:80]

        self.init_tables()
        drift_record: Optional[Dict[str, Any]] = None

        with self._conn() as conn:
            prev_row = conn.execute(
                """
                SELECT snapshot_id, snapshot_json
                FROM redteam_surface_snapshots
                WHERE engagement_id = ? AND target = ?
                ORDER BY rowid DESC
                LIMIT 1
                """,
                (eng, clean_target),
            ).fetchone()

            conn.execute(
                """
                INSERT INTO redteam_surface_snapshots (
                    snapshot_id, engagement_id, target, snapshot_json,
                    snapshot_sha256, recorded_by, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    snapshot_id,
                    eng,
                    clean_target,
                    json.dumps(normalized, sort_keys=True),
                    digest,
                    actor,
                    created_at,
                ),
            )

            if prev_row is not None:
                prev_data = json.loads(prev_row["snapshot_json"])
                diff = compute_surface_drift(prev_data, normalized)
                if diff["drift_detected"]:
                    drift_id = f"drf-{uuid.uuid4().hex[:12]}"
                    conn.execute(
                        """
                        INSERT INTO redteam_surface_drifts (
                            drift_id, engagement_id, target, baseline_snapshot_id,
                            current_snapshot_id, highest_severity, risk_score,
                            change_count, changes_json, detected_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            drift_id,
                            eng,
                            clean_target,
                            prev_row["snapshot_id"],
                            snapshot_id,
                            diff["highest_severity"],
                            diff["risk_score"],
                            diff["change_count"],
                            json.dumps(diff["changes"]),
                            created_at,
                        ),
                    )
                    drift_record = {
                        "drift_id": drift_id,
                        "engagement_id": eng,
                        "target": clean_target,
                        "baseline_snapshot_id": prev_row["snapshot_id"],
                        "current_snapshot_id": snapshot_id,
                        **diff,
                        "detected_at": created_at,
                    }

        if drift_record is not None and event_bus is not None and hasattr(event_bus, "emit"):
            lvl = "warning" if drift_record["highest_severity"] in {"CRITICAL", "HIGH"} else "info"
            event_bus.emit(
                event_type="redteam_surface_drift_detected",
                source="RedTeamSurfaceDriftMonitor",
                message=(
                    f"Surface drift detected on {clean_target} "
                    f"({drift_record['change_count']} changes, max={drift_record['highest_severity']})"
                ),
                level=lvl,
                meta={
                    "drift_id": drift_record["drift_id"],
                    "engagement_id": eng,
                    "target": clean_target,
                    "risk_score": drift_record["risk_score"],
                },
            )

        return {
            "snapshot_id": snapshot_id,
            "engagement_id": eng,
            "target": clean_target,
            "snapshot": normalized,
            "snapshot_sha256": digest,
            "recorded_by": actor,
            "created_at": created_at,
            "drift": drift_record,
        }

    def list_snapshots(
        self,
        engagement_id: Optional[str] = None,
        target: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        self.init_tables()
        safe_limit = max(1, min(int(limit), 200))
        eng = (engagement_id or "").strip()
        tgt = (target or "").strip().lower()

        with self._conn() as conn:
            if eng and tgt:
                rows = conn.execute(
                    """
                    SELECT snapshot_id, engagement_id, target, snapshot_json,
                           snapshot_sha256, recorded_by, created_at
                    FROM redteam_surface_snapshots
                    WHERE engagement_id = ? AND target = ?
                    ORDER BY rowid DESC
                    LIMIT ?
                    """,
                    (eng, tgt, safe_limit),
                ).fetchall()
            elif eng:
                rows = conn.execute(
                    """
                    SELECT snapshot_id, engagement_id, target, snapshot_json,
                           snapshot_sha256, recorded_by, created_at
                    FROM redteam_surface_snapshots
                    WHERE engagement_id = ?
                    ORDER BY rowid DESC
                    LIMIT ?
                    """,
                    (eng, safe_limit),
                ).fetchall()
            elif tgt:
                rows = conn.execute(
                    """
                    SELECT snapshot_id, engagement_id, target, snapshot_json,
                           snapshot_sha256, recorded_by, created_at
                    FROM redteam_surface_snapshots
                    WHERE target = ?
                    ORDER BY rowid DESC
                    LIMIT ?
                    """,
                    (tgt, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT snapshot_id, engagement_id, target, snapshot_json,
                           snapshot_sha256, recorded_by, created_at
                    FROM redteam_surface_snapshots
                    ORDER BY rowid DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()

        return [
            {
                "snapshot_id": r["snapshot_id"],
                "engagement_id": r["engagement_id"],
                "target": r["target"],
                "snapshot": json.loads(r["snapshot_json"]),
                "snapshot_sha256": r["snapshot_sha256"],
                "recorded_by": r["recorded_by"],
                "created_at": r["created_at"],
            }
            for r in rows
        ]

    def list_drifts(
        self,
        engagement_id: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        self.init_tables()
        safe_limit = max(1, min(int(limit), 200))
        eng = (engagement_id or "").strip()

        with self._conn() as conn:
            if eng:
                rows = conn.execute(
                    """
                    SELECT drift_id, engagement_id, target, baseline_snapshot_id,
                           current_snapshot_id, highest_severity, risk_score,
                           change_count, changes_json, detected_at
                    FROM redteam_surface_drifts
                    WHERE engagement_id = ?
                    ORDER BY rowid DESC
                    LIMIT ?
                    """,
                    (eng, safe_limit),
                ).fetchall()
            else:
                rows = conn.execute(
                    """
                    SELECT drift_id, engagement_id, target, baseline_snapshot_id,
                           current_snapshot_id, highest_severity, risk_score,
                           change_count, changes_json, detected_at
                    FROM redteam_surface_drifts
                    ORDER BY rowid DESC
                    LIMIT ?
                    """,
                    (safe_limit,),
                ).fetchall()

        return [
            {
                "drift_id": r["drift_id"],
                "engagement_id": r["engagement_id"],
                "target": r["target"],
                "baseline_snapshot_id": r["baseline_snapshot_id"],
                "current_snapshot_id": r["current_snapshot_id"],
                "highest_severity": r["highest_severity"],
                "risk_score": r["risk_score"],
                "change_count": r["change_count"],
                "changes": json.loads(r["changes_json"]),
                "detected_at": r["detected_at"],
            }
            for r in rows
        ]

    def get_summary(self, engagement_id: Optional[str] = None) -> Dict[str, Any]:
        snapshots = self.list_snapshots(engagement_id=engagement_id, limit=200)
        drifts = self.list_drifts(engagement_id=engagement_id, limit=200)
        targets = sorted({s["target"] for s in snapshots})
        critical_drifts = sum(1 for d in drifts if d["highest_severity"] == "CRITICAL")
        high_drifts = sum(1 for d in drifts if d["highest_severity"] == "HIGH")
        return {
            "engagement_id": engagement_id or "all",
            "monitored_targets_count": len(targets),
            "monitored_targets": targets,
            "total_snapshots": len(snapshots),
            "total_drifts": len(drifts),
            "critical_drifts": critical_drifts,
            "high_drifts": high_drifts,
        }
