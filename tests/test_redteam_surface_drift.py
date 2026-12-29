"""Offline pytest suite for RT-11 Attack Surface Drift Monitor & Asset Baseline Diff Engine."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import database
import main
from auth import COOKIE_NAME, create_access_token
from redteam_surface_drift import RedTeamSurfaceDriftMonitor, compute_surface_drift


def test_compute_surface_drift_scoring_and_categories():
    baseline = {
        "ports": [80, 443],
        "endpoints": ["/health", "/login"],
        "subdomains": ["app.example.com"],
        "security_headers": {
            "strict-transport-security": "max-age=31536000",
            "x-frame-options": "DENY",
        },
        "tls_days_remaining": 60,
    }

    # Identical snapshot -> no drift
    clean = compute_surface_drift(baseline, baseline)
    assert clean["drift_detected"] is False
    assert clean["risk_score"] == 0
    assert clean["highest_severity"] == "NONE"

    # Drifted snapshot: Redis 6379 exposed, /debug added, HSTS dropped, TLS expires in 5 days
    drifted_snapshot = {
        "ports": [80, 443, 6379],
        "endpoints": ["/health", "/login", "/debug"],
        "subdomains": ["app.example.com", "dev.example.com"],
        "security_headers": {"x-frame-options": "DENY"},
        "tls_days_remaining": 5,
    }
    diff = compute_surface_drift(baseline, drifted_snapshot)
    assert diff["drift_detected"] is True
    assert diff["highest_severity"] == "CRITICAL"
    assert diff["risk_score"] >= 80
    categories = {c["category"] for c in diff["changes"]}
    assert {
        "port_added",
        "endpoint_added",
        "subdomain_added",
        "security_header_removed",
        "tls_expiry_risk",
    }.issubset(categories)


def test_surface_drift_persistence_and_event_bus(tmp_path):
    monitor = RedTeamSurfaceDriftMonitor(db_path=str(tmp_path / "rt11_drift.db"))
    emitted = []

    class _DummyBus:
        def emit(self, **kwargs):
            emitted.append(kwargs)

    # First snapshot establishes baseline (no drift)
    s1 = monitor.record_snapshot(
        engagement_id="eng-easm-01",
        target="staging.example.com",
        ports=[443],
        endpoints=["/health"],
        security_headers={"content-security-policy": "default-src 'self'"},
        tls_days_remaining=45,
        recorded_by="nadim",
        event_bus=_DummyBus(),
    )
    assert s1["drift"] is None
    assert len(s1["snapshot_sha256"]) == 64
    assert len(emitted) == 0

    # Second snapshot exposes MySQL 3306 & drops CSP -> CRITICAL drift recorded
    s2 = monitor.record_snapshot(
        engagement_id="eng-easm-01",
        target="staging.example.com",
        ports=[443, 3306],
        endpoints=["/health", "/.env"],
        security_headers={},
        tls_days_remaining=45,
        recorded_by="nadim",
        event_bus=_DummyBus(),
    )
    assert s2["drift"] is not None
    assert s2["drift"]["highest_severity"] == "CRITICAL"
    assert len(emitted) == 1
    assert emitted[0]["event_type"] == "redteam_surface_drift_detected"

    summary = monitor.get_summary(engagement_id="eng-easm-01")
    assert summary["total_snapshots"] == 2
    assert summary["total_drifts"] == 1
    assert summary["critical_drifts"] == 1
    assert summary["monitored_targets"] == ["staging.example.com"]


def test_surface_drift_validation_errors(tmp_path):
    monitor = RedTeamSurfaceDriftMonitor(db_path=str(tmp_path / "rt11_err.db"))
    with pytest.raises(ValueError):
        monitor.record_snapshot("", "example.com", ports=[443])
    with pytest.raises(ValueError):
        monitor.record_snapshot("eng-1", "", ports=[443])
    with pytest.raises(ValueError):
        monitor.record_snapshot("eng-1", "example.com", ports=[70000])


def test_redteam_surface_drift_api_endpoints(tmp_path, monkeypatch):
    test_db = str(tmp_path / "api_rt11.db")
    monkeypatch.setattr(database, "DB_NAME", test_db)
    database.init_db()
    main.redteam_surface_drift._initialized_paths.clear()

    client = TestClient(main.app)

    # Unauthenticated -> 401
    assert client.get("/api/redteam/surface/snapshots").status_code == 401
    assert client.get("/api/redteam/surface/drifts").status_code == 401
    assert client.get("/api/redteam/surface/summary").status_code == 401

    token = create_access_token("admin", "admin")
    client.cookies.set(COOKIE_NAME, token)

    # Invalid port -> 400
    bad = client.post(
        "/api/redteam/surface/snapshots",
        json={"engagement_id": "eng-api-11", "target": "vps.example.com", "ports": [99999]},
    )
    assert bad.status_code == 400

    # Baseline snapshot -> 200 (drift=None)
    r1 = client.post(
        "/api/redteam/surface/snapshots",
        json={
            "engagement_id": "eng-api-11",
            "target": "vps.example.com",
            "ports": [443],
            "security_headers": {"x-frame-options": "DENY"},
            "tls_days_remaining": 40,
        },
    )
    assert r1.status_code == 200
    assert r1.json()["snapshot"]["drift"] is None

    # Drifted snapshot -> 200 (drift detected)
    r2 = client.post(
        "/api/redteam/surface/snapshots",
        json={
            "engagement_id": "eng-api-11",
            "target": "vps.example.com",
            "ports": [443, 6379],
            "security_headers": {},
            "tls_days_remaining": 10,
        },
    )
    assert r2.status_code == 200
    drift = r2.json()["snapshot"]["drift"]
    assert drift is not None
    assert drift["highest_severity"] == "CRITICAL"

    # List snapshots, drifts & summary
    snaps = client.get("/api/redteam/surface/snapshots", params={"engagement_id": "eng-api-11"})
    assert snaps.status_code == 200
    assert snaps.json()["count"] == 2

    drifts = client.get("/api/redteam/surface/drifts", params={"engagement_id": "eng-api-11"})
    assert drifts.status_code == 200
    assert drifts.json()["count"] == 1

    summary = client.get("/api/redteam/surface/summary", params={"engagement_id": "eng-api-11"})
    assert summary.status_code == 200
    assert summary.json()["critical_drifts"] == 1
