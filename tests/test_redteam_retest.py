"""Offline pytest suite for RT-10 Continuous Retesting, Remediation Verification & SLA Tracker."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest
from fastapi.testclient import TestClient

import database
import main
from auth import COOKIE_NAME, create_access_token
from redteam_retest import RedTeamRetestTracker


def test_sla_deadline_and_breach_detection(tmp_path):
    tracker = RedTeamRetestTracker(db_path=str(tmp_path / "rt10_sla.db"))
    now = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)

    # CRITICAL finding created 30h ago -> 24h SLA breached by 6h
    overdue_created = (now - timedelta(hours=30)).isoformat()
    overdue = tracker.register_finding(
        engagement_id="eng-sla-01",
        title="Unauthenticated Admin Route",
        severity="CRITICAL",
        target="api.example.com",
        created_at=overdue_created,
    )
    fetched_overdue = tracker.get_finding(overdue["item_id"], now=now)
    assert fetched_overdue is not None
    assert fetched_overdue["sla_breached"] is True
    assert fetched_overdue["hours_remaining"] == pytest.approx(-6.0, abs=0.05)

    # HIGH finding created 10h ago -> 72h SLA still has 62h left
    fresh_created = (now - timedelta(hours=10)).isoformat()
    fresh = tracker.register_finding(
        engagement_id="eng-sla-01",
        title="Missing CSP Header",
        severity="HIGH",
        target="app.example.com",
        created_at=fresh_created,
    )
    fetched_fresh = tracker.get_finding(fresh["item_id"], now=now)
    assert fetched_fresh is not None
    assert fetched_fresh["sla_breached"] is False
    assert fetched_fresh["hours_remaining"] == pytest.approx(62.0, abs=0.05)

    summary = tracker.get_sla_summary(engagement_id="eng-sla-01", now=now)
    assert summary["total_findings"] == 2
    assert summary["sla_breached_count"] == 1
    assert summary["sla_compliance_pct"] == 50.0


def test_retest_lifecycle_fix_regression_and_mttr(tmp_path):
    tracker = RedTeamRetestTracker(db_path=str(tmp_path / "rt10_life.db"))
    t0 = datetime(2026, 12, 29, 0, 0, tzinfo=timezone.utc)
    emitted = []

    class _DummyBus:
        def emit(self, **kwargs):
            emitted.append(kwargs)

    item = tracker.register_finding(
        engagement_id="eng-retest-01",
        title="Dotfile .env Accessible via Nginx",
        severity="CRITICAL",
        target="staging.example.com",
        mitre_technique="T1552.001",
        created_at=t0.isoformat(),
    )

    # 1. First retest: still vulnerable
    r1 = tracker.run_retest(
        item["item_id"],
        vulnerable=True,
        evidence_note="GET /.env still returned 200",
        tester="nadim",
        event_bus=_DummyBus(),
        executed_at=(t0 + timedelta(hours=4)).isoformat(),
    )
    assert r1["status"] == "still_vulnerable"
    assert r1["retest_count"] == 1
    assert r1["regression_count"] == 0

    # 2. Second retest via callable verifier: verified fixed after 12h
    r2 = tracker.run_retest(
        item["item_id"],
        verifier=lambda _: {"vulnerable": False, "evidence_note": "Nginx now returns 404"},
        tester="nadim",
        event_bus=_DummyBus(),
        executed_at=(t0 + timedelta(hours=12)).isoformat(),
    )
    assert r2["status"] == "verified_fixed"
    assert r2["retest_count"] == 2
    assert r2["sla_breached"] is False

    summary_fixed = tracker.get_sla_summary(
        engagement_id="eng-retest-01",
        now=t0 + timedelta(hours=40),
    )
    assert summary_fixed["mttr_hours"] == pytest.approx(12.0, abs=0.05)
    assert summary_fixed["sla_compliance_pct"] == 100.0

    # 3. Third retest: vulnerability reappears -> regressed!
    r3 = tracker.run_retest(
        item["item_id"],
        vulnerable=True,
        evidence_note="Config overwrite re-exposed /.env",
        tester="nadim",
        event_bus=_DummyBus(),
        executed_at=(t0 + timedelta(hours=20)).isoformat(),
    )
    assert r3["status"] == "regressed"
    assert r3["retest_count"] == 3
    assert r3["regression_count"] == 1
    assert len(r3["retest_history"]) == 3

    event_types = [e["event_type"] for e in emitted]
    assert event_types == [
        "redteam_retest_recorded",
        "redteam_finding_verified_fixed",
        "redteam_finding_regressed",
    ]


def test_retest_validation_errors(tmp_path):
    tracker = RedTeamRetestTracker(db_path=str(tmp_path / "rt10_err.db"))
    with pytest.raises(ValueError):
        tracker.register_finding("", "Title", "HIGH", "example.com")
    with pytest.raises(ValueError):
        tracker.register_finding("eng-1", "Title", "SUPER_DUPER", "example.com")
    with pytest.raises(LookupError):
        tracker.run_retest("rti-doesnotexist", vulnerable=False)


def test_redteam_retest_api_endpoints(tmp_path, monkeypatch):
    test_db = str(tmp_path / "api_rt10.db")
    monkeypatch.setattr(database, "DB_NAME", test_db)
    database.init_db()
    main.redteam_retest._initialized_paths.clear()

    client = TestClient(main.app)

    # Unauthenticated -> 401
    assert client.get("/api/redteam/retest/findings").status_code == 401
    assert client.get("/api/redteam/retest/sla-summary").status_code == 401

    token = create_access_token("admin", "admin")
    client.cookies.set(COOKIE_NAME, token)

    # Invalid severity -> 400
    bad = client.post(
        "/api/redteam/retest/findings",
        json={
            "engagement_id": "eng-api-10",
            "title": "Weak SSH",
            "severity": "EXTREME",
            "target": "vps.example.com",
        },
    )
    assert bad.status_code == 400

    # Register finding -> 200
    reg = client.post(
        "/api/redteam/retest/findings",
        json={
            "engagement_id": "eng-api-10",
            "title": "SSH PasswordAuthentication Enabled",
            "severity": "HIGH",
            "target": "vps.example.com",
            "mitre_technique": "T1021.004",
        },
    )
    assert reg.status_code == 200
    item_id = reg.json()["finding"]["item_id"]

    # List findings
    listed = client.get("/api/redteam/retest/findings", params={"engagement_id": "eng-api-10"})
    assert listed.status_code == 200
    assert listed.json()["count"] == 1

    # Verify unknown finding -> 404
    missing = client.post(
        "/api/redteam/retest/findings/rti-missing/verify",
        json={"vulnerable": False, "evidence_note": "Fixed"},
    )
    assert missing.status_code == 404

    # Verify fix -> 200
    fixed = client.post(
        f"/api/redteam/retest/findings/{item_id}/verify",
        json={"vulnerable": False, "evidence_note": "PasswordAuthentication set to no"},
    )
    assert fixed.status_code == 200
    assert fixed.json()["finding"]["status"] == "verified_fixed"

    # SLA summary endpoint -> 200
    sla = client.get("/api/redteam/retest/sla-summary", params={"engagement_id": "eng-api-10"})
    assert sla.status_code == 200
    sla_data = sla.json()
    assert sla_data["total_findings"] == 1
    assert sla_data["status_counts"]["verified_fixed"] == 1
    assert sla_data["sla_compliance_pct"] == 100.0
