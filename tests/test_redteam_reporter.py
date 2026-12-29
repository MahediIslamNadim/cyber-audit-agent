"""Offline pytest suite for RT-6 Executive Red Team Report Generator & Console UI."""

from fastapi.testclient import TestClient

import main as app_main
from redteam_reporter import (
    build_redteam_report_data,
    render_redteam_html,
    render_redteam_markdown,
)


def _sample_issues():
    return [
        {
            "id": 1,
            "title": "Unauthenticated SQL Injection <script>alert(1)</script>",
            "severity": "CRITICAL",
            "status": "open",
            "file_path": "api/search.py",
            "occurrences": 4,
            "remediation": "Use parameterized SQL queries.",
        },
        {
            "id": 2,
            "title": "Missing Content-Security-Policy header",
            "severity": "MEDIUM",
            "status": "open",
            "file_path": "main.py",
            "occurrences": 2,
        },
        {
            "id": 3,
            "title": "Resolved legacy debug flag",
            "severity": "LOW",
            "status": "resolved",
            "file_path": "config.py",
            "occurrences": 1,
        },
    ]


def test_build_redteam_report_data_risk_posture_roadmap_and_integrity():
    report = build_redteam_report_data(
        engagement_name="Q4 Production Red Team",
        target_scope="*.staging.example.com",
        assessor="lead-redteamer",
        executive_notes="Scoped to staging API and VPS edge.",
        issues=_sample_issues(),
        pending_actions=[{"id": 10, "status": "pending"}, {"id": 11, "status": "approved"}],
    )

    summary = report["executive_summary"]
    assert summary["risk_rating"] == "CRITICAL"
    assert summary["risk_score"] >= 32
    assert summary["total_issues"] == 3
    assert summary["open_issues"] == 2
    assert summary["resolved_issues"] == 1
    assert summary["pending_hitl_actions"] == 1
    assert summary["open_severity_counts"]["CRITICAL"] == 1
    assert summary["open_severity_counts"]["MEDIUM"] == 1

    # Top open findings sorted CRITICAL before MEDIUM
    assert report["top_open_findings"][0]["severity"] == "CRITICAL"
    assert len(report["remediation_roadmap"]["immediate_24h"]) == 1
    assert len(report["remediation_roadmap"]["short_term_7d"]) == 1

    # SHA-256 integrity digest present and 64 hex chars
    digest = report["integrity"]["report_sha256"]
    assert len(digest) == 64


def test_render_markdown_and_xss_safe_html():
    report = build_redteam_report_data(
        engagement_name="XSS Safety Check <b>Title</b>",
        target_scope="staging.example.com",
        assessor="auditor",
        executive_notes="Note with <img src=x onerror=alert(1)>",
        issues=_sample_issues(),
    )

    md = render_redteam_markdown(report)
    assert "# XSS Safety Check" in md
    assert "## Prioritized Remediation Roadmap" in md
    assert report["integrity"]["report_sha256"] in md

    html_doc = render_redteam_html(report)
    assert "<!DOCTYPE html>" in html_doc
    assert "@media print" in html_doc
    # Dynamic user/finding inputs MUST be strictly HTML-escaped
    assert "<script>alert(1)</script>" not in html_doc
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_doc
    assert "<img src=x onerror=alert(1)>" not in html_doc
    assert "&lt;img src=x onerror=alert(1)&gt;" in html_doc


def test_redteam_console_page_and_report_api_endpoints(monkeypatch):
    client = TestClient(app_main.app)

    # 1. Unauthenticated /redteam redirects to /login; API returns 401
    redir = client.get("/redteam", follow_redirects=False)
    assert redir.status_code == 302
    assert redir.headers["location"] == "/login"
    assert client.get("/api/redteam/report/summary").status_code == 401

    # Override auth and DB queries for offline tests
    app_main.app.dependency_overrides[app_main.require_auth] = lambda: {
        "username": "redteam-lead",
        "role": "admin",
    }
    monkeypatch.setattr(
        app_main, "get_optional_user", lambda request: {"username": "redteam-lead", "role": "admin"}
    )
    monkeypatch.setattr(app_main, "get_bug_issues", lambda limit=100: _sample_issues())
    monkeypatch.setattr(app_main, "get_pending_actions", lambda limit=50: [])
    monkeypatch.setattr(app_main, "log_auth_event", lambda *args, **kwargs: None)

    try:
        # 2. Authenticated /redteam console page renders HTML
        page = client.get("/redteam")
        assert page.status_code == 200
        assert "Red Team Operations Console" in page.text

        # 3. Live summary endpoint
        summary_resp = client.get("/api/redteam/report/summary")
        assert summary_resp.status_code == 200
        assert summary_resp.json()["executive_summary"]["open_issues"] == 2

        # 4. Export Markdown, HTML, JSON
        md_resp = client.post(
            "/api/redteam/report/export",
            json={"engagement_name": "VPS Audit", "format": "markdown"},
        )
        assert md_resp.status_code == 200
        assert "text/markdown" in md_resp.headers["content-type"]
        assert "# VPS Audit" in md_resp.text

        html_resp = client.post(
            "/api/redteam/report/export",
            json={"engagement_name": "VPS Audit", "format": "html"},
        )
        assert html_resp.status_code == 200
        assert "text/html" in html_resp.headers["content-type"]
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_resp.text

        json_resp = client.post(
            "/api/redteam/report/export",
            json={"engagement_name": "VPS Audit", "format": "json"},
        )
        assert json_resp.status_code == 200
        assert json_resp.json()["engagement"]["name"] == "VPS Audit"

        # 5. Unsupported format -> 400
        bad_resp = client.post(
            "/api/redteam/report/export",
            json={"format": "exe"},
        )
        assert bad_resp.status_code == 400
    finally:
        app_main.app.dependency_overrides.clear()
