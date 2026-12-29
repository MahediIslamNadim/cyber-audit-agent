"""Offline pytest suite for RT-14 Threat Modeling & Compliance Gap Mapper."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

import auth
import database
import main as app_main
from redteam_compliance_mapper import (
    RedTeamComplianceMapper,
    list_supported_frameworks,
    map_findings_to_compliance,
)


SAMPLE_FINDINGS = [
    {
        "finding_id": "RT-001",
        "title": "SQL Injection in Billing Search",
        "category": "sql_injection",
        "severity": "CRITICAL",
        "status": "open",
    },
    {
        "finding_id": "RT-002",
        "title": "Indirect Prompt Injection in Support Agent",
        "category": "prompt_injection",
        "severity": "HIGH",
        "status": "open",
    },
    {
        "finding_id": "RT-003",
        "title": "Hardcoded API Token in Deployment Script",
        "category": "secret_exposure",
        "severity": "CRITICAL",
        "status": "open",
    },
    {
        "finding_id": "RT-004",
        "title": "Expired TLS Certificate on Staging",
        "category": "tls_weakness",
        "severity": "MEDIUM",
        "status": "resolved",
    },
]


def test_stride_and_multi_framework_mapping():
    meta = list_supported_frameworks()
    assert "NIST_CSF_2" in meta["frameworks"]
    assert "ISO_27001_2022" in meta["frameworks"]
    assert len(meta["stride_categories"]) == 6

    report = map_findings_to_compliance(SAMPLE_FINDINGS)
    assert report["finding_count"] == 4
    assert report["open_gap_count"] == 3
    assert report["resolved_count"] == 1
    assert report["stride_breakdown"]["Tampering"]["open_count"] == 1
    assert report["stride_breakdown"]["Elevation of Privilege"]["open_count"] == 1
    assert report["stride_breakdown"]["Information Disclosure"]["open_count"] == 1
    assert report["stride_breakdown"]["Information Disclosure"]["resolved_count"] == 1

    # 2 CRITICAL (44) + 1 HIGH (14) = 58 penalty -> readiness 42 -> SIGNIFICANT_GAPS
    assert report["overall_readiness_score"] == 42
    assert report["audit_posture"] == "SIGNIFICANT_GAPS"
    assert len(report["priority_controls"]) > 0
    assert report["framework_gaps"]["NIST_CSF_2"]["impacted_control_count"] >= 3


def test_all_resolved_findings_yield_audit_ready():
    report = map_findings_to_compliance(
        [
            {
                "finding_id": "RT-010",
                "title": "Weak JWT Secret",
                "category": "broken_auth",
                "severity": "HIGH",
                "status": "resolved",
            }
        ],
        frameworks=["SOC2", "OWASP_ASVS_4"],
    )
    assert report["open_gap_count"] == 0
    assert report["overall_readiness_score"] == 100
    assert report["audit_posture"] == "AUDIT_READY"
    assert report["frameworks"] == ["SOC2", "OWASP_ASVS_4"]


def test_compliance_mapper_validation_errors():
    with pytest.raises(ValueError, match="At least one finding"):
        map_findings_to_compliance([])

    with pytest.raises(ValueError, match="Unsupported framework"):
        map_findings_to_compliance(SAMPLE_FINDINGS, frameworks=["HIPAA_UNKNOWN"])

    with pytest.raises(ValueError, match="Invalid severity"):
        map_findings_to_compliance([{"title": "Bad Sev", "severity": "EXTREME"}])

    with pytest.raises(ValueError, match="non-empty title"):
        map_findings_to_compliance([{"title": "  ", "severity": "LOW"}])


def test_persistence_event_bus_and_fastapi_endpoints(tmp_path, monkeypatch):
    db_file = str(tmp_path / "rt14_comp.db")
    monkeypatch.setattr(database, "DB_NAME", db_file)
    database.init_db()

    emitted = []

    class DummyBus:
        def emit_sync(self, **kwargs):
            emitted.append(kwargs)

    mapper = RedTeamComplianceMapper(event_bus=DummyBus())
    stored = mapper.assess_and_store(
        engagement_id="ENG-COMP-01",
        title="Q4 Production Compliance Gap Review",
        findings=SAMPLE_FINDINGS,
        created_by="analyst",
    )
    assert stored["assessment_id"].startswith("comp-")
    assert len(emitted) == 1
    assert emitted[0]["event_type"] == "redteam_compliance_gap_alert"

    # FastAPI endpoints
    token = auth.create_access_token("nadim_admin", "admin")
    headers = {"Authorization": f"Bearer {token}"}
    client = TestClient(app_main.app)

    assert client.get("/api/redteam/compliance/frameworks").status_code == 401

    fw_resp = client.get("/api/redteam/compliance/frameworks", headers=headers)
    assert fw_resp.status_code == 200
    assert "NIST_CSF_2" in fw_resp.json()["frameworks"]

    bad_resp = client.post(
        "/api/redteam/compliance/assessments",
        headers=headers,
        json={"engagement_id": "ENG-API", "title": "Empty", "findings": []},
    )
    assert bad_resp.status_code == 400

    create_resp = client.post(
        "/api/redteam/compliance/assessments",
        headers=headers,
        json={
            "engagement_id": "ENG-API",
            "title": "API Compliance Assessment",
            "findings": SAMPLE_FINDINGS,
            "frameworks": ["NIST_CSF_2", "SOC2"],
        },
    )
    assert create_resp.status_code == 200
    aid = create_resp.json()["assessment_id"]

    list_resp = client.get(
        "/api/redteam/compliance/assessments?engagement_id=ENG-API",
        headers=headers,
    )
    assert list_resp.status_code == 200
    assert list_resp.json()["count"] == 1

    detail_resp = client.get(f"/api/redteam/compliance/assessments/{aid}", headers=headers)
    assert detail_resp.status_code == 200
    assert detail_resp.json()["open_gap_count"] == 3

    assert client.get("/api/redteam/compliance/assessments/comp-missing", headers=headers).status_code == 404
