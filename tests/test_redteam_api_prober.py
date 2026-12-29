"""Offline pytest suite for RT-16 Web API & AuthZ Security Prober (OWASP API Top 10)."""

from __future__ import annotations

from fastapi.testclient import TestClient

import auth
import database
import main as app_main
from redteam_api_prober import (
    audit_openapi_schema,
    evaluate_http_probe,
    get_api_probe_summary,
    list_api_probe_findings,
    persist_api_probe_run,
)


def test_openapi_schema_audit_detects_owasp_api_top10_flaws(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_NAME", str(tmp_path / "api_probe_unit.db"))
    database.init_db()

    sample_spec = {
        "openapi": "3.1.0",
        "info": {"title": "Target Service", "version": "1.0.0"},
        "paths": {
            "/api/admin/config": {
                "post": {
                    "summary": "Update admin config",
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/UserUpdate"}
                            }
                        }
                    },
                }
            },
            "/api/orders/{order_id}": {
                "get": {
                    "summary": "Get order by ID",
                }
            },
            "/api/users": {
                "get": {
                    "summary": "List all users",
                    "security": [{"bearerAuth": []}],
                    "parameters": [],
                }
            },
            "/health": {
                "get": {"summary": "Health check"},
            },
        },
        "components": {
            "schemas": {
                "UserUpdate": {
                    "type": "object",
                    "properties": {
                        "display_name": {"type": "string"},
                        "role": {"type": "string"},
                        "is_admin": {"type": "boolean"},
                    },
                }
            }
        },
    }

    result = audit_openapi_schema(sample_spec, target_label="target_service")
    assert result["endpoints_checked"] == 4
    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert "api2_unauthenticated_mutation" in rule_ids
    assert "api5_unprotected_privileged_route" in rule_ids
    assert "api3_mass_assignment_risk" in rule_ids
    assert "api1_bola_unauthenticated_object_id" in rule_ids
    assert "api4_unbounded_collection" in rule_ids

    # Persist twice to confirm deduplication
    persist_api_probe_run(
        target_label=result["target_label"],
        mode=result["mode"],
        endpoints_checked=result["endpoints_checked"],
        findings=result["findings"],
        actor="tester",
    )
    persist_api_probe_run(
        target_label=result["target_label"],
        mode=result["mode"],
        endpoints_checked=result["endpoints_checked"],
        findings=result["findings"],
        actor="tester",
    )
    stored = list_api_probe_findings(limit=20)
    assert len(stored) == len(result["findings"])
    assert all(item["occurrences"] == 2 for item in stored)


def test_http_probe_evaluator_and_fastapi_endpoints(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_NAME", str(tmp_path / "api_probe_http.db"))
    database.init_db()

    # Direct evaluator check: CORS misconfig, missing headers, traceback leak, unauth + BFLA
    probe_findings = evaluate_http_probe(
        url="https://target.example.com/api/admin/users",
        method="GET",
        status_code=500,
        headers={
            "Access-Control-Allow-Origin": "https://evil.example",
            "Access-Control-Allow-Credentials": "true",
        },
        body="Traceback (most recent call last):\n  File '/home/ubuntu/app.py', line 10",
        origin_sent="https://evil.example",
        unauth_status_code=200,
        low_priv_status_code=200,
        is_privileged_endpoint=True,
    )
    probe_rules = {f["rule_id"] for f in probe_findings}
    assert "api8_cors_credentials_misconfig" in probe_rules
    assert "api8_missing_strict_transport_security" in probe_rules
    assert "api8_missing_content_security_policy" in probe_rules
    assert "api8_info_leak_python_traceback" in probe_rules
    assert "api8_info_leak_internal_path" in probe_rules
    assert "api2_unauth_access_confirmed" in probe_rules
    assert "api5_bfla_confirmed" in probe_rules

    # FastAPI endpoints (401 without JWT, 200 with JWT)
    client = TestClient(app_main.app)
    assert client.get("/api/redteam/api-probe/summary").status_code == 401

    token = auth.create_access_token("nadim_admin", "admin")
    headers = {"Authorization": f"Bearer {token}"}

    # Self-audit app.openapi()
    self_resp = client.post(
        "/api/redteam/api-probe/audit-schema",
        headers=headers,
        json={"target_label": "cyber_audit_self"},
    )
    assert self_resp.status_code == 200
    assert self_resp.json()["endpoints_checked"] >= 10

    # Evaluate HTTP probe via API
    eval_resp = client.post(
        "/api/redteam/api-probe/evaluate",
        headers=headers,
        json={
            "url": "https://vps.example.com/api/config",
            "method": "POST",
            "status_code": 200,
            "headers": {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Credentials": "true"},
            "unauth_status_code": 200,
            "is_privileged_endpoint": True,
            "low_priv_status_code": 200,
        },
    )
    assert eval_resp.status_code == 200
    assert eval_resp.json()["severity_counts"]["CRITICAL"] >= 2

    # List & update finding status
    list_resp = client.get(
        "/api/redteam/api-probe/findings?severity_filter=CRITICAL",
        headers=headers,
    )
    assert list_resp.status_code == 200
    finding_id = list_resp.json()["findings"][0]["id"]

    upd_resp = client.post(
        f"/api/redteam/api-probe/findings/{finding_id}/status",
        headers=headers,
        json={"status": "mitigated"},
    )
    assert upd_resp.status_code == 200
    assert upd_resp.json()["status"] == "mitigated"

    summary = get_api_probe_summary()
    assert summary["by_status"]["mitigated"] == 1
    assert summary["total_tracked"] >= 2

    summary_resp = client.get("/api/redteam/api-probe/summary", headers=headers)
    assert summary_resp.status_code == 200
    assert summary_resp.json()["total_tracked"] >= 2
