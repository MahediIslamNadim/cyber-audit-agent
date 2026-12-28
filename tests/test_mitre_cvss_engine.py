"""Offline pytest suite for RT-3 MITRE ATT&CK / ATLAS Tagger & CVSS v3.1 Engine."""

import pytest
from fastapi.testclient import TestClient

import main as app_main
from mitre_cvss_engine import (
    build_attack_matrix_summary,
    calculate_cvss_v31,
    calculate_exploitability_priority,
    enrich_finding,
    enrich_findings_batch,
    tag_mitre_attack,
)


def test_cvss_v31_official_reference_vectors():
    # Classic unauthenticated network RCE (Scope Unchanged) -> 9.8 CRITICAL
    rce = calculate_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    assert rce.base_score == 9.8
    assert rce.severity == "CRITICAL"
    assert rce.vector == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"

    # Scope Changed with PR:L (tests scope-dependent PR weight 0.68) -> 9.9 CRITICAL
    sc = calculate_cvss_v31("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H")
    assert sc.base_score == 9.9
    assert sc.severity == "CRITICAL"
    assert sc.vector.startswith("CVSS:3.1/")

    # Classic Reflected XSS (Scope Changed, UI:R) -> 6.1 MEDIUM
    xss = calculate_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N")
    assert xss.base_score == 6.1
    assert xss.severity == "MEDIUM"

    # Zero CIA impact -> 0.0 NONE
    none_res = calculate_cvss_v31("CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:N/I:N/A:N")
    assert none_res.base_score == 0.0
    assert none_res.severity == "NONE"

    # Malformed / unsupported vectors raise ValueError
    with pytest.raises(ValueError, match="Unsupported CVSS version"):
        calculate_cvss_v31("CVSS:4.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")

    with pytest.raises(ValueError, match="Missing required CVSS v3.1"):
        calculate_cvss_v31("CVSS:3.1/AV:N/AC:L")

    with pytest.raises(ValueError, match="Invalid AV value"):
        calculate_cvss_v31("CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")


def test_mitre_attack_and_atlas_tagging():
    sqli_tags = tag_mitre_attack(
        title="SQL Injection in login endpoint",
        description="Unsanitized user input passed to query.",
        cwe="CWE-89",
    )
    assert any(t["technique_id"] == "T1190" and t["confidence"] == "HIGH" for t in sqli_tags)

    imds_tags = tag_mitre_attack(
        title="SSRF reaching AWS IMDS",
        description="Request reached http://169.254.169.254/latest/meta-data/",
    )
    tids = {t["technique_id"] for t in imds_tags}
    assert "T1552.005" in tids
    assert "T1190" in tids

    secret_tags = tag_mitre_attack(
        title="Exposed .env file with hardcoded API key",
        description="Publicly readable .env leaks AWS_SECRET.",
    )
    assert any(t["technique_id"] == "T1552.001" for t in secret_tags)

    tls_tags = tag_mitre_attack(
        title="Weak TLSv1.0 protocol and missing HSTS",
        description="Server negotiates deprecated TLSv1.0.",
    )
    assert any(t["technique_id"] == "T1557" for t in tls_tags)

    atlas_tags = tag_mitre_attack(
        title="Indirect Prompt Injection in audit logs",
        description="Untrusted input contains 'ignore previous instructions'.",
    )
    assert any(
        t["technique_id"] == "AML.T0051" and t["framework"] == "ATLAS"
        for t in atlas_tags
    )


def test_exploitability_priority_and_batch_matrix_summary():
    base_cvss = calculate_cvss_v31("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    prio_internal = calculate_exploitability_priority(base_cvss)
    prio_exposed_kev = calculate_exploitability_priority(
        base_cvss,
        internet_facing=True,
        known_exploited=True,
        poc_available=True,
    )
    assert prio_exposed_kev["score"] > prio_internal["score"]
    assert prio_exposed_kev["score"] <= 100
    assert prio_exposed_kev["tier"] == "P0-IMMEDIATE"
    assert len(prio_exposed_kev["modifiers"]) == 3

    # Enrich batch with mixed explicit and inferred CVSS vectors
    enriched = enrich_findings_batch(
        [
            {
                "title": "Missing HSTS header",
                "description": "Strict-Transport-Security header not set.",
                "severity": "LOW",
            },
            {
                "title": "Unauthenticated SQL Injection",
                "description": "CWE-89 in /api/search",
                "severity": "HIGH",
                "internet_facing": True,
                "known_exploited": True,
            },
            {
                "title": "Exposed .env secret leak",
                "description": "Public .env returns bearer token",
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            },
        ]
    )
    # Highest exploitability priority must be sorted first
    assert enriched[0]["title"] == "Unauthenticated SQL Injection"
    assert enriched[0]["cvss"]["vector_source"] == "inferred_from_mitre"
    assert any(f["cvss"]["vector_source"] == "explicit" for f in enriched)

    matrix = build_attack_matrix_summary(enriched)
    assert matrix["total_findings"] == 3
    assert matrix["max_cvss"] == 9.8
    assert matrix["severity_distribution"]["CRITICAL"] >= 1
    assert any(t["tactic"] == "Initial Access" for t in matrix["tactics"])
    assert any(t["technique_id"] == "T1552.001" for t in matrix["techniques"])


def test_mitre_cvss_api_endpoints_auth_and_scoring(monkeypatch):
    client = TestClient(app_main.app)

    # Unauthenticated requests must be rejected
    unauth = client.post(
        "/api/redteam/cvss/score",
        json={"vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
    )
    assert unauth.status_code == 401

    # Override auth dependency for deterministic offline endpoint tests
    app_main.app.dependency_overrides[app_main.require_auth] = lambda: {
        "username": "redteam-tester",
        "role": "admin",
    }
    monkeypatch.setattr(app_main, "log_auth_event", lambda *args, **kwargs: None)
    monkeypatch.setattr(
        app_main,
        "get_bug_issues",
        lambda limit=50: [
            {
                "id": 1,
                "title": "Command injection via shell=True",
                "description": "subprocess called with shell=True",
                "severity": "HIGH",
                "category": "CodeAuditAgent",
            }
        ],
    )

    try:
        # 1. Valid CVSS scoring
        ok_cvss = client.post(
            "/api/redteam/cvss/score",
            json={
                "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "internet_facing": True,
                "known_exploited": True,
            },
        )
        assert ok_cvss.status_code == 200
        data = ok_cvss.json()
        assert data["cvss"]["base_score"] == 9.8
        assert data["exploitability_priority"]["tier"] == "P0-IMMEDIATE"

        # 2. Invalid CVSS vector -> 400
        bad_cvss = client.post(
            "/api/redteam/cvss/score",
            json={"vector": "INVALID_VECTOR"},
        )
        assert bad_cvss.status_code == 400

        # 3. Findings enrichment endpoint
        enrich_resp = client.post(
            "/api/redteam/findings/enrich",
            json={
                "findings": [
                    {
                        "title": "Reflected XSS in search query",
                        "description": "CWE-79 cross-site scripting",
                        "severity": "MEDIUM",
                    }
                ]
            },
        )
        assert enrich_resp.status_code == 200
        payload = enrich_resp.json()
        assert payload["matrix_summary"]["total_findings"] == 1
        assert payload["findings"][0]["mitre_attack"][0]["technique_id"] == "T1189"

        # 4. Live MITRE ATT&CK matrix summary endpoint
        matrix_resp = client.get("/api/redteam/mitre/matrix")
        assert matrix_resp.status_code == 200
        matrix_data = matrix_resp.json()
        assert matrix_data["matrix_summary"]["total_findings"] == 1
        assert any(
            t["technique_id"] == "T1059"
            for t in matrix_data["matrix_summary"]["techniques"]
        )
    finally:
        app_main.app.dependency_overrides.clear()


def test_enrich_finding_severity_fallback_without_mitre_match():
    res = enrich_finding(
        {
            "title": "Unclassified custom logic issue",
            "description": "Business rule mismatch in billing workflow.",
            "severity": "LOW",
        }
    )
    assert res["mitre_attack"] == []
    assert res["cvss"]["vector_source"] == "inferred_from_severity"
    assert res["cvss"]["severity"] == "LOW"
