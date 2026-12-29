"""Offline pytest suite for RT-9 Detection Engineering & SIEM / Sigma Rule Generator."""

from __future__ import annotations

import pytest
import yaml
from fastapi.testclient import TestClient

import database
import main
from auth import COOKIE_NAME, create_access_token
from redteam_detection_rules import (
    DETECTION_BLUEPRINTS,
    RedTeamDetectionStore,
    generate_sigma_rule,
)


def test_sigma_rule_generation_and_yaml_safety():
    # Include YAML-sensitive characters to verify safe serialization
    malicious_title = "API Auth Bypass: {untrusted}: [test]\n!!python/object/apply:os.system ['id']"
    result = generate_sigma_rule(
        finding_title=malicious_title,
        mitre_technique="T1190",
        severity="critical",
        description="Unauthenticated access probe detected on /api/admin",
        indicators=["/api/internal/debug", "X-Bypass: true"],
        author="nadim",
    )

    parsed = yaml.safe_load(result["sigma_yaml"])
    assert isinstance(parsed, dict)
    assert parsed["level"] == "critical"
    assert parsed["status"] == "experimental"
    assert "attack.t1190" in parsed["tags"]
    assert "attack.initial-access" in parsed["tags"]
    assert parsed["detection"]["condition"] == "selection or selection_indicators"
    assert "/api/internal/debug" in parsed["detection"]["selection_indicators"]["raw_payload|contains"]
    assert len(result["rule_sha256"]) == 64
    assert "limit_req_zone" in result["vps_snippet"]


def test_mitre_atlas_and_vps_blueprints_and_fallback():
    assert len(DETECTION_BLUEPRINTS) >= 8

    atlas_rule = generate_sigma_rule(
        finding_title="Indirect Prompt Injection via Code Comment",
        mitre_technique="AML.T0051",
        severity="high",
    )
    parsed_atlas = yaml.safe_load(atlas_rule["sigma_yaml"])
    assert "atlas.aml.t0051" in parsed_atlas["tags"]
    assert "atlas.initial-access" in parsed_atlas["tags"]
    assert atlas_rule["vps_snippet_type"] == "llm_guardrail_policy"

    ssh_rule = generate_sigma_rule(
        finding_title="SSH Root Login Attempt",
        mitre_technique="T1021.004",
        severity="medium",
    )
    assert "PermitRootLogin no" in ssh_rule["vps_snippet"]

    fallback_rule = generate_sigma_rule(
        finding_title="Custom Unknown Technique",
        mitre_technique="T9999",
        severity="low",
    )
    assert fallback_rule["vps_snippet_type"] == "generic_audit_alert"

    with pytest.raises(ValueError):
        generate_sigma_rule("", "T1190", "high")

    with pytest.raises(ValueError):
        generate_sigma_rule("Valid Title", "T1190", "ultra_extreme")


def test_detection_store_persistence_and_sigma_bundle_export(tmp_path):
    store = RedTeamDetectionStore(db_path=str(tmp_path / "rt9_detections.db"))
    emitted = []

    class _DummyBus:
        def emit(self, **kwargs):
            emitted.append(kwargs)

    r1 = store.generate_and_save(
        finding_title="Dotfile .env Exposure",
        mitre_technique="T1552.001",
        severity="critical",
        engagement_id="eng-purple-01",
        created_by="nadim",
        event_bus=_DummyBus(),
    )
    r2 = store.generate_and_save(
        finding_title="Sudoers NOPASSWD Escalation",
        mitre_technique="T1548.003",
        severity="high",
        engagement_id="eng-purple-01",
        created_by="nadim",
        event_bus=_DummyBus(),
    )

    assert len(emitted) == 2
    assert emitted[0]["event_type"] == "redteam_detection_generated"

    fetched = store.get_rule(r1["rule_id"])
    assert fetched is not None
    assert fetched["rule_sha256"] == r1["rule_sha256"]

    listed = store.list_rules(engagement_id="eng-purple-01")
    assert len(listed) == 2
    assert {r["rule_id"] for r in listed} == {r1["rule_id"], r2["rule_id"]}

    bundle_yaml = store.export_sigma_bundle(engagement_id="eng-purple-01")
    docs = list(yaml.safe_load_all(bundle_yaml))
    assert len(docs) == 2
    assert all("detection" in d and "logsource" in d for d in docs)


def test_redteam_detection_api_endpoints(tmp_path, monkeypatch):
    test_db = str(tmp_path / "api_rt9.db")
    monkeypatch.setattr(database, "DB_NAME", test_db)
    database.init_db()
    main.redteam_detections._initialized_paths.clear()

    client = TestClient(main.app)

    # Unauthenticated -> 401
    assert client.get("/api/redteam/detections").status_code == 401
    assert client.post("/api/redteam/detections/generate", json={}).status_code == 401

    token = create_access_token("admin", "admin")
    client.cookies.set(COOKIE_NAME, token)

    # Invalid severity -> 400
    bad = client.post(
        "/api/redteam/detections/generate",
        json={"finding_title": "Test", "mitre_technique": "T1190", "severity": "invalid"},
    )
    assert bad.status_code == 400

    # Valid rule generation -> 200
    ok = client.post(
        "/api/redteam/detections/generate",
        json={
            "finding_title": "Tool Argument Shell Injection Attempt",
            "mitre_technique": "AML.T0040",
            "severity": "high",
            "engagement_id": "eng-api-rt9",
            "indicators": ["; cat /etc/passwd"],
        },
    )
    assert ok.status_code == 200
    rule = ok.json()["rule"]
    assert rule["mitre_technique"] == "AML.T0040"
    assert "atlas.aml.t0040" in rule["tags"]

    # List & Detail
    listed = client.get("/api/redteam/detections", params={"engagement_id": "eng-api-rt9"})
    assert listed.status_code == 200
    assert listed.json()["count"] == 1

    detail = client.get(f"/api/redteam/detections/{rule['rule_id']}")
    assert detail.status_code == 200
    assert detail.json()["rule"]["rule_id"] == rule["rule_id"]

    assert client.get("/api/redteam/detections/nonexistent-id").status_code == 404

    # Export multi-doc Sigma YAML bundle
    exported = client.get(
        "/api/redteam/detections/export/sigma",
        params={"engagement_id": "eng-api-rt9"},
    )
    assert exported.status_code == 200
    assert "attachment;" in exported.headers.get("content-disposition", "")
    docs = list(yaml.safe_load_all(exported.text))
    assert len(docs) == 1
    assert docs[0]["id"] == rule["rule_id"]
