"""Offline pytest suite for RT-8 Red Team Evidence Vault & Chain-of-Custody Engine."""

from __future__ import annotations

import sqlite3

import pytest
from fastapi.testclient import TestClient

import database
import main
from auth import COOKIE_NAME, create_access_token
from redteam_evidence import (
    GENESIS_HASH,
    RedTeamEvidenceVault,
    redact_sensitive_evidence,
)


def test_secret_and_header_redaction():
    raw_http = (
        "GET /api/admin HTTP/1.1\n"
        "Host: staging.example.com\n"
        "Authorization: Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJhZG1pbiJ9.signaturepart123456\n"
        "Cookie: session_id=supersecretcookievalue123\n"
        "aws_key=AKIAIOSFODNN7EXAMPLE\n"
        "gh=ghp_1234567890abcdefghijklmnopQRST\n"
        "gemini=AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe\n"
        "openai=sk-proj-1234567890abcdefghijklmnop\n"
        "password=MySuperSecretPassword99!\n"
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAtestkeymaterial\n"
        "-----END RSA PRIVATE KEY-----\n"
    )

    redacted, summary = redact_sensitive_evidence(raw_http)

    assert summary["redacted"] is True
    assert summary["total_redactions"] >= 8
    assert "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9" not in redacted
    assert "supersecretcookievalue123" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted
    assert "ghp_1234567890abcdefghijklmnopQRST" not in redacted
    assert "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe" not in redacted
    assert "sk-proj-1234567890abcdefghijklmnop" not in redacted
    assert "MySuperSecretPassword99!" not in redacted
    assert "MIIEowIBAAKCAQEAtestkeymaterial" not in redacted
    assert "[REDACTED:PRIVATE_KEY]" in redacted
    assert "[REDACTED:AWS_KEY]" in redacted


def test_hash_chain_persistence_and_tamper_detection(tmp_path):
    db_file = str(tmp_path / "rt8_evidence.db")
    vault = RedTeamEvidenceVault(db_path=db_file)

    emitted = []

    class _DummyBus:
        def emit(self, **kwargs):
            emitted.append(kwargs)

    e1 = vault.add_evidence(
        engagement_id="eng-2026-q4",
        artifact_type="http_trace",
        title="Missing CSP Header on /login",
        content="HTTP/1.1 200 OK\nServer: nginx\nCookie: sid=secret123456",
        collector="nadim",
        finding_id="F-101",
        mitre_technique="T1595.002",
        event_bus=_DummyBus(),
    )
    e2 = vault.add_evidence(
        engagement_id="eng-2026-q4",
        artifact_type="cli_output",
        title="SSH Daemon Hardening Audit",
        content="PermitRootLogin no\nPasswordAuthentication no",
        collector="nadim",
        finding_id="F-102",
        mitre_technique="T1021.004",
        event_bus=_DummyBus(),
    )
    e3 = vault.add_evidence(
        engagement_id="eng-2026-q4",
        artifact_type="poc_note",
        title="Non-destructive Auth Boundary Verification",
        content="Unauthenticated GET /api/status returned HTTP 401 as expected.",
        collector="nadim",
    )

    assert e1["prev_chain_hash"] == GENESIS_HASH
    assert e2["prev_chain_hash"] == e1["chain_hash"]
    assert e3["prev_chain_hash"] == e2["chain_hash"]
    assert "secret123456" not in e1["content"]
    assert len(emitted) == 2
    assert emitted[0]["event_type"] == "redteam_evidence_recorded"

    # Chain must verify cleanly before tampering
    check_ok = vault.verify_chain("eng-2026-q4")
    assert check_ok["valid"] is True
    assert check_ok["checked_count"] == 3
    assert check_ok["head_chain_hash"] == e3["chain_hash"]

    # Bundle export check
    bundle = vault.export_evidence_bundle("eng-2026-q4")
    assert bundle["artifact_count"] == 3
    assert bundle["verification"]["valid"] is True
    assert len(bundle["bundle_sha256"]) == 64

    # Simulate direct SQLite tampering on artifact #2
    conn = sqlite3.connect(db_file)
    conn.execute(
        "UPDATE redteam_evidence SET content = ? WHERE evidence_id = ?",
        ("PermitRootLogin yes (TAMPERED)", e2["evidence_id"]),
    )
    conn.commit()
    conn.close()

    check_tampered = vault.verify_chain("eng-2026-q4")
    assert check_tampered["valid"] is False
    assert check_tampered["broken_at"] == e2["evidence_id"]
    assert "content_sha256 mismatch" in check_tampered["reason"]


def test_evidence_vault_validation_errors(tmp_path):
    vault = RedTeamEvidenceVault(db_path=str(tmp_path / "rt8_val.db"))
    with pytest.raises(ValueError):
        vault.add_evidence("", "poc_note", "Title", "Body")
    with pytest.raises(ValueError):
        vault.add_evidence("eng-1", "invalid_type", "Title", "Body")
    with pytest.raises(ValueError):
        vault.add_evidence("eng-1", "poc_note", "   ", "Body")
    with pytest.raises(ValueError):
        vault.add_evidence("eng-1", "poc_note", "Title", "   ")


def test_redteam_evidence_api_endpoints(tmp_path, monkeypatch):
    test_db = str(tmp_path / "api_rt8.db")
    monkeypatch.setattr(database, "DB_NAME", test_db)
    database.init_db()
    main.redteam_evidence._initialized_paths.clear()

    client = TestClient(main.app)

    # Unauthenticated requests rejected with 401
    assert client.get("/api/redteam/evidence").status_code == 401
    assert client.post("/api/redteam/evidence", json={}).status_code == 401

    # Authenticate with signed session cookie
    token = create_access_token("admin", "admin")
    client.cookies.set(COOKIE_NAME, token)

    # Invalid artifact_type -> 400
    bad_resp = client.post(
        "/api/redteam/evidence",
        json={
            "engagement_id": "eng-api-01",
            "artifact_type": "binary_blob",
            "title": "Bad type",
            "content": "hello",
        },
    )
    assert bad_resp.status_code == 400

    # Valid ingest with live secret -> auto-redacted & stored
    ok_resp = client.post(
        "/api/redteam/evidence",
        json={
            "engagement_id": "eng-api-01",
            "artifact_type": "http_trace",
            "title": "API Response Header Snapshot",
            "content": "Authorization: Bearer secret_token_value_12345\nX-Frame-Options: DENY",
            "finding_id": "F-202",
            "mitre_technique": "T1190",
        },
    )
    assert ok_resp.status_code == 200
    ev = ok_resp.json()["evidence"]
    assert ev["evidence_id"].startswith("evd-")
    assert "secret_token_value_12345" not in ev["content"]
    assert ev["redaction"]["redacted"] is True

    # List endpoint
    list_resp = client.get("/api/redteam/evidence", params={"engagement_id": "eng-api-01"})
    assert list_resp.status_code == 200
    assert list_resp.json()["count"] == 1

    # Verify chain endpoint
    verify_resp = client.get("/api/redteam/evidence/eng-api-01/verify")
    assert verify_resp.status_code == 200
    assert verify_resp.json()["valid"] is True
    assert verify_resp.json()["checked_count"] == 1

    # Export bundle endpoint
    export_resp = client.get("/api/redteam/evidence/eng-api-01/export")
    assert export_resp.status_code == 200
    assert "attachment;" in export_resp.headers.get("content-disposition", "")
    exported = export_resp.json()
    assert exported["artifact_count"] == 1
    assert exported["verification"]["valid"] is True
    assert len(exported["bundle_sha256"]) == 64
