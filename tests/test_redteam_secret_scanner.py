"""Offline pytest suite for RT-15 Secret & Credential Exposure Hygiene Scanner."""

from __future__ import annotations

import os
import sqlite3

from fastapi.testclient import TestClient

import auth
import database
import main as app_main
from redteam_secret_scanner import (
    get_secret_hygiene_summary,
    is_placeholder_value,
    list_secret_exposures,
    persist_secret_scan,
    redact_secret,
    scan_directory,
    scan_text,
    shannon_entropy,
    update_secret_exposure_status,
)


def _synth_aws_key() -> str:
    return "AKIA" + "Q7X9M2P4L8N6R3T5"


def _synth_github_pat() -> str:
    return "ghp_" + "9kLmN2pQrStUvWxYz0123456789AbCdEfGhIj"


def _synth_google_key() -> str:
    return "AIza" + "SyB7kL9mN2pQrStUvWxYz0123456789AbCd"


def _synth_db_uri() -> str:
    return "postgres://" + "audit_admin:" + "Str0ngP@ss9921x!" + "@10.0.0.15:5432/prod_db"


def _synth_pem_header() -> str:
    return "-----BEGIN " + "OPENSSH PRIVATE KEY-----"


def test_entropy_redaction_placeholders_and_zero_leakage(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_NAME", str(tmp_path / "secret_unit.db"))
    database.init_db()

    assert shannon_entropy("aaaaaaaaaaaa") == 0.0
    assert shannon_entropy("aB3$kL9!mN2@pQ7#zX5%") > 4.0

    assert is_placeholder_value("your_gemini_api_key_here") is True
    assert is_placeholder_value("ChangeMeStrongPass!123") is True
    assert is_placeholder_value("dummy-key") is True
    assert is_placeholder_value(_synth_aws_key()) is False

    aws_raw = _synth_aws_key()
    gh_raw = _synth_github_pat()
    g_raw = _synth_google_key()
    db_raw = _synth_db_uri()
    pem_raw = _synth_pem_header()
    generic_raw = "Zx9Qv4Lm8Np2Tr6Yw1Kj5Hb3Cd7Fg0Mn"

    snippet = "\n".join(
        [
            f"AWS_KEY={aws_raw}",
            f"GH_TOKEN={gh_raw}",
            f"GEMINI_API_KEY={g_raw}",
            f"DATABASE_URL={db_raw}",
            pem_raw,
            f"CUSTOM_SERVICE_API_KEY={generic_raw}",
            "PLACEHOLDER_API_KEY=your_gemini_api_key_here",
            "ADMIN_PASSWORD=ChangeMeStrongPass!123",
        ]
    )

    findings = scan_text(snippet, source_name="app_config.py")
    rule_ids = {f["rule_id"] for f in findings}
    assert "aws_access_key" in rule_ids
    assert "github_pat" in rule_ids
    assert "google_api_key" in rule_ids
    assert "db_connection_uri" in rule_ids
    assert "private_key_block" in rule_ids
    assert "generic_high_entropy_secret" in rule_ids
    assert len(findings) == 6

    # Verify zero plaintext secret leakage in returned findings
    serialized = str(findings)
    for secret_val in (aws_raw, gh_raw, g_raw, "Str0ngP@ss9921x!", generic_raw):
        assert secret_val not in serialized

    assert redact_secret(db_raw) == "postgres://audit_admin:****@10.0.0.15:5432/prod_db"
    assert redact_secret(pem_raw) == "[REDACTED_PRIVATE_KEY_HEADER]"

    # Persist twice to verify deduplication and zero raw storage in SQLite
    persist_secret_scan(target_label="unit", scanned_files=1, findings=findings, actor="tester")
    persist_secret_scan(target_label="unit", scanned_files=1, findings=findings, actor="tester")

    stored = list_secret_exposures(limit=20)
    assert len(stored) == 6
    assert all(item["occurrences"] == 2 for item in stored)
    assert all(len(item["rotation_steps"]) >= 2 for item in stored)

    # Confirm raw secrets never appear anywhere in SQLite database rows
    conn = sqlite3.connect(database.DB_NAME)
    dump_text = "\n".join(conn.iterdump())
    conn.close()
    for secret_val in (aws_raw, gh_raw, g_raw, "Str0ngP@ss9921x!", generic_raw):
        assert secret_val not in dump_text


def test_directory_scan_permissions_boundary_and_api_endpoints(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_NAME", str(tmp_path / "secret_api.db"))
    database.init_db()

    proj = tmp_path / "target_app"
    proj.mkdir()

    # World-readable .env with a real-looking secret
    env_file = proj / ".env"
    env_file.write_text(f"AWS_ACCESS_KEY_ID={_synth_aws_key()}\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(env_file, 0o644)

    # .env.example should be excluded when exclude_examples=True
    example_file = proj / ".env.example"
    example_file.write_text(f"AWS_ACCESS_KEY_ID={_synth_aws_key()}\n", encoding="utf-8")

    # Clean 0600 private key file without secret content -> no permission issue
    clean_key = proj / "clean.key"
    clean_key.write_text("# empty placeholder\n", encoding="utf-8")
    if os.name == "posix":
        os.chmod(clean_key, 0o600)

    out = scan_directory(str(proj), allowed_base=str(tmp_path), exclude_examples=True)
    rule_ids = [f["rule_id"] for f in out["findings"]]
    assert "aws_access_key" in rule_ids
    if os.name == "posix":
        assert "insecure_secret_file_permissions" in rule_ids
    assert all(f["file_path"] != ".env.example" for f in out["findings"])

    # Path traversal outside allowed_base must raise ValueError
    outside = tmp_path.parent
    try:
        scan_directory(str(outside), allowed_base=str(proj))
        raised = False
    except ValueError:
        raised = True
    assert raised is True

    # Test FastAPI endpoints
    client = TestClient(app_main.app)
    assert client.get("/api/redteam/secrets/summary").status_code == 401

    token = auth.create_access_token("nadim_admin", "admin")
    headers = {"Authorization": f"Bearer {token}"}

    scan_resp = client.post(
        "/api/redteam/secrets/scan",
        headers=headers,
        json={
            "inline_text": f"GITHUB_TOKEN={_synth_github_pat()}\n",
            "source_name": "deploy_hook.py",
        },
    )
    assert scan_resp.status_code == 200
    body = scan_resp.json()
    assert body["findings_total"] == 1
    assert body["severity_counts"]["CRITICAL"] == 1
    assert _synth_github_pat() not in str(body)

    list_resp = client.get("/api/redteam/secrets/findings?status_filter=open", headers=headers)
    assert list_resp.status_code == 200
    finding_id = list_resp.json()["findings"][0]["id"]

    upd_resp = client.post(
        f"/api/redteam/secrets/findings/{finding_id}/status",
        headers=headers,
        json={"status": "rotated"},
    )
    assert upd_resp.status_code == 200
    assert upd_resp.json()["status"] == "rotated"

    # Direct helper check
    assert update_secret_exposure_status(finding_id, "rotated", "tester") is True
    summary = get_secret_hygiene_summary()
    assert summary["by_status"]["rotated"] == 1
    assert summary["by_status"]["open"] == 0

    summary_resp = client.get("/api/redteam/secrets/summary", headers=headers)
    assert summary_resp.status_code == 200
    assert summary_resp.json()["total_tracked"] == 1
