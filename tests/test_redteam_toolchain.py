"""Offline pytest suite for RT-5 Safe Red Team Toolchain Wrappers."""

import subprocess
from types import SimpleNamespace
import pytest
from fastapi.testclient import TestClient

import main as app_main
import redteam_toolchain as rt


def test_list_toolchain_profiles_metadata():
    profiles = rt.list_toolchain_profiles()
    by_name = {p["name"]: p for p in profiles}
    assert set(by_name) == {
        "curl_headers",
        "dig_dns",
        "nmap_safe",
        "nuclei_safe",
        "openssl_tls",
    }
    assert by_name["dig_dns"]["risk_tier"] == "passive"
    assert by_name["dig_dns"]["requires_hitl_approval"] is False
    assert by_name["nmap_safe"]["risk_tier"] == "active"
    assert by_name["nmap_safe"]["requires_hitl_approval"] is True
    assert by_name["nuclei_safe"]["requires_hitl_approval"] is True


def test_authorize_tool_target_fail_closed_and_ssrf_blocks():
    ok, reason, _ = rt.authorize_tool_target("staging.example.com", allowed_targets=[])
    assert not ok
    assert "Fail-closed" in reason

    ok_imds, reason_imds, _ = rt.authorize_tool_target(
        "http://169.254.169.254/latest/meta-data/",
        allowed_targets=["169.254.0.0/16"],
    )
    assert not ok_imds
    assert "SSRF" in reason_imds

    ok_deny, _, _ = rt.authorize_tool_target(
        "prod.example.com",
        allowed_targets=["*.example.com"],
        excluded_targets=["prod.example.com"],
    )
    assert not ok_deny

    ok_spoof, _, _ = rt.authorize_tool_target(
        "evil-example.com",
        allowed_targets=["*.example.com"],
    )
    assert not ok_spoof

    ok_valid, _, host = rt.authorize_tool_target(
        "api.example.com:443",
        allowed_targets=["*.example.com"],
    )
    assert ok_valid
    assert host == "api.example.com"


def test_build_safe_command_sanitization_and_flag_policies():
    # Valid passive curl_headers command
    prof, argv = rt.build_safe_command(
        "curl_headers",
        "https://staging.example.com",
        extra_args=["-L", "--max-redirs", "3"],
    )
    assert prof.binary == "curl"
    assert argv[0] == "curl"
    assert "-I" in argv
    assert argv[-1] == "https://staging.example.com"

    # Shell injection metacharacters in target or args MUST raise ValueError
    with pytest.raises(ValueError, match="shell metacharacters"):
        rt.build_safe_command("dig_dns", "example.com; rm -rf /")

    with pytest.raises(ValueError, match="shell metacharacters"):
        rt.build_safe_command("dig_dns", "example.com", extra_args=["$(whoami)"])

    # Forbidden flags rejected
    with pytest.raises(ValueError, match="forbidden"):
        rt.build_safe_command("curl_headers", "https://example.com", extra_args=["-X", "POST"])

    with pytest.raises(ValueError, match="forbidden"):
        rt.build_safe_command("nmap_safe", "192.0.2.10", extra_args=["--script=vuln"])

    with pytest.raises(ValueError, match="forbidden"):
        rt.build_safe_command("nuclei_safe", "https://example.com", extra_args=["-code"])

    # Unknown tool rejected
    with pytest.raises(ValueError, match="Unknown tool"):
        rt.build_safe_command("metasploit", "192.0.2.10")


def test_hitl_gate_execution_and_timeout_handling(monkeypatch):
    called = {"count": 0}

    def fake_run(argv, **kwargs):
        called["count"] += 1
        assert kwargs.get("shell") is False
        return SimpleNamespace(returncode=0, stdout=b"80/tcp open http\n", stderr=b"")

    monkeypatch.setattr(rt.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    monkeypatch.setattr(rt.subprocess, "run", fake_run)

    # Active tool WITHOUT approval -> APPROVAL_REQUIRED, subprocess NEVER called
    gated = rt.run_redteam_tool(
        "nmap_safe",
        "192.0.2.10",
        extra_args=["-p", "80,443"],
        allowed_targets=["192.0.2.0/24"],
    )
    assert gated.status == "APPROVAL_REQUIRED"
    assert called["count"] == 0

    # Active tool WITH approval + approval_ref -> COMPLETED
    ok = rt.run_redteam_tool(
        "nmap_safe",
        "192.0.2.10",
        extra_args=["-p", "80,443"],
        allowed_targets=["192.0.2.0/24"],
        approved=True,
        approval_ref="ACT-42",
    )
    assert ok.status == "COMPLETED"
    assert ok.exit_code == 0
    assert "80/tcp open" in ok.stdout
    assert ok.approval_ref == "ACT-42"
    assert called["count"] == 1

    # Timeout handling
    def fake_timeout(argv, **kwargs):
        raise subprocess.TimeoutExpired(cmd=argv, timeout=1)

    monkeypatch.setattr(rt.subprocess, "run", fake_timeout)
    timed_out = rt.run_redteam_tool(
        "dig_dns",
        "staging.example.com",
        allowed_targets=["*.example.com"],
        timeout_seconds=2,
    )
    assert timed_out.status == "TIMEOUT"

    # Missing binary -> UNAVAILABLE
    monkeypatch.setattr(rt.shutil, "which", lambda binary: None)
    missing = rt.run_redteam_tool(
        "dig_dns",
        "staging.example.com",
        allowed_targets=["*.example.com"],
    )
    assert missing.status == "UNAVAILABLE"


def test_redteam_toolchain_api_endpoints(monkeypatch):
    client = TestClient(app_main.app)

    # Unauthenticated request rejected
    assert client.get("/api/redteam/tools").status_code == 401

    app_main.app.dependency_overrides[app_main.require_auth] = lambda: {
        "username": "redteam-admin",
        "role": "admin",
    }
    monkeypatch.setattr(app_main, "log_auth_event", lambda *args, **kwargs: None)
    monkeypatch.setattr(rt.shutil, "which", lambda binary: f"/usr/bin/{binary}")
    monkeypatch.setattr(
        rt.subprocess,
        "run",
        lambda argv, **kwargs: SimpleNamespace(
            returncode=0, stdout=b"HTTP/2 200\n", stderr=b""
        ),
    )

    try:
        # 1. List tools
        resp = client.get("/api/redteam/tools")
        assert resp.status_code == 200
        assert len(resp.json()["tools"]) == 5

        # 2. Scope violation -> 403
        blocked = client.post(
            "/api/redteam/tools/run",
            json={
                "tool_name": "curl_headers",
                "target": "http://169.254.169.254/latest/meta-data/",
                "allowed_targets": ["127.0.0.1"],
            },
        )
        assert blocked.status_code == 403

        # 3. Forbidden flag -> 400
        bad = client.post(
            "/api/redteam/tools/run",
            json={
                "tool_name": "curl_headers",
                "target": "https://staging.example.com",
                "extra_args": ["-X", "DELETE"],
                "allowed_targets": ["*.example.com"],
            },
        )
        assert bad.status_code == 400

        # 4. Active tool without HITL approval -> 202 Accepted (APPROVAL_REQUIRED)
        pending = client.post(
            "/api/redteam/tools/run",
            json={
                "tool_name": "nmap_safe",
                "target": "192.0.2.10",
                "allowed_targets": ["192.0.2.0/24"],
            },
        )
        assert pending.status_code == 202
        assert pending.json()["status"] == "APPROVAL_REQUIRED"

        # 5. Passive tool within scope -> 200 OK
        ok = client.post(
            "/api/redteam/tools/run",
            json={
                "tool_name": "curl_headers",
                "target": "https://staging.example.com",
                "allowed_targets": ["*.example.com"],
            },
        )
        assert ok.status_code == 200
        assert ok.json()["status"] == "COMPLETED"
        assert "HTTP/2 200" in ok.json()["stdout"]
    finally:
        app_main.app.dependency_overrides.clear()
