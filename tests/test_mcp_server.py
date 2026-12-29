"""Offline pytest suite for Production-Grade Remote MCP Server (RT-15)."""

from __future__ import annotations

import json
from fastapi.testclient import TestClient

import auth
import database
import main as app_main
from mcp_server import (
    MCP_PROMPTS,
    MCP_PROTOCOL_VERSION,
    MCP_RESOURCES,
    MCP_TOOLS,
    handle_mcp_request,
    reset_mcp_rate_limits,
)


def test_mcp_handshake_resources_prompts_and_errors(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_NAME", str(tmp_path / "mcp_unit.db"))
    database.init_db()

    # initialize
    init_res = handle_mcp_request(
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        orchestrator=app_main.orchestrator,
    )
    assert init_res is not None
    assert init_res["result"]["protocolVersion"] == MCP_PROTOCOL_VERSION
    assert "tools" in init_res["result"]["capabilities"]
    assert "resources" in init_res["result"]["capabilities"]
    assert "prompts" in init_res["result"]["capabilities"]

    # notifications/initialized -> None
    assert (
        handle_mcp_request(
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            orchestrator=app_main.orchestrator,
        )
        is None
    )

    # ping
    assert handle_mcp_request(
        {"jsonrpc": "2.0", "id": 2, "method": "ping"},
        orchestrator=app_main.orchestrator,
    ) == {"jsonrpc": "2.0", "id": 2, "result": {}}

    # tools/list + annotations
    tools_res = handle_mcp_request(
        {"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        orchestrator=app_main.orchestrator,
    )
    assert len(tools_res["result"]["tools"]) == len(MCP_TOOLS)
    for tool in tools_res["result"]["tools"]:
        assert "annotations" in tool
        assert "readOnlyHint" in tool["annotations"]

    # resources/list & resources/read
    res_list = handle_mcp_request(
        {"jsonrpc": "2.0", "id": 4, "method": "resources/list"},
        orchestrator=app_main.orchestrator,
    )
    assert len(res_list["result"]["resources"]) == len(MCP_RESOURCES)

    res_read = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 5,
            "method": "resources/read",
            "params": {"uri": "cyberaudit://status"},
        },
        orchestrator=app_main.orchestrator,
    )
    parsed_status = json.loads(res_read["result"]["contents"][0]["text"])
    assert "orchestrator_state" in parsed_status

    # prompts/list & prompts/get
    prompts_list = handle_mcp_request(
        {"jsonrpc": "2.0", "id": 6, "method": "prompts/list"},
        orchestrator=app_main.orchestrator,
    )
    assert len(prompts_list["result"]["prompts"]) == len(MCP_PROMPTS)

    prompt_get = handle_mcp_request(
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "prompts/get",
            "params": {
                "name": "triage_high_severity_issues",
                "arguments": {"focus_area": "nginx"},
            },
        },
        orchestrator=app_main.orchestrator,
    )
    assert "nginx" in prompt_get["result"]["messages"][0]["content"]["text"]

    # JSON-RPC error codes
    assert (
        handle_mcp_request({"foo": "bar"}, orchestrator=app_main.orchestrator)["error"]["code"]
        == -32600
    )
    assert (
        handle_mcp_request(
            {"jsonrpc": "2.0", "id": 8, "method": "unknown/method"},
            orchestrator=app_main.orchestrator,
        )["error"]["code"]
        == -32601
    )


def test_mcp_http_auth_tools_and_rate_limiting(tmp_path, monkeypatch):
    monkeypatch.setattr(database, "DB_NAME", str(tmp_path / "mcp_http.db"))
    database.init_db()
    reset_mcp_rate_limits()
    monkeypatch.setenv("MCP_API_KEY", "prod-mcp-test-token-4422")
    monkeypatch.setenv("MCP_RATE_LIMIT_PER_MIN", "15")

    client = TestClient(app_main.app)

    # Unauthenticated -> 401
    assert client.get("/mcp").status_code == 401
    assert client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code == 401

    # Wrong key -> 401
    assert client.get("/mcp", headers={"Authorization": "Bearer wrong"}).status_code == 401

    # Valid Bearer MCP_API_KEY -> 200
    api_headers = {"Authorization": "Bearer prod-mcp-test-token-4422"}
    meta_resp = client.get("/mcp", headers=api_headers)
    assert meta_resp.status_code == 200
    assert meta_resp.json()["transport"] == "streamable-http"
    assert meta_resp.json()["tools_count"] == len(MCP_TOOLS)

    # Notification -> 202 Accepted
    notif_resp = client.post(
        "/mcp",
        headers=api_headers,
        json={"jsonrpc": "2.0", "method": "notifications/initialized"},
    )
    assert notif_resp.status_code == 202

    # X-MCP-API-Key header + tools/call
    status_resp = client.post(
        "/mcp",
        headers={"X-MCP-API-Key": "prod-mcp-test-token-4422"},
        json={
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {"name": "get_platform_status", "arguments": {}},
        },
    )
    assert status_resp.status_code == 200
    assert status_resp.json()["result"]["isError"] is False

    # control_orchestrator (pause/stop safe)
    ctrl_resp = client.post(
        "/mcp",
        headers=api_headers,
        json={
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {"name": "control_orchestrator", "arguments": {"command": "stop"}},
        },
    )
    assert ctrl_resp.status_code == 200
    ctrl_data = json.loads(ctrl_resp.json()["result"]["content"][0]["text"])
    assert ctrl_data["ok"] is True

    # Valid JWT auth works too
    jwt_token = auth.create_access_token("nadim_admin", "admin")
    jwt_resp = client.post(
        "/mcp",
        headers={"Authorization": f"Bearer {jwt_token}"},
        json={
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {"name": "list_detection_rules", "arguments": {}},
        },
    )
    assert jwt_resp.status_code == 200

    # Rate limit enforcement -> 429
    reset_mcp_rate_limits()
    monkeypatch.setenv("MCP_RATE_LIMIT_PER_MIN", "2")
    assert client.post("/mcp", headers=api_headers, json={"jsonrpc": "2.0", "id": 1, "method": "ping"}).status_code == 200
    assert client.post("/mcp", headers=api_headers, json={"jsonrpc": "2.0", "id": 2, "method": "ping"}).status_code == 200
    limited = client.post("/mcp", headers=api_headers, json={"jsonrpc": "2.0", "id": 3, "method": "ping"})
    assert limited.status_code == 429
    assert "retry-after" in {k.lower() for k in limited.headers}
