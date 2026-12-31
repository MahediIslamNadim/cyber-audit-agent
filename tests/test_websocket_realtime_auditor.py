"""Offline pytest suite for RT-59 WebSocket, SSE & Real-Time Streaming Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.websocket_realtime_auditor import (
    WebSocketRealtimeAuditor,
    run_websocket_realtime_audit,
)


def test_python_websocket_server_detects_cswsh_eval_limits_heartbeat_and_auth(
    tmp_path: Path,
) -> None:
    ws_py = tmp_path / "ws_server.py"
    ws_py.write_text(
        """
        sio = socketio.AsyncServer(cors_allowed_origins="*")
        skip_ws_auth = True
        ws_rate_limit = False
        async def handle(message):
            return eval(message)
        websockets.serve(handler, "0.0.0.0", 8765, max_size=None, ping_interval=None)
        """,
        encoding="utf-8",
    )

    report = WebSocketRealtimeAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert report.scanned_files == 1
    assert {"WS-001", "WS-002", "WS-003", "WS-007", "WS-008", "WS-012"}.issubset(rule_ids)
    assert report.grade == "F"


def test_js_client_detects_ws_plaintext_token_leak_tls_room_join_and_xss(
    tmp_path: Path,
) -> None:
    ws_js = tmp_path / "realtime_client.js"
    ws_js.write_text(
        """
        const sock = new WebSocket("ws://api.example.com/live?token=eyJhbGciOiJIUzI1NiJ9Secret", {
          rejectUnauthorized: false
        });
        socket.join(data.room);
        logEl.innerHTML = event.data;
        """,
        encoding="utf-8",
    )

    report = WebSocketRealtimeAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert {"WS-004", "WS-005", "WS-006", "WS-009", "WS-010"}.issubset(rule_ids)
    # Token in query string must be redacted in evidence
    for f in report.findings:
        assert "eyJhbGciOiJIUzI1NiJ9Secret" not in f.evidence
    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)


def test_nginx_sse_and_go_websocket_origin_bypass(tmp_path: Path) -> None:
    (tmp_path / "nginx_ws.conf").write_text(
        """
        add_header Access-Control-Allow-Origin *;
        proxy_read_timeout 0;
        """,
        encoding="utf-8",
    )
    (tmp_path / "websocket_hub.go").write_text(
        """
        var upgrader = websocket.Upgrader{
            CheckOrigin: func(r *http.Request) bool { return true },
        }
        """,
        encoding="utf-8",
    )

    report = WebSocketRealtimeAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}
    assert {"WS-001", "WS-011", "WS-012"}.issubset(rule_ids)
    assert "RT-59 WebSocket, SSE & Real-Time Streaming Security Audit" in report.to_markdown()


def test_hardened_websocket_and_localhost_dev_produce_clean_grade(tmp_path: Path) -> None:
    (tmp_path / "ws_secure.py").write_text(
        """
        # Allowed origins explicitly pinned
        sio = socketio.AsyncServer(cors_allowed_origins=["https://console.example.com"])
        url = "wss://console.example.com/ws/live"
        dev_url = "ws://localhost:8000/ws/live"
        websockets.serve(handler, "127.0.0.1", 8765, max_size=65536, ping_interval=25)
        """,
        encoding="utf-8",
    )

    result = run_websocket_realtime_audit(tmp_path)
    assert result["scanned_files"] == 1
    assert result["total_findings"] == 0
    assert result["risk_score"] == 0
    assert result["grade"] == "A"
