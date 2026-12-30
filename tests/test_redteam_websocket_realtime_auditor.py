"""Unit tests for RT-36: WebSocket, SSE & Real-Time Channel Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_websocket_realtime_auditor import (
    WebSocketRealtimeAuditor,
    run_websocket_realtime_audit,
)


def test_detects_all_six_ws_rules_and_redacts_tokens() -> None:
    """Ensure WS-001 through WS-006 trigger accurately and query tokens are redacted."""
    sample = """
    # Vulnerable WebSocket / SSE setup
    WS_URL = "ws://prod.example.com/realtime"
    sio = SocketIO(app, cors_allowed_origins="*")
    stream_url = "wss://api.example.com/ws?access_token=eyJhbGciOiJIUzI1NiJ9SecretWsToken999"
    ws_require_auth = False
    ws_server = websockets.serve(handler, "0.0.0.0", 8765, max_size=None)
    result = eval(await websocket.receive_text())
    """
    auditor = WebSocketRealtimeAuditor()
    findings = auditor.scan_text(sample, source_name="ws_server.py")
    rule_ids = {f.rule_id for f in findings}

    assert rule_ids == {"WS-001", "WS-002", "WS-003", "WS-004", "WS-005", "WS-006"}
    token_finding = next(f for f in findings if f.rule_id == "WS-003")
    assert "SecretWsToken999" not in token_finding.snippet
    assert "[REDACTED]" in token_finding.snippet


def test_detects_js_socketio_sse_and_dom_injection() -> None:
    """Check JS/TS EventSource token leak, verifyClient bypass, maxPayload:0, innerHTML."""
    js_code = """
    const sse = new EventSource("https://app.example.com/events?api_key=sk_live_abc123456");
    const wss = new WebSocketServer({ verifyClient: () => true, maxPayload: 0 });
    sse.onmessage = (event) => {
        document.getElementById("log").innerHTML += event.data;
    };
    """
    auditor = WebSocketRealtimeAuditor()
    findings = auditor.scan_text(js_code, source_name="realtime.ts")
    rule_ids = {f.rule_id for f in findings}

    assert {"WS-002", "WS-003", "WS-005", "WS-006"}.issubset(rule_ids)
    sse_finding = next(f for f in findings if f.rule_id == "WS-003")
    assert "sk_live_abc123456" not in sse_finding.snippet


def test_hardened_websocket_and_localhost_dev_produces_zero_findings() -> None:
    """Hardened wss://, strict origin check, bounded limits, and localhost ws:// score Grade A."""
    secure_code = """
    DEV_WS_URL = "ws://localhost:8000/ws"
    PROD_WS_URL = "wss://app.example.com/ws"
    WS_CONFIG = {
        "cors_allowed_origins": ["https://app.example.com"],
        "ws_require_auth": True,
        "max_size": 65536,
        "ping_interval": 20,
        "ping_timeout": 20,
    }
    payload = json.loads(await websocket.receive_text())
    """
    auditor = WebSocketRealtimeAuditor()
    findings = auditor.scan_text(secure_code, source_name="secure_ws.py")
    assert findings == []


def test_directory_scan_report_serialization_and_size_limit(tmp_path: Path) -> None:
    """Verify directory scanning, skipping node_modules & oversized files, JSON & Markdown."""
    (tmp_path / "server.go").write_text(
        'upgrader := websocket.Upgrader{ CheckOrigin: func(r *http.Request) bool { return true } }\n',
        encoding="utf-8",
    )
    (tmp_path / "config.yaml").write_text(
        "skip_ws_auth: true\nping_timeout: null\n",
        encoding="utf-8",
    )
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "bad.js").write_text('const w = new WebSocket("ws://evil.example.com/s");\n', encoding="utf-8")

    oversized = tmp_path / "huge.json"
    oversized.write_text("a" * 2048, encoding="utf-8")

    auditor = WebSocketRealtimeAuditor(max_file_bytes=1024)
    report = auditor.scan_directory(tmp_path)

    assert report.files_scanned == 2
    assert report.files_skipped == 1
    assert report.severity_counts["critical"] == 1
    assert report.severity_counts["high"] == 1
    assert report.severity_counts["medium"] == 1
    assert report.risk_score == 48
    assert report.grade == "D"

    parsed = json.loads(report.to_json())
    assert parsed["total_findings"] == 3
    assert parsed["grade"] == "D"

    md = report.to_markdown()
    assert "# WebSocket, SSE & Real-Time Channel Security Audit Report" in md
    assert "WS-004" in md


def test_run_websocket_realtime_audit_single_file(tmp_path: Path) -> None:
    """Convenience entrypoint should support auditing a single file directly."""
    target = tmp_path / "clean_ws.py"
    target.write_text('WS_URL = "wss://secure.example.com/stream"\n', encoding="utf-8")

    report = run_websocket_realtime_audit(target)
    assert report.files_scanned == 1
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No WebSocket or SSE security misconfigurations detected." in report.to_markdown()
