"""Unit tests for RT-51 VoIP, WebRTC, SIP & TURN/STUN Signaling Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_webrtc_voip_auditor import (
    WebRTCVoipAuditor,
    run_webrtc_voip_audit,
)


def _fake_turn_secret() -> str:
    return "turn_" + "demo_" + "secret_987654"


def test_detects_hardcoded_turn_secret_and_user_and_redacts() -> None:
    auditor = WebRTCVoipAuditor()
    secret = _fake_turn_secret()
    cfg = f"static-auth-secret={secret}\nuser=rtcuser:superpass123\n"
    findings = auditor.scan_text(cfg, "turnserver.conf")
    assert len(findings) == 2
    assert all(f.rule_id == "VOIP-001" for f in findings)
    assert all(f.severity == "critical" for f in findings)
    assert secret not in findings[0].snippet
    assert "[REDACTED]" in findings[0].snippet
    assert "superpass123" not in findings[1].snippet
    assert "[REDACTED]" in findings[1].snippet


def test_detects_open_turn_relay_and_loopback_ssrf() -> None:
    auditor = WebRTCVoipAuditor()
    cfg = "no-auth\nallow-loopback-peers\n"
    findings = auditor.scan_text(cfg, "turnserver.conf")
    assert len(findings) == 2
    assert all(f.rule_id == "VOIP-002" for f in findings)
    assert all(f.severity == "critical" for f in findings)


def test_detects_unencrypted_sip_media_and_ws_signaling() -> None:
    auditor = WebRTCVoipAuditor()
    sip_cfg = "media_encryption=no\n"
    js_cfg = 'const signalingUrl = "ws://rtc.example.com/signal";\n'
    f1 = auditor.scan_text(sip_cfg, "pjsip.conf")
    f2 = auditor.scan_text(js_cfg, "webrtc.ts")
    assert [f.rule_id for f in f1] == ["VOIP-003"]
    assert [f.rule_id for f in f2] == ["VOIP-003"]


def test_detects_anonymous_guest_sip_and_insecure_invite() -> None:
    auditor = WebRTCVoipAuditor()
    sip_cfg = "allowguest=yes\nalwaysauthreject=no\ninsecure=port,invite\n"
    findings = auditor.scan_text(sip_cfg, "sip.conf")
    assert len(findings) == 3
    assert all(f.rule_id == "VOIP-004" for f in findings)
    assert all(f.severity == "high" for f in findings)


def test_detects_cleartext_turn_uri_and_no_tls() -> None:
    auditor = WebRTCVoipAuditor()
    turn_cfg = "no-tls\nno-dtls\n"
    js_cfg = 'const ice = [{ urls: "turn:turn.example.com:3478" }];\n'
    f1 = auditor.scan_text(turn_cfg, "turnserver.conf")
    f2 = auditor.scan_text(js_cfg, "client.js")
    assert [f.rule_id for f in f1] == ["VOIP-005", "VOIP-005"]
    assert [f.rule_id for f in f2] == ["VOIP-005"]


def test_detects_disabled_tls_certificate_verification() -> None:
    auditor = WebRTCVoipAuditor()
    cfg = "tlsdontverifyserver=yes\nverify_server=no\n"
    js = "const agent = new https.Agent({ rejectUnauthorized: false });\n"
    f1 = auditor.scan_text(cfg, "sip.conf")
    f2 = auditor.scan_text(js, "signaling.js")
    assert [f.rule_id for f in f1] == ["VOIP-006", "VOIP-006"]
    assert [f.rule_id for f in f2] == ["VOIP-006"]


def test_clean_hardened_configs_produce_grade_a(tmp_path: Path) -> None:
    (tmp_path / "turnserver.conf").write_text(
        "use-auth-secret\n"
        "static-auth-secret=${TURN_SECRET}\n"
        "denied-peer-ip=127.0.0.0-127.255.255.255\n"
        "denied-peer-ip=169.254.169.254-169.254.169.254\n",
        encoding="utf-8",
    )
    (tmp_path / "sip.conf").write_text(
        "allowguest=no\n"
        "alwaysauthreject=yes\n"
        "media_encryption=dtls\n"
        "tlsdontverifyserver=no\n",
        encoding="utf-8",
    )
    (tmp_path / "webrtc.ts").write_text(
        'const url = "wss://rtc.example.com/signal";\n'
        'const ice = [{ urls: "turns:turn.example.com:5349" }];\n',
        encoding="utf-8",
    )
    report = run_webrtc_voip_audit(tmp_path)
    assert report.files_scanned == 3
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No VoIP, WebRTC, SIP, or TURN/STUN security issues detected." in report.to_markdown()


def test_skips_oversized_files_and_ignored_directories(tmp_path: Path) -> None:
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "bad.conf").write_text("no-auth\n", encoding="utf-8")

    big_file = tmp_path / "huge.conf"
    big_file.write_text("no-auth\n" + ("x" * 2048), encoding="utf-8")

    auditor = WebRTCVoipAuditor(max_file_bytes=512)
    report = auditor.scan_directory(tmp_path)
    assert report.files_scanned == 0
    assert len(report.skipped_files) == 1
    assert report.findings == []


def test_ignores_comment_lines() -> None:
    auditor = WebRTCVoipAuditor()
    cfg = "# no-auth\n; allowguest=yes\n// tlsdontverifyserver=yes\n"
    assert auditor.scan_text(cfg, "turnserver.conf") == []


def test_report_serialization_json_dict_and_markdown(tmp_path: Path) -> None:
    (tmp_path / "turnserver.conf").write_text(
        "no-auth\nno-tls\n",
        encoding="utf-8",
    )
    report = run_webrtc_voip_audit(tmp_path)
    data = report.to_dict()
    parsed = json.loads(report.to_json())
    md = report.to_markdown()

    assert data == parsed
    assert data["total_findings"] == 2
    assert data["risk_score"] == 40
    assert data["grade"] == "D"
    assert "VOIP-002" in md
    assert "VOIP-005" in md
    assert "## Remediation Summary" in md


def test_single_file_audit_entrypoint(tmp_path: Path) -> None:
    target = tmp_path / "sip.conf"
    target.write_text("allowguest=yes\n", encoding="utf-8")
    report = run_webrtc_voip_audit(target)
    assert report.files_scanned == 1
    assert len(report.findings) == 1
    assert report.grade == "B"


def test_detects_sip_password_in_env_file() -> None:
    auditor = WebRTCVoipAuditor()
    pw = "sip_" + "trunk_" + "pass99"
    findings = auditor.scan_text(f'SIP_PASSWORD="{pw}"\n', ".env.production")
    assert len(findings) == 1
    assert findings[0].rule_id == "VOIP-001"
    assert pw not in findings[0].snippet
    assert "[REDACTED]" in findings[0].snippet
