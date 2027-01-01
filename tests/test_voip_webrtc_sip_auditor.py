"""Offline pytest suite for RT-85 VoIPWebRTCSIPAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.voip_webrtc_sip_auditor import VoIPWebRTCSIPAuditor


def test_detects_all_12_voip_webrtc_sip_rules_and_redacts_secrets(tmp_path: Path) -> None:
    synthetic_turn_secret = "turn_sec_" + "abcdef123456" + "7890"

    sip_conf = tmp_path / "sip.conf"
    sip_conf.write_text(
        "\n".join(
            [
                "; Asterisk comment allowguest=yes should be ignored",
                "transport=udp",
                "media_encryption=no",
                "allowguest=yes",
                "exten => _011.,1,Dial(SIP/trunk/${EXTEN})",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    turn_conf = tmp_path / "turnserver.conf"
    turn_conf.write_text(
        "\n".join(
            [
                "no-auth",
                "allow-loopback-peers",
                f"static-auth-secret={synthetic_turn_secret}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    webrtc_yaml = tmp_path / "webrtc.yaml"
    webrtc_yaml.write_text(
        "\n".join(
            [
                "disable_dtls_verify: true",
                "require_room_token: false",
                "recording_public: true",
                "sip_rate_limit: false",
                "cdr_enabled: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = VoIPWebRTCSIPAuditor()
    report = auditor.audit_path(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"VOIP-{i:03d}" for i in range(1, 13)}
    assert expected_rules == found_rules
    assert report.files_scanned == 3
    assert report.risk_score == 100
    assert report.grade == "F"

    for finding in report.findings:
        assert synthetic_turn_secret not in finding.evidence


def test_hardened_voip_webrtc_baseline_has_zero_findings(tmp_path: Path) -> None:
    sip_conf = tmp_path / "sip_hardened.conf"
    sip_conf.write_text(
        "\n".join(
            [
                "transport=tls",
                "media_encryption=sdes",
                "dtls_enable=yes",
                "allowguest=no",
                "alwaysauthreject=yes",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    turn_conf = tmp_path / "turn_hardened.conf"
    turn_conf.write_text(
        "\n".join(
            [
                "use-auth-secret",
                "no-loopback-peers",
                "no-multicast-peers",
                "denied-peer-ip=10.0.0.0-10.255.255.255",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    webrtc_yaml = tmp_path / "webrtc_hardened.yaml"
    webrtc_yaml.write_text(
        "\n".join(
            [
                "disable_dtls_verify: false",
                "require_room_token: true",
                "recording_public: false",
                "encrypt_recordings: true",
                "sip_rate_limit: true",
                "cdr_enabled: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = VoIPWebRTCSIPAuditor()
    report = auditor.audit_path(tmp_path)

    assert report.files_scanned == 3
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No VoIP, WebRTC, or SIP signaling security issues detected." in report.to_markdown()


def test_single_file_audit_and_export_formats(tmp_path: Path) -> None:
    cfg = tmp_path / "signaling.yaml"
    cfg.write_text(
        "\n".join(
            [
                "srtp_enabled: false",
                "pike_enabled: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = VoIPWebRTCSIPAuditor()
    report = auditor.audit_path(cfg)

    assert report.files_scanned == 1
    assert len(report.findings) == 2
    assert {f.rule_id for f in report.findings} == {"VOIP-002", "VOIP-011"}

    data = report.to_dict()
    assert data["rule_pack"] == "RT-85"
    assert data["severity_counts"]["CRITICAL"] == 1
    assert data["severity_counts"]["MEDIUM"] == 1

    md = report.to_markdown()
    assert "VOIP-002" in md
    assert "VOIP-011" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {"VOIP-002", "VOIP-011"}
