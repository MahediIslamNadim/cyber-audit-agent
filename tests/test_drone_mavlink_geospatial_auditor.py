"""Offline pytest suite for RT-94 DroneMavlinkGeospatialAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.drone_mavlink_geospatial_auditor import DroneMavlinkGeospatialAuditor


def test_detects_all_twelve_uav_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (UAV-001..UAV-012) trigger accurately with secret redaction."""
    synthetic_key = "MAVSIGN_" + "9988776655aabbcc"
    synthetic_rtsp_pass = "CamSecret" + "4242"

    # UAV-001, UAV-002, UAV-003, UAV-006, UAV-008, UAV-009, UAV-010
    (tmp_path / "companion.yaml").write_text(
        "mavlink_version: 1\n"
        "gcs_endpoint: udpin:0.0.0.0:14550\n"
        f'mavlink_signing_key: "{synthetic_key}"\n'
        'firmware_url: "http://ota.example.com/px4.bin"\n'
        "mavproxy_debug_shell: true\n"
        f'fpv_url: "rtsp://pilot:{synthetic_rtsp_pass}@192.168.4.1:8554/live"\n'
        "wifi_security: open\n",
        encoding="utf-8",
    )

    # UAV-004, UAV-005, UAV-007, UAV-012
    (tmp_path / "flight.parm").write_text(
        "FENCE_ENABLE=0\n"
        "FS_THR_ENABLE=0\n"
        "ARMING_CHECK=0\n"
        "LOG_BACKEND_TYPE=0\n",
        encoding="utf-8",
    )

    # UAV-011
    (tmp_path / "mavproxy.service").write_text(
        "[Service]\n"
        "User=root\n",
        encoding="utf-8",
    )

    auditor = DroneMavlinkGeospatialAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"UAV-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 3

    # Verify secrets are redacted in evidence
    for finding in report.findings:
        assert synthetic_key not in finding.evidence
        assert synthetic_rtsp_pass not in finding.evidence
        if finding.rule_id in {"UAV-003", "UAV-009"}:
            assert "[REDACTED]" in finding.evidence


def test_hardened_uav_mavlink_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened UAV/MAVLink configuration passes with zero findings."""
    (tmp_path / "companion.yaml").write_text(
        "mavlink_version: 2\n"
        "mavlink_signing: true\n"
        'gcs_bind_host: "127.0.0.1"\n'
        'mavlink_signing_key: "${env.MAVLINK_SIGNING_KEY}"\n'
        'firmware_url: "https://ota.example.com/px4.bin"\n'
        "verify_firmware_sig: true\n"
        "wifi_security: wpa3\n"
        "remote_id_enabled: true\n",
        encoding="utf-8",
    )
    (tmp_path / "flight.parm").write_text(
        "FENCE_ENABLE=1\n"
        "FS_THR_ENABLE=1\n"
        "ARMING_CHECK=1\n"
        "LOG_BACKEND_TYPE=1\n",
        encoding="utf-8",
    )
    (tmp_path / "mavproxy.service").write_text(
        "[Service]\n"
        "User=mavsvc\n",
        encoding="utf-8",
    )

    auditor = DroneMavlinkGeospatialAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No UAV, MAVLink, or geospatial telemetry security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "uav.yaml"
    target_file.write_text(
        "remote_id_enabled: false\n"
        "flight_audit_log: false\n",
        encoding="utf-8",
    )

    auditor = DroneMavlinkGeospatialAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"UAV-010", "UAV-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "UAV-010" in md
    assert "UAV-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/DroneMavlinkGeospatialAuditor"
