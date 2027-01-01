"""Offline pytest suite for RT-90 IoTBLECANBusAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.iot_ble_canbus_auditor import IoTBLECANBusAuditor


def test_detects_all_12_iot_ble_canbus_rules_and_redacts_secrets(tmp_path: Path) -> None:
    synthetic_zigbee_key = "zigbee_k_" + "1234567890" + "ab"
    synthetic_rtsp_pass = "camPass" + "987654"

    firmware_yaml = tmp_path / "device_config.yaml"
    firmware_yaml.write_text(
        "\n".join(
            [
                "# Comment with secure_boot_enabled: false is ignored",
                "just_works_pairing: true",
                "coap_endpoint: coap://hub.smart-home.local/temp",
                f"ZIGBEE_NETWORK_KEY: {synthetic_zigbee_key}",
                f"camera_stream: rtsp://admin:{synthetic_rtsp_pass}@192.168.1.50:554/stream1",
                "ota_verify_signature: false",
                "enable_jtag: true",
                "can_secoc_enabled: false",
                "anti_rollback_enabled: false",
                "secure_boot_enabled: false",
                "pairing_pin: '123456'",
                "telnetd_enabled: true",
                "can_ids_enabled: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = IoTBLECANBusAuditor()
    report = auditor.audit_path(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"IOT-{i:03d}" for i in range(1, 13)}
    assert expected_rules == found_rules
    assert report.files_scanned == 1
    assert report.risk_score == 100
    assert report.grade == "F"

    for finding in report.findings:
        assert synthetic_zigbee_key not in finding.evidence
        assert synthetic_rtsp_pass not in finding.evidence


def test_hardened_iot_baseline_has_zero_findings(tmp_path: Path) -> None:
    hardened_yaml = tmp_path / "device_hardened.yaml"
    hardened_yaml.write_text(
        "\n".join(
            [
                "just_works_pairing: false",
                "ble_require_mitm: true",
                "coap_endpoint: coaps://hub.smart-home.local/temp",
                "coap_dtls_enabled: true",
                "zigbee_encryption: true",
                "rtsp_auth_enabled: true",
                "upnp_igd_enabled: false",
                "ota_verify_signature: true",
                "enable_jtag: false",
                "can_secoc_enabled: true",
                "anti_rollback_enabled: true",
                "secure_boot_enabled: true",
                "flash_encryption: true",
                "telnetd_enabled: false",
                "can_ids_enabled: true",
                "tamper_alert_enabled: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = IoTBLECANBusAuditor()
    report = auditor.audit_path(tmp_path)

    assert report.files_scanned == 1
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No IoT, BLE, smart-home, or automotive CAN-Bus security issues detected." in report.to_markdown()


def test_single_file_audit_and_export_formats(tmp_path: Path) -> None:
    ecu_cfg = tmp_path / "ecu.yaml"
    ecu_cfg.write_text(
        "\n".join(
            [
                "can_secoc_enabled: false",
                "tamper_alert_enabled: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = IoTBLECANBusAuditor()
    report = auditor.audit_path(ecu_cfg)

    assert report.files_scanned == 1
    assert len(report.findings) == 2
    assert {f.rule_id for f in report.findings} == {"IOT-007", "IOT-012"}

    data = report.to_dict()
    assert data["rule_pack"] == "RT-90"
    assert data["severity_counts"]["CRITICAL"] == 1
    assert data["severity_counts"]["MEDIUM"] == 1

    md = report.to_markdown()
    assert "IOT-007" in md
    assert "IOT-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {"IOT-007", "IOT-012"}
