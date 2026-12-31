"""Offline unit tests for RT-71 IoT, Embedded Firmware & ICS/SCADA Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.iot_firmware_ics_auditor import (
    IoTFirmwareICSAuditor,
    audit_iot_ics_stack,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_detects_all_12_iot_ics_rules_and_redacts_secrets(tmp_path: Path) -> None:
    fake_mqtt_pw = "IoTFleet_" + "8877665544Aa!"

    _write(
        tmp_path / "mosquitto.conf",
        (
            "allow_anonymous true\n"
            "bridge_insecure true\n"
            "log_type none\n"
            "max_connections -1\n"
        ),
    )

    _write(
        tmp_path / "mqtt.acl",
        (
            "topic readwrite #\n"
        ),
    )

    _write(
        tmp_path / "sdkconfig",
        (
            "CONFIG_SECURE_BOOT=n\n"
            "CONFIG_SECURE_FLASH_ENC_ENABLED=n\n"
            "CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY=y\n"
        ),
    )

    _write(
        tmp_path / "inittab",
        (
            "::respawn:/bin/sh\n"
            "telnetd -l /bin/sh\n"
        ),
    )

    _write(
        tmp_path / "opcua.yaml",
        (
            "opcua:\n"
            "  SecurityPolicy: None\n"
            "  ota_url: http://firmware.example.com/v2.bin\n"
            "  ics_audit_log: false\n"
        ),
    )

    _write(
        tmp_path / "firmware_device.c",
        (
            f'#define MQTT_PASSWORD = "{fake_mqtt_pw}"\n'
            "void parse_cmd(const char *src) {\n"
            "    char buf[32];\n"
            "    strcpy(buf, src);\n"
            "}\n"
        ),
    )

    report = audit_iot_ics_stack(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"IOT-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}"
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.scanned_files == 6

    all_evidence = "\n".join(f.evidence for f in report.findings)
    assert fake_mqtt_pw not in all_evidence
    assert "[REDACTED]" in all_evidence


def test_hardened_iot_ics_config_produces_zero_findings(tmp_path: Path) -> None:
    _write(
        tmp_path / "mosquitto.conf",
        (
            "allow_anonymous false\n"
            "bridge_insecure false\n"
            "log_type error\n"
            "connection_messages true\n"
            "max_connections 500\n"
            "max_packet_size 65536\n"
        ),
    )

    _write(
        tmp_path / "mqtt.acl",
        (
            "pattern readwrite devices/%c/#\n"
        ),
    )

    _write(
        tmp_path / "sdkconfig",
        (
            "CONFIG_SECURE_BOOT=y\n"
            "CONFIG_SECURE_FLASH_ENC_ENABLED=y\n"
            "CONFIG_NVS_ENCRYPTION=y\n"
        ),
    )

    _write(
        tmp_path / "opcua.yaml",
        (
            "opcua:\n"
            "  SecurityPolicy: Basic256Sha256\n"
            "  ota_url: https://firmware.example.com/v2.bin\n"
            "  ics_audit_log: true\n"
        ),
    )

    _write(
        tmp_path / "firmware_device.c",
        (
            "void parse_cmd(const char *src) {\n"
            "    char buf[32];\n"
            '    snprintf(buf, sizeof(buf), "%s", src);\n'
            "}\n"
        ),
    )

    report = IoTFirmwareICSAuditor().audit_directory(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"


def test_sarif_and_markdown_export_structure(tmp_path: Path) -> None:
    _write(
        tmp_path / "mosquitto.conf",
        "allow_anonymous true\n",
    )

    report = audit_iot_ics_stack(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "IOT-001"

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cyber-audit-agent/iot-firmware-ics-auditor"
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "IOT-001"

    md = report.to_markdown()
    assert "# IoT, Embedded Firmware & ICS/SCADA Security Audit Report" in md
    assert "IOT-001" in md
    as_dict = report.to_dict()
    assert as_dict["risk_score"] == 25
    assert as_dict["grade"] == "C"
