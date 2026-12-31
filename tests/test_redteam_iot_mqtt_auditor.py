"""Unit tests for RT-49 IoT, Embedded Firmware, MQTT/CoAP & Edge Device Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_iot_mqtt_auditor import (
    IoTMqttAuditReport,
    IoTMqttSecurityAuditor,
    redact_secrets,
    run_iot_mqtt_audit,
)


class TestRuleIO001MqttAnonymous:
    def test_detects_anonymous_mqtt_broker_configs(self) -> None:
        cfg = (
            "allow_anonymous true\n"
            "EMQX_ALLOW_ANONYMOUS=true\n"
        )
        auditor = IoTMqttSecurityAuditor()
        findings = auditor.scan_text(cfg, "mosquitto.conf")
        io001 = [f for f in findings if f.rule_id == "IO-001"]
        assert len(io001) == 2
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-306" for f in io001)

    def test_allows_authenticated_mqtt_config(self) -> None:
        cfg = "allow_anonymous false\npassword_file /etc/mosquitto/passwd\n"
        auditor = IoTMqttSecurityAuditor()
        findings = auditor.scan_text(cfg, "mosquitto.conf")
        assert [f for f in findings if f.rule_id == "IO-001"] == []


class TestRuleIO002UnencryptedTransport:
    def test_detects_plaintext_mqtt_and_tls_bypass(self) -> None:
        code = (
            "listener 1883 0.0.0.0\n"
            'BROKER = "mqtt://broker.iot.example.com:1883"\n'
            "client.tls_insecure_set(True)\n"
            "client.setInsecure();\n"
        )
        auditor = IoTMqttSecurityAuditor()
        findings = auditor.scan_text(code, "device.py")
        io002 = [f for f in findings if f.rule_id == "IO-002"]
        assert len(io002) == 4
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-319" for f in io002)

    def test_allows_localhost_mqtt_and_tls_broker(self) -> None:
        code = (
            'LOCAL = "mqtt://127.0.0.1:1883"\n'
            'PROD = "mqtts://broker.iot.example.com:8883"\n'
        )
        auditor = IoTMqttSecurityAuditor()
        findings = auditor.scan_text(code, "safe_device.py")
        assert [f for f in findings if f.rule_id == "IO-002"] == []


class TestRuleIO003WildcardAcl:
    def test_detects_global_wildcard_mqtt_acl(self) -> None:
        acl = (
            "topic readwrite #\n"
            "pattern #\n"
        )
        auditor = IoTMqttSecurityAuditor()
        findings = auditor.scan_text(acl, "aclfile")
        io003 = [f for f in findings if f.rule_id == "IO-003"]
        assert len(io003) == 2
        assert all(f.severity == "HIGH" and f.cwe == "CWE-284" for f in io003)

    def test_allows_scoped_device_acl(self) -> None:
        acl = "pattern readwrite devices/%u/telemetry\n"
        auditor = IoTMqttSecurityAuditor()
        findings = auditor.scan_text(acl, "aclfile")
        assert [f for f in findings if f.rule_id == "IO-003"] == []


class TestRuleIO004UnsafeOta:
    def test_detects_plaintext_and_unsigned_ota(self) -> None:
        cfg = (
            'OTA_UPDATE_URL = "http://ota.example.com/firmware.bin"\n'
            "verify_firmware_signature = False\n"
            "CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP=y\n"
        )
        auditor = IoTMqttSecurityAuditor()
        findings = auditor.scan_text(cfg, "ota.py")
        io004 = [f for f in findings if f.rule_id == "IO-004"]
        assert len(io004) == 3
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-494" for f in io004)


class TestRuleIO005HardcodedIotCredentials:
    def test_detects_hardcoded_wifi_and_mqtt_secrets_with_redaction(self) -> None:
        fake_psk = "Factory" + "WifiSecret99"
        code = (
            f'WIFI_PASSWORD = "{fake_psk}"\n'
            f'MQTT_URL = "mqtts://sensor01:{fake_psk}@broker.example.com:8883"\n'
        )
        auditor = IoTMqttSecurityAuditor()
        findings = auditor.scan_text(code, "config.h")
        io005 = [f for f in findings if f.rule_id == "IO-005"]
        assert len(io005) == 2
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-798" for f in io005)
        for f in io005:
            assert fake_psk not in f.evidence
            assert "[REDACTED]" in f.evidence


class TestRuleIO006EdgeDebug:
    def test_detects_telnetd_opcua_none_and_jtag_enabled(self) -> None:
        cfg = (
            "telnetd -l /bin/sh -p 23\n"
            "OPCUA_SECURITY_POLICY=None\n"
            "enable_jtag = true\n"
            "CONFIG_SECURE_FLASH_ENC_ENABLED=n\n"
        )
        auditor = IoTMqttSecurityAuditor()
        findings = auditor.scan_text(cfg, "sdkconfig")
        io006 = [f for f in findings if f.rule_id == "IO-006"]
        assert len(io006) == 4
        assert all(f.severity == "HIGH" and f.cwe == "CWE-284" for f in io006)


class TestDirectoryAndReporting:
    def test_redact_secrets_masks_mqtt_urls(self) -> None:
        masked = redact_secrets("mqtts://edge:secretpass99@broker.internal:8883")
        assert "secretpass99" not in masked
        assert "[REDACTED]" in masked

    def test_directory_scan_and_reporting(self, tmp_path: Path) -> None:
        (tmp_path / "mosquitto.conf").write_text("allow_anonymous true\n", encoding="utf-8")
        (tmp_path / "aclfile").write_text("topic readwrite #\n", encoding="utf-8")
        ignored = tmp_path / "build"
        ignored.mkdir()
        (ignored / "ota.py").write_text("verify_firmware_signature = False\n", encoding="utf-8")

        report = run_iot_mqtt_audit(tmp_path)
        assert isinstance(report, IoTMqttAuditReport)
        assert report.files_scanned == 2
        assert report.risk_score == 40
        assert report.grade == "D"

        parsed = json.loads(report.to_json())
        assert parsed["total_findings"] == 2
        assert parsed["severity_counts"]["CRITICAL"] == 1
        assert parsed["severity_counts"]["HIGH"] == 1

        md = report.to_markdown()
        assert "RT-49 IoT, Embedded Firmware, MQTT/CoAP & Edge Device Security Audit" in md
        assert "IO-001" in md
        assert "IO-003" in md

    def test_clean_directory_gets_grade_a(self, tmp_path: Path) -> None:
        (tmp_path / "mosquitto.conf").write_text("allow_anonymous false\n", encoding="utf-8")
        report = run_iot_mqtt_audit(tmp_path)
        assert report.risk_score == 0
        assert report.grade == "A"
        assert "No IoT, firmware, MQTT, or edge device security vulnerabilities detected." in report.to_markdown()
