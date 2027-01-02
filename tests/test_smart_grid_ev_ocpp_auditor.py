"""Offline pytest suite for RT-106 SmartGridEvOcppAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.smart_grid_ev_ocpp_auditor import SmartGridEvOcppAuditor


def test_detects_all_twelve_evg_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (EVG-001..EVG-012) trigger accurately with secret redaction."""
    synthetic_pw = "OCPP_Pass_" + "GridSecret998877"

    (tmp_path / "csms.yaml").write_text(
        "ocpp_security_profile: 1\n"
        "ocpp_client_cert_verify: false\n"
        "iso15118_verify_v2g_cert: false\n"
        f'ocpp_basic_auth_password: "{synthetic_pw}"\n'
        "ocpp_signed_firmware_required: false\n"
        "iec62351_auth_enabled: false\n"
        "evse_debug_interface_open: true\n"
        "der_remote_disconnect_auth: false\n"
        "rfid_uid_only_auth: true\n"
        'ocpp_firmware_url: "http://ota.evse.example.com/fw.bin"\n'
        "max_offline_kwh_limit: 0\n"
        "ocpp_security_events_enabled: false\n",
        encoding="utf-8",
    )

    auditor = SmartGridEvOcppAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"EVG-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 1

    for finding in report.findings:
        assert synthetic_pw not in finding.evidence
        if finding.rule_id == "EVG-004":
            assert "[REDACTED]" in finding.evidence


def test_hardened_smart_grid_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened OCPP 2.0.1 Profile 3 / ISO 15118 / IEC 62351 baseline passes cleanly."""
    (tmp_path / "csms.yaml").write_text(
        "ocpp_security_profile: 3\n"
        "ocpp_tls_enabled: true\n"
        "ocpp_client_cert_verify: true\n"
        "iso15118_verify_v2g_cert: true\n"
        'ocpp_basic_auth_password: "${secrets.OCPP_CHARGER_SECRET}"\n'
        "ocpp_signed_firmware_required: true\n"
        "iec62351_auth_enabled: true\n"
        "evse_debug_interface_open: false\n"
        "der_remote_disconnect_auth: true\n"
        "rfid_uid_only_auth: false\n"
        'ocpp_firmware_url: "https://ota.evse.example.com/fw.bin"\n'
        "max_offline_kwh_limit: 25\n"
        "ocpp_security_events_enabled: true\n",
        encoding="utf-8",
    )

    auditor = SmartGridEvOcppAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No Smart Grid, EV charging, or DER inverter security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file JSON auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "ocpp_config.json"
    target_file.write_text(
        '{\n'
        '  "der_cloud_tls_verify": false,\n'
        '  "signed_meter_values": false\n'
        '}\n',
        encoding="utf-8",
    )

    auditor = SmartGridEvOcppAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"EVG-010", "EVG-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "EVG-010" in md
    assert "EVG-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/SmartGridEvOcppAuditor"
