"""Offline pytest suite for RT-103 IndustrialScadaOtIcsAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.industrial_scada_ot_ics_auditor import IndustrialScadaOtIcsAuditor


def test_detects_all_twelve_ics_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (ICS-001..ICS-012) trigger accurately with secret redaction."""
    synthetic_plc_pass = "PLC_Eng_" + "SecretPass554433"

    (tmp_path / "opcua_server.yaml").write_text(
        'opcua_security_policy: "None"\n'
        "modbus_tls_enabled: false\n"
        "dnp3_secure_auth: false\n"
        "ot_dmz_enforced: false\n"
        f'plc_engineering_password: "{synthetic_plc_pass}"\n'
        "modbus_allow_write_coils: true\n"
        "bacnet_sc_enabled: false\n"
        "verify_plc_firmware_signature: false\n"
        "plc_telnet_enabled: true\n"
        "sis_bpcs_isolated: false\n"
        "plc_watchdog_timeout_ms: 0\n"
        "ics_command_audit_log: false\n",
        encoding="utf-8",
    )

    auditor = IndustrialScadaOtIcsAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"ICS-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 1

    for finding in report.findings:
        assert synthetic_plc_pass not in finding.evidence
        if finding.rule_id == "ICS-005":
            assert "[REDACTED]" in finding.evidence


def test_hardened_ics_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened IEC 62443 / Purdue Model OT/ICS baseline passes cleanly."""
    (tmp_path / "opcua_server.yaml").write_text(
        'opcua_security_policy: "Basic256Sha256"\n'
        "opcua_allow_anonymous: false\n"
        "modbus_tls_enabled: true\n"
        "dnp3_secure_auth: true\n"
        "ot_dmz_enforced: true\n"
        'plc_engineering_password: "${secrets.PLC_PAM_SECRET}"\n'
        "modbus_read_only_mode: true\n"
        "bacnet_sc_enabled: true\n"
        "verify_plc_firmware_signature: true\n"
        "plc_telnet_enabled: false\n"
        "sis_bpcs_isolated: true\n"
        "plc_watchdog_timeout_ms: 500\n"
        "ics_command_audit_log: true\n",
        encoding="utf-8",
    )

    auditor = IndustrialScadaOtIcsAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No Industrial SCADA or OT/ICS security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file JSON auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "plc_config.json"
    target_file.write_text(
        '{\n'
        '  "bacnet_broadcast_open": true,\n'
        '  "ot_ids_monitoring": false\n'
        '}\n',
        encoding="utf-8",
    )

    auditor = IndustrialScadaOtIcsAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"ICS-007", "ICS-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "ICS-007" in md
    assert "ICS-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/IndustrialScadaOtIcsAuditor"
