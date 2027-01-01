"""Offline pytest suite for RT-95 Telecom5GLoRaWanRfAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.telecom_5g_lorawan_rf_auditor import Telecom5GLoRaWanRfAuditor


def test_detects_all_twelve_telecom_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (TEL-001..TEL-012) trigger accurately with secret redaction."""
    synthetic_usim_k = "465B5CE8" + "B199B49FAA5F0A2E"
    synthetic_app_key = "2B7E1516" + "28AED2A6ABF71588"

    # TEL-001, TEL-002, TEL-003, TEL-004, TEL-006, TEL-007, TEL-008, TEL-010, TEL-011, TEL-012
    (tmp_path / "open5gs_core.yaml").write_text(
        "integrity_order: [NIA2, NIA0]\n"
        "sbi_scheme: http\n"
        "nrf_oauth2: false\n"
        f'usim_k: "{synthetic_usim_k}"\n'
        'pfcp_bind: "0.0.0.0"\n'
        "suci_concealment: false\n"
        "diameter_tls: false\n"
        "auto_provision_sim: true\n"
        "open5gs_webui_auth: false\n"
        "signaling_audit_log: false\n",
        encoding="utf-8",
    )

    # TEL-004, TEL-005, TEL-009
    (tmp_path / "chirpstack.toml").write_text(
        'lorawan_activation = "abp"\n'
        "disable_fcnt_check = true\n"
        f'lorawan_app_key = "{synthetic_app_key}"\n'
        'gateway_udp_bind = "0.0.0.0:1700"\n',
        encoding="utf-8",
    )

    auditor = Telecom5GLoRaWanRfAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"TEL-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 2

    # Ensure raw keys are redacted in evidence
    for finding in report.findings:
        assert synthetic_usim_k not in finding.evidence
        assert synthetic_app_key not in finding.evidence
        if finding.rule_id == "TEL-004":
            assert "[REDACTED]" in finding.evidence


def test_hardened_telecom_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened 5G Core & LoRaWAN configuration passes cleanly."""
    (tmp_path / "open5gs_core.yaml").write_text(
        "integrity_order: [NIA2, NIA1]\n"
        "ciphering_order: [NEA2, NEA1]\n"
        "sbi_scheme: https\n"
        "nrf_oauth2: true\n"
        'usim_k: "${secrets.USIM_K}"\n'
        'pfcp_bind: "10.10.4.10"\n'
        "pfcp_ipsec_enabled: true\n"
        "suci_concealment: true\n"
        "diameter_tls: true\n"
        "auto_provision_sim: false\n"
        "open5gs_webui_auth: true\n"
        "signaling_audit_log: true\n",
        encoding="utf-8",
    )
    (tmp_path / "chirpstack.toml").write_text(
        'lorawan_activation = "otaa"\n'
        "disable_fcnt_check = false\n"
        "lorawan_mqtt_auth = true\n"
        "chirpstack_tls_enabled = true\n",
        encoding="utf-8",
    )

    auditor = Telecom5GLoRaWanRfAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No 5G Core, LoRaWAN, or Telecom RF security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "roaming.yaml"
    target_file.write_text(
        "roaming_sepp_tls: false\n"
        "sepp_audit_enabled: false\n",
        encoding="utf-8",
    )

    auditor = Telecom5GLoRaWanRfAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"TEL-008", "TEL-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "TEL-008" in md
    assert "TEL-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/Telecom5GLoRaWanRfAuditor"
