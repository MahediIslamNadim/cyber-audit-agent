"""Offline pytest suite for RT-105 SatelliteSpaceLinkGnssAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.satellite_space_link_gnss_auditor import SatelliteSpaceLinkGnssAuditor


def test_detects_all_twelve_sat_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (SAT-001..SAT-012) trigger accurately with secret redaction."""
    synthetic_sdls = "SDLS_Key_" + "OrbitSecret223344"

    (tmp_path / "ground_station.yaml").write_text(
        "ccsds_sdls_enabled: false\n"
        "tc_auth_enabled: false\n"
        "tc_anti_replay_enabled: false\n"
        f'sdls_master_key: "{synthetic_sdls}"\n'
        "gnss_anti_spoofing: false\n"
        "verify_fsw_signature: false\n"
        'ground_station_bind: "0.0.0.0"\n'
        'sdls_cipher: "aes-ecb"\n'
        "verify_tle_integrity: false\n"
        'tle_feed_url: "http://tle.space.example.com/catalog.txt"\n'
        "fsw_safe_mode_watchdog_sec: 0\n"
        "tc_audit_log_enabled: false\n",
        encoding="utf-8",
    )

    auditor = SatelliteSpaceLinkGnssAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"SAT-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 1

    for finding in report.findings:
        assert synthetic_sdls not in finding.evidence
        if finding.rule_id == "SAT-004":
            assert "[REDACTED]" in finding.evidence


def test_hardened_satellite_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened CCSDS/SDLS & GNSS ground-station baseline passes cleanly."""
    (tmp_path / "ground_station.yaml").write_text(
        "ccsds_sdls_enabled: true\n"
        "tc_auth_enabled: true\n"
        "tc_anti_replay_enabled: true\n"
        'sdls_master_key: "${secrets.HSM_SDLS_MASTER_KEY}"\n'
        "gnss_anti_spoofing: true\n"
        "verify_fsw_signature: true\n"
        'ground_station_bind: "10.20.30.10"\n'
        'sdls_cipher: "aes-256-gcm"\n'
        "verify_tle_integrity: true\n"
        'tle_feed_url: "https://tle.space.example.com/catalog.txt"\n'
        "fsw_safe_mode_watchdog_sec: 60\n"
        "tc_audit_log_enabled: true\n",
        encoding="utf-8",
    )

    auditor = SatelliteSpaceLinkGnssAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No satellite ground-station, space-link, or GNSS security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file JSON auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "sdls_policy.json"
    target_file.write_text(
        '{\n'
        '  "moc_backhaul_tls": false,\n'
        '  "rf_jamming_alert_log": false\n'
        '}\n',
        encoding="utf-8",
    )

    auditor = SatelliteSpaceLinkGnssAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"SAT-010", "SAT-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "SAT-010" in md
    assert "SAT-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/SatelliteSpaceLinkGnssAuditor"
