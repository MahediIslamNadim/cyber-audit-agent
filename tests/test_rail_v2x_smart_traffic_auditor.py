"""Offline unit tests for Rail Signaling, V2X & Smart-Traffic Security Auditor (RT-110)."""

from __future__ import annotations

import json
from pathlib import Path

from agents.rail_v2x_smart_traffic_auditor import (
    RailV2XSmartTrafficAuditor,
    audit_rail_v2x_smart_traffic,
)


def test_detects_all_twelve_rail_v2x_rules_and_redacts_secrets(tmp_path: Path) -> None:
    vuln_cfg = tmp_path / "wayside_rsu_insecure.yaml"
    synthetic_secret = "EuroradioKmacTestKey7788"
    vuln_cfg.write_text(
        "\n".join(
            [
                "cbtc_radio_encryption: false",
                "v2x_ieee1609_sig_verify: false",
                "ntcip_auth_required: false",
                f"euroradio_kmac_key: {synthetic_secret}",
                "passenger_wifi_signaling_isolated: false",
                "rsu_ota_signature_verify: false",
                "signal_conflict_monitor_bypass: true",
                "rsu_ssh_exposed_wan: true",
                "jru_audit_logging: false",
                "scms_crl_check: false",
                "v2x_bsm_rate_limit: false",
                "v2x_pseudonym_rotation: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_rail_v2x_smart_traffic(tmp_path)
    found_ids = {f.rule_id for f in report.findings}
    expected_ids = {f"RAILV2X-{i:03d}" for i in range(1, 13)}

    assert report.files_scanned == 1
    assert found_ids == expected_ids
    assert report.risk_score == 100
    assert report.grade == "F"

    # Verify hardcoded EURORADIO KMAC key is automatically redacted
    secret_finding = next(f for f in report.findings if f.rule_id == "RAILV2X-004")
    assert synthetic_secret not in secret_finding.evidence
    assert "[REDACTED]" in secret_finding.evidence
    assert synthetic_secret not in report.to_markdown()
    assert synthetic_secret not in json.dumps(report.to_sarif())


def test_hardened_rail_v2x_baseline_scores_grade_a(tmp_path: Path) -> None:
    hardened = tmp_path / "wayside_rsu_hardened.yaml"
    hardened.write_text(
        "\n".join(
            [
                "cbtc_radio_encryption: true",
                "ntcip_transport: snmpv3_authpriv",
                "v2x_ieee1609_sig_verify: true",
                "ertms_mac_verify: true",
                "ntcip_auth_required: true",
                "rsu_anonymous_admin: false",
                "euroradio_kmac_key: ${EURORADIO_HSM_KEY_REF}",
                "passenger_wifi_signaling_isolated: true",
                "rsu_ota_signature_verify: true",
                "signal_conflict_monitor_bypass: false",
                "v2x_plausibility_check: true",
                "rsu_ssh_exposed_wan: false",
                "jru_audit_logging: true",
                "scms_crl_check: true",
                "v2x_bsm_rate_limit: true",
                "v2x_pseudonym_rotation: true",
                "signaling_debug_mode: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = RailV2XSmartTrafficAuditor().audit_path(tmp_path)
    assert report.files_scanned == 1
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No rail signaling, V2X, or smart-traffic security findings detected." in report.to_markdown()


def test_single_json_file_audit_and_export_formats(tmp_path: Path) -> None:
    json_cfg = tmp_path / "tmc_controller.json"
    json_cfg.write_text(
        json.dumps(
            {
                "ertms_mac_verify": False,
                "ntcip_snmp_bind": "0.0.0.0:161",
                "signaling_debug_mode": True,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    report = audit_rail_v2x_smart_traffic(json_cfg)
    found_ids = {f.rule_id for f in report.findings}
    assert found_ids == {"RAILV2X-002", "RAILV2X-008", "RAILV2X-012"}
    assert report.risk_score == 43
    assert report.grade == "D"

    as_dict = report.to_dict()
    assert as_dict["auditor"] == "rail_v2x_smart_traffic_auditor"
    assert as_dict["total_findings"] == 3
    assert as_dict["severity_counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1}

    markdown = report.to_markdown()
    assert "RAILV2X-002" in markdown
    assert "RAILV2X-008" in markdown
    assert "RAILV2X-012" in markdown

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 3
