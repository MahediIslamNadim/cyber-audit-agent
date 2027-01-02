"""Offline unit tests for Maritime & Aviation Operational Systems Security Auditor (RT-108)."""

from __future__ import annotations

import json
from pathlib import Path

from agents.maritime_aviation_avionics_auditor import (
    MaritimeAviationAvionicsAuditor,
    audit_maritime_aviation_avionics,
)


def test_detects_all_twelve_maritime_aviation_rules_and_redacts_secrets(tmp_path: Path) -> None:
    vuln_cfg = tmp_path / "bridge_avionics_insecure.yaml"
    synthetic_secret = "VsatTestSecret998877"
    vuln_cfg.write_text(
        "\n".join(
            [
                "ais_feed_url: http://ais-gateway.local:10110/stream",
                "cpdlc_auth_required: false",
                "ecdis_auth_required: false",
                f"vsat_password: {synthetic_secret}",
                "ife_avionics_isolation: false",
                "enc_s63_signature_verify: false",
                "adsb_mlat_cross_check: false",
                "arinc615a_loader_exposed: true",
                "vdr_audit_logging: false",
                "satcom_tls_verify: false",
                "arinc664_traffic_policing: false",
                "avionics_debug_mode: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_maritime_aviation_avionics(tmp_path)
    found_ids = {f.rule_id for f in report.findings}
    expected_ids = {f"MARAV-{i:03d}" for i in range(1, 13)}

    assert report.files_scanned == 1
    assert found_ids == expected_ids
    assert report.risk_score == 100
    assert report.grade == "F"

    # Verify hardcoded secret is automatically redacted in evidence and exports
    secret_finding = next(f for f in report.findings if f.rule_id == "MARAV-004")
    assert synthetic_secret not in secret_finding.evidence
    assert "[REDACTED]" in secret_finding.evidence
    assert synthetic_secret not in report.to_markdown()
    assert synthetic_secret not in json.dumps(report.to_sarif())


def test_hardened_maritime_aviation_baseline_scores_grade_a(tmp_path: Path) -> None:
    hardened = tmp_path / "bridge_avionics_hardened.yaml"
    hardened.write_text(
        "\n".join(
            [
                "ais_feed_url: https://ais-gateway.internal:8443/stream",
                "vdl2_plaintext: false",
                "cpdlc_auth_required: true",
                "ais_signature_verify: true",
                "ecdis_auth_required: true",
                "bridge_gateway_anonymous: false",
                "vsat_password: ${VSAT_HSM_SECRET}",
                "ife_avionics_isolation: true",
                "enc_s63_signature_verify: true",
                "ecdis_usb_autorun: false",
                "adsb_mlat_cross_check: true",
                "arinc615a_loader_exposed: false",
                "vdr_audit_logging: true",
                "satcom_tls_verify: true",
                "arinc664_traffic_policing: true",
                "avionics_debug_mode: false",
                "adsb_private_tail_masking: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = MaritimeAviationAvionicsAuditor().audit_path(tmp_path)
    assert report.files_scanned == 1
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No maritime or aviation operational security findings detected." in report.to_markdown()


def test_single_json_file_audit_and_export_formats(tmp_path: Path) -> None:
    json_cfg = tmp_path / "avionics_gateway.json"
    json_cfg.write_text(
        json.dumps(
            {
                "acars_mac_check": False,
                "nmea_tcp_bind": "0.0.0.0:10110",
                "adsb_private_tail_masking": False,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    report = audit_maritime_aviation_avionics(json_cfg)
    found_ids = {f.rule_id for f in report.findings}
    assert found_ids == {"MARAV-002", "MARAV-008", "MARAV-012"}
    assert report.risk_score == 43
    assert report.grade == "D"

    as_dict = report.to_dict()
    assert as_dict["auditor"] == "maritime_aviation_avionics_auditor"
    assert as_dict["total_findings"] == 3
    assert as_dict["severity_counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1}

    markdown = report.to_markdown()
    assert "MARAV-002" in markdown
    assert "MARAV-008" in markdown
    assert "MARAV-012" in markdown

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 3
