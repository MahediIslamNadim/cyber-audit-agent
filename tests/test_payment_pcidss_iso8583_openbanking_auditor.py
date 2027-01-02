"""Offline unit tests for Payment, PCI-DSS, ISO 8583 & Open Banking Security Auditor (RT-109)."""

from __future__ import annotations

import json
from pathlib import Path

from agents.payment_pcidss_iso8583_openbanking_auditor import (
    PaymentPCIDSSOpenBankingAuditor,
    audit_payment_pcidss_openbanking,
)


def test_detects_all_twelve_payment_pcidss_rules_and_redacts_secrets(tmp_path: Path) -> None:
    vuln_cfg = tmp_path / "payment_switch_insecure.yaml"
    synthetic_secret = "HsmLmkTestKey445566"
    vuln_cfg.write_text(
        "\n".join(
            [
                "store_cvv: true",
                "iso8583_tls_enabled: false",
                "webhook_signature_verify: false",
                f"hsm_lmk_key: {synthetic_secret}",
                "emv_3ds2_required: false",
                "fapi_mtls_required: false",
                "cde_network_segmentation: false",
                "pin_block_cipher: 3des_ecb",
                "pci_audit_logging: false",
                "trust_client_payment_amount: true",
                "card_velocity_limit_enabled: false",
                "expose_raw_iso8583_response: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_payment_pcidss_openbanking(tmp_path)
    found_ids = {f.rule_id for f in report.findings}
    expected_ids = {f"PAYPCI-{i:03d}" for i in range(1, 13)}

    assert report.files_scanned == 1
    assert found_ids == expected_ids
    assert report.risk_score == 100
    assert report.grade == "F"

    # Verify hardcoded HSM/gateway secret is automatically redacted
    secret_finding = next(f for f in report.findings if f.rule_id == "PAYPCI-004")
    assert synthetic_secret not in secret_finding.evidence
    assert "[REDACTED]" in secret_finding.evidence
    assert synthetic_secret not in report.to_markdown()
    assert synthetic_secret not in json.dumps(report.to_sarif())


def test_hardened_payment_pcidss_baseline_scores_grade_a(tmp_path: Path) -> None:
    hardened = tmp_path / "payment_switch_hardened.yaml"
    hardened.write_text(
        "\n".join(
            [
                "store_cvv: false",
                "log_full_pan: false",
                "pan_encryption_enabled: true",
                "iso8583_tls_enabled: true",
                "pos_p2pe_enabled: true",
                "payment_switch_url: https://switch.internal:8443/iso8583",
                "webhook_signature_verify: true",
                "payment_idempotency_required: true",
                "hsm_lmk_key: ${HSM_LMK_SLOT_REF}",
                "emv_3ds2_required: true",
                "psd2_sca_bypass: false",
                "fapi_mtls_required: true",
                "cde_network_segmentation: true",
                "pin_block_cipher: aes_128_format4",
                "dukpt_key_rotation: true",
                "pci_audit_logging: true",
                "trust_client_payment_amount: false",
                "currency_mismatch_check: true",
                "card_velocity_limit_enabled: true",
                "expose_raw_iso8583_response: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = PaymentPCIDSSOpenBankingAuditor().audit_path(tmp_path)
    assert report.files_scanned == 1
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No payment, PCI-DSS, ISO 8583, or Open Banking security findings detected." in report.to_markdown()


def test_single_json_file_audit_and_export_formats(tmp_path: Path) -> None:
    json_cfg = tmp_path / "openbanking_gateway.json"
    json_cfg.write_text(
        json.dumps(
            {
                "iso8583_mac_verify": False,
                "qwac_cert_validation": False,
                "pos_debug_shell_enabled": True,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    report = audit_payment_pcidss_openbanking(json_cfg)
    found_ids = {f.rule_id for f in report.findings}
    assert found_ids == {"PAYPCI-003", "PAYPCI-006", "PAYPCI-012"}
    assert report.risk_score == 43
    assert report.grade == "D"

    as_dict = report.to_dict()
    assert as_dict["auditor"] == "payment_pcidss_iso8583_openbanking_auditor"
    assert as_dict["total_findings"] == 3
    assert as_dict["severity_counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1}

    markdown = report.to_markdown()
    assert "PAYPCI-003" in markdown
    assert "PAYPCI-006" in markdown
    assert "PAYPCI-012" in markdown

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 3
