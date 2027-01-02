"""Offline unit tests for Data Center BMC, IPMI & Redfish OOB Security Auditor (RT-115)."""

from __future__ import annotations

import json
from pathlib import Path

from agents.bmc_ipmi_redfish_oob_auditor import (
    BMCIPMIRedfishOOBAuditor,
    audit_bmc_ipmi_redfish_oob,
)


def test_detects_all_twelve_bmc_redfish_rules_and_redacts_secrets(tmp_path: Path) -> None:
    vuln_cfg = tmp_path / "oob_bmc_insecure.yaml"
    synthetic_secret = "IdracRootTestPass223344"
    vuln_cfg.write_text(
        "\n".join(
            [
                "ipmi_cipher_zero_enabled: true",
                "redfish_auth_required: false",
                "redfish_url: http://bmc-node01.oob.local/redfish/v1",
                f"idrac_root_password: {synthetic_secret}",
                "bmc_oob_vlan_isolated: false",
                "bmc_firmware_sig_verify: false",
                "bmc_telnet_enabled: true",
                "bmc_kcs_allow_all: true",
                "bmc_sel_syslog_forwarding: false",
                "redfish_tls_verify: false",
                "bmc_account_lockout_enabled: false",
                "bmc_debug_shell_enabled: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_bmc_ipmi_redfish_oob(tmp_path)
    found_ids = {f.rule_id for f in report.findings}
    expected_ids = {f"BMCOOB-{i:03d}" for i in range(1, 13)}

    assert report.files_scanned == 1
    assert found_ids == expected_ids
    assert report.risk_score == 100
    assert report.grade == "F"

    # Verify hardcoded iDRAC password is automatically redacted
    secret_finding = next(f for f in report.findings if f.rule_id == "BMCOOB-004")
    assert synthetic_secret not in secret_finding.evidence
    assert "[REDACTED]" in secret_finding.evidence
    assert synthetic_secret not in report.to_markdown()
    assert synthetic_secret not in json.dumps(report.to_sarif())


def test_hardened_bmc_redfish_baseline_scores_grade_a(tmp_path: Path) -> None:
    hardened = tmp_path / "oob_bmc_hardened.yaml"
    hardened.write_text(
        "\n".join(
            [
                "ipmi_cipher_zero_enabled: false",
                "ipmi_v15_enabled: false",
                "redfish_auth_required: true",
                "bmc_anonymous_access: false",
                "redfish_url: https://bmc-node01.oob.internal/redfish/v1",
                "bmc_kvm_encryption: true",
                "idrac_root_password: ${VAULT_BMC_ROOT_PASS}",
                "bmc_oob_vlan_isolated: true",
                "bmc_public_ip_exposed: false",
                "bmc_firmware_sig_verify: true",
                "firmware_anti_rollback_enabled: true",
                "bmc_telnet_enabled: false",
                "bmc_kcs_allow_all: false",
                "ipmi_inband_kcs_restricted: true",
                "bmc_sel_syslog_forwarding: true",
                "redfish_tls_verify: true",
                "openbmc_mtls_enabled: true",
                "bmc_account_lockout_enabled: true",
                "bmc_debug_shell_enabled: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = BMCIPMIRedfishOOBAuditor().audit_path(tmp_path)
    assert report.files_scanned == 1
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No BMC, IPMI, Redfish, or out-of-band management security findings detected." in report.to_markdown()


def test_single_json_file_audit_and_export_formats(tmp_path: Path) -> None:
    json_cfg = tmp_path / "openbmc_node.json"
    json_cfg.write_text(
        json.dumps(
            {
                "bmc_anonymous_access": True,
                "bmc_allow_unsigned_flash": True,
                "redfish_verbose_oem_errors": True,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    report = audit_bmc_ipmi_redfish_oob(json_cfg)
    found_ids = {f.rule_id for f in report.findings}
    assert found_ids == {"BMCOOB-002", "BMCOOB-006", "BMCOOB-012"}
    assert report.risk_score == 43
    assert report.grade == "D"

    as_dict = report.to_dict()
    assert as_dict["auditor"] == "bmc_ipmi_redfish_oob_auditor"
    assert as_dict["total_findings"] == 3
    assert as_dict["severity_counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1}

    markdown = report.to_markdown()
    assert "BMCOOB-002" in markdown
    assert "BMCOOB-006" in markdown
    assert "BMCOOB-012" in markdown

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 3
