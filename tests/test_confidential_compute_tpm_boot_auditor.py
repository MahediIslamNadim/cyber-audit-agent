"""Offline pytest suite for RT-99 ConfidentialComputeTpmBootAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.confidential_compute_tpm_boot_auditor import ConfidentialComputeTpmBootAuditor


def test_detects_all_twelve_tee_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (TEE-001..TEE-012) trigger accurately with secret redaction."""
    synthetic_luks = "LUKS_" + "DiskSecret998877"

    # TEE-001, TEE-002, TEE-008
    (tmp_path / "grub").write_text(
        'GRUB_CMDLINE_LINUX="module.sig_enforce=0 lockdown=none mitigations=off"\n',
        encoding="utf-8",
    )

    # TEE-003, TEE-004, TEE-005, TEE-006, TEE-007, TEE-009, TEE-011, TEE-012
    (tmp_path / "enclave_policy.yaml").write_text(
        "verify_attestation_quote: false\n"
        "enclave_debug_mode: true\n"
        "tpm_pcr_bank: sha1\n"
        f'luks_passphrase: "{synthetic_luks}"\n'
        "enable_vtpm: false\n"
        'allowed_mrenclave: "*"\n'
        "kbs_tls_verify: false\n"
        "attestation_audit_log: false\n",
        encoding="utf-8",
    )

    # TEE-010
    (tmp_path / "init_tpm.sh").write_text(
        "chmod 0666 /dev/tpm0\n",
        encoding="utf-8",
    )

    auditor = ConfidentialComputeTpmBootAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"TEE-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 3

    # Verify secret is redacted in evidence
    for finding in report.findings:
        assert synthetic_luks not in finding.evidence
        if finding.rule_id == "TEE-006":
            assert "[REDACTED]" in finding.evidence


def test_hardened_tee_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened TPM, Secure Boot & Confidential Computing baseline passes cleanly."""
    (tmp_path / "grub").write_text(
        'GRUB_CMDLINE_LINUX="module.sig_enforce=1 lockdown=confidentiality"\n',
        encoding="utf-8",
    )
    (tmp_path / "enclave_policy.yaml").write_text(
        "enable_secure_boot: true\n"
        "grub_password_enabled: true\n"
        "verify_attestation_quote: true\n"
        "enclave_debug_mode: false\n"
        "tpm_pcr_bank: sha256\n"
        "tpm_pcr_binding: true\n"
        'luks_passphrase: "${secrets.LUKS_KEY}"\n'
        "enable_vtpm: true\n"
        "verify_mrenclave: true\n"
        "kbs_tls_verify: true\n"
        "attestation_audit_log: true\n",
        encoding="utf-8",
    )

    auditor = ConfidentialComputeTpmBootAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No TPM, Secure Boot, or Confidential Computing security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "kbs.yaml"
    target_file.write_text(
        "verify_kbs_tls: false\n"
        "ima_audit_enabled: false\n",
        encoding="utf-8",
    )

    auditor = ConfidentialComputeTpmBootAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"TEE-011", "TEE-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "TEE-011" in md
    assert "TEE-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/ConfidentialComputeTpmBootAuditor"
