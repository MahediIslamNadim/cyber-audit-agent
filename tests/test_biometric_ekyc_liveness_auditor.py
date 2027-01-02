"""Offline pytest suite for RT-102 BiometricEkycLivenessAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.biometric_ekyc_liveness_auditor import BiometricEkycLivenessAuditor


def test_detects_all_twelve_biometric_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (BIO-001..BIO-012) trigger accurately with secret redaction."""
    synthetic_key = "ekyc_live_" + "VendorSecret112233"

    (tmp_path / "biometric_policy.yaml").write_text(
        "liveness_check_enabled: false\n"
        "encrypt_biometric_template: false\n"
        "biometric_match_threshold: 0.45\n"
        "deepfake_detection_enabled: false\n"
        f'ekyc_api_key: "{synthetic_key}"\n'
        "cancelable_biometrics: false\n"
        "client_only_biometric_auth: true\n"
        "biometric_max_attempts: 0\n"
        "require_biometric_consent: false\n"
        'ekyc_api_url: "http://kyc.vendor.example.com/v1/verify"\n'
        "expose_biometric_embedding: true\n"
        "biometric_audit_log: false\n",
        encoding="utf-8",
    )

    auditor = BiometricEkycLivenessAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"BIO-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 1

    for finding in report.findings:
        assert synthetic_key not in finding.evidence
        if finding.rule_id == "BIO-005":
            assert "[REDACTED]" in finding.evidence


def test_hardened_biometric_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened biometric & eKYC baseline passes with zero findings."""
    (tmp_path / "biometric_policy.yaml").write_text(
        "liveness_check_enabled: true\n"
        "encrypt_biometric_template: true\n"
        "biometric_match_threshold: 0.92\n"
        "deepfake_detection_enabled: true\n"
        'ekyc_api_key: "${secrets.EKYC_API_KEY}"\n'
        "cancelable_biometrics: true\n"
        "client_only_biometric_auth: false\n"
        "biometric_max_attempts: 3\n"
        "require_biometric_consent: true\n"
        "biometric_retention_days: 30\n"
        'ekyc_api_url: "https://kyc.vendor.example.com/v1/verify"\n'
        "expose_biometric_embedding: false\n"
        "biometric_audit_log: true\n",
        encoding="utf-8",
    )

    auditor = BiometricEkycLivenessAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No biometric authentication, eKYC, or liveness security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file JSON auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "liveness_config.json"
    target_file.write_text(
        '{\n'
        '  "ekyc_tls_verify": false,\n'
        '  "log_spoof_attempts": false\n'
        '}\n',
        encoding="utf-8",
    )

    auditor = BiometricEkycLivenessAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"BIO-010", "BIO-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "BIO-010" in md
    assert "BIO-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/BiometricEkycLivenessAuditor"
