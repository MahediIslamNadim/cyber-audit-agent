"""Offline pytest suite for RT-107 HealthcareFhirDicomHipaaAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.healthcare_fhir_dicom_hipaa_auditor import HealthcareFhirDicomHipaaAuditor


def test_detects_all_twelve_med_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (MED-001..MED-012) trigger accurately with secret redaction."""
    synthetic_secret = "FHIR_Sec_" + "ClinicalKey334455"

    (tmp_path / "hipaa_policy.yaml").write_text(
        "hl7_mllp_tls_enabled: false\n"
        "dicom_allow_anonymous: true\n"
        'fhir_oauth_scope: "system/*.*"\n'
        "phi_encryption_at_rest: false\n"
        f'fhir_client_secret: "{synthetic_secret}"\n'
        "medical_iot_vlan_isolated: false\n"
        "verify_iomt_firmware_sig: false\n"
        "log_patient_phi: true\n"
        'fhir_base_url: "http://fhir.hospital.example.com/r4"\n'
        "ehr_session_timeout_minutes: 0\n"
        "fhir_max_search_count: 0\n"
        "hipaa_audit_log_enabled: false\n",
        encoding="utf-8",
    )

    auditor = HealthcareFhirDicomHipaaAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"MED-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 1

    for finding in report.findings:
        assert synthetic_secret not in finding.evidence
        if finding.rule_id == "MED-005":
            assert "[REDACTED]" in finding.evidence


def test_hardened_healthcare_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened HL7/FHIR/DICOM & HIPAA baseline passes with zero findings."""
    (tmp_path / "hipaa_policy.yaml").write_text(
        "hl7_mllp_tls_enabled: true\n"
        "dicom_tls_enabled: true\n"
        "dicom_allow_anonymous: false\n"
        'fhir_oauth_scope: "patient/Observation.rs"\n'
        "phi_encryption_at_rest: true\n"
        'fhir_client_secret: "${secrets.FHIR_CLIENT_SECRET}"\n'
        "medical_iot_vlan_isolated: true\n"
        "verify_iomt_firmware_sig: true\n"
        "log_patient_phi: false\n"
        'fhir_base_url: "https://fhir.hospital.example.com/r4"\n'
        "ehr_session_timeout_minutes: 15\n"
        "fhir_max_search_count: 100\n"
        "hipaa_audit_log_enabled: true\n",
        encoding="utf-8",
    )

    auditor = HealthcareFhirDicomHipaaAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No healthcare clinical, medical IoT, or HIPAA PHI security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file JSON auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "fhir_config.json"
    target_file.write_text(
        '{\n'
        '  "fhir_tls_verify": false,\n'
        '  "atna_audit_logging": false\n'
        '}\n',
        encoding="utf-8",
    )

    auditor = HealthcareFhirDicomHipaaAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"MED-009", "MED-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "MED-009" in md
    assert "MED-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/HealthcareFhirDicomHipaaAuditor"
