"""Offline pytest suite for RT-84 HealthcareFHIRHIPAAAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.healthcare_fhir_hipaa_auditor import HealthcareFHIRHIPAAAuditor


def test_detects_all_12_healthcare_hipaa_rules_and_redacts_secrets(tmp_path: Path) -> None:
    synthetic_secret = "ehr_sec_" + "9876543210" + "abcdef"
    synthetic_ssn = "123-" + "45-" + "6789"

    py_file = tmp_path / "fhir_client.py"
    py_file.write_text(
        "\n".join(
            [
                "# Comment with fhir_auth_enabled: false is ignored",
                "SCOPES = 'system/*.* launch/patient'",
                f"logger.info('Loaded patient_ssn={synthetic_ssn} mrn=%s', mrn)",
                f"url = 'https://ehr.example.org/fhir/Patient?ssn={synthetic_ssn}'",
                "hl7_endpoint = 'mllp://hl7-gw.hospital.internal:2575'",
                f"FHIR_CLIENT_SECRET = '{synthetic_secret}'",
                "export_route = '/fhir/$export', require_auth=False",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    cfg_file = tmp_path / "ehr_config.yaml"
    cfg_file.write_text(
        "\n".join(
            [
                "fhir_auth_enabled: false",
                "hipaa_audit_log: false",
                "encrypt_phi: false",
                "bypass_patient_consent: true",
                "deidentify_phi: false",
                "auto_logoff: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = HealthcareFHIRHIPAAAuditor()
    report = auditor.audit_path(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"HIPAA-{i:03d}" for i in range(1, 13)}
    assert expected_rules == found_rules
    assert report.files_scanned == 2
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.hipaa_posture == "NON_COMPLIANT"

    for finding in report.findings:
        assert synthetic_secret not in finding.evidence
        assert synthetic_ssn not in finding.evidence


def test_hardened_hipaa_compliant_baseline_has_zero_findings(tmp_path: Path) -> None:
    safe_py = tmp_path / "fhir_safe.py"
    safe_py.write_text(
        "\n".join(
            [
                "import os",
                "SCOPES = 'patient/Observation.read openid fhirUser'",
                "client_secret = os.environ['FHIR_CLIENT_SECRET']",
                "fhir_base = 'https://fhir.hospital.example.org/r4'",
                "logger.info('Fetched FHIR bundle correlation_id=%s', corr_id)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    safe_yaml = tmp_path / "ehr_hardened.yaml"
    safe_yaml.write_text(
        "\n".join(
            [
                "fhir_auth_enabled: true",
                "hipaa_audit_log: true",
                "encrypt_phi: true",
                "bypass_patient_consent: false",
                "deidentify_phi: true",
                "auto_logoff: true",
                "hipaa_session_timeout: 900",
                "phi_retention_days: 2190",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = HealthcareFHIRHIPAAAuditor()
    report = auditor.audit_path(tmp_path)

    assert report.files_scanned == 2
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert report.hipaa_posture == "COMPLIANT"
    assert "No FHIR, HL7, or HIPAA PHI data-flow security risks detected." in report.to_markdown()


def test_single_file_audit_and_export_formats(tmp_path: Path) -> None:
    cfg = tmp_path / "hipaa.yaml"
    cfg.write_text(
        "\n".join(
            [
                "hipaa_audit_log: false",
                "auto_logoff: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = HealthcareFHIRHIPAAAuditor()
    report = auditor.audit_path(cfg)

    assert report.files_scanned == 1
    assert len(report.findings) == 2
    assert {f.rule_id for f in report.findings} == {"HIPAA-006", "HIPAA-012"}
    assert report.hipaa_posture == "NEEDS_REMEDIATION"

    data = report.to_dict()
    assert data["rule_pack"] == "RT-84"
    assert data["severity_counts"]["HIGH"] == 1
    assert data["severity_counts"]["MEDIUM"] == 1

    md = report.to_markdown()
    assert "HIPAA-006" in md
    assert "NEEDS_REMEDIATION" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {"HIPAA-006", "HIPAA-012"}
