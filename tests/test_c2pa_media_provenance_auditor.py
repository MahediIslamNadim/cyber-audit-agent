"""Offline pytest suite for RT-104 C2paMediaProvenanceAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.c2pa_media_provenance_auditor import C2paMediaProvenanceAuditor


def test_detects_all_twelve_c2pa_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (C2PA-001..C2PA-012) trigger accurately with secret redaction."""
    synthetic_key = "C2PA_Key_" + "PrivateSecret667788"

    (tmp_path / "provenance_policy.yaml").write_text(
        "verify_c2pa_signature: false\n"
        "c2pa_verify_trust_list: false\n"
        "verify_hard_binding_hash: false\n"
        f'c2pa_signing_private_key: "{synthetic_key}"\n'
        "strip_c2pa_metadata: true\n"
        'c2pa_hash_algo: "sha1"\n'
        "c2pa_require_tsa_timestamp: false\n"
        "watermark_verification_enabled: false\n"
        'c2pa_tsa_url: "http://tsa.example.com/rfc3161"\n'
        "c2pa_fetch_private_ips: true\n"
        "verify_c2pa_ingredients: false\n"
        "c2pa_audit_log_enabled: false\n",
        encoding="utf-8",
    )

    auditor = C2paMediaProvenanceAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"C2PA-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 1

    for finding in report.findings:
        assert synthetic_key not in finding.evidence
        if finding.rule_id == "C2PA-004":
            assert "[REDACTED]" in finding.evidence


def test_hardened_c2pa_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened C2PA Content Credentials & watermarking baseline passes cleanly."""
    (tmp_path / "provenance_policy.yaml").write_text(
        "verify_c2pa_signature: true\n"
        "c2pa_verify_trust_list: true\n"
        "verify_hard_binding_hash: true\n"
        'c2pa_signing_private_key: "${secrets.C2PA_HSM_KEY}"\n'
        "preserve_content_credentials: true\n"
        'c2pa_hash_algo: "sha256"\n'
        "c2pa_require_tsa_timestamp: true\n"
        "watermark_verification_enabled: true\n"
        'c2pa_tsa_url: "https://tsa.example.com/rfc3161"\n'
        "c2pa_fetch_private_ips: false\n"
        "c2pa_max_manifest_bytes: 1048576\n"
        "verify_c2pa_ingredients: true\n"
        "c2pa_audit_log_enabled: true\n",
        encoding="utf-8",
    )

    auditor = C2paMediaProvenanceAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No C2PA media provenance or watermarking security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file JSON auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "c2pa.json"
    target_file.write_text(
        '{\n'
        '  "provenance_tls_verify": false,\n'
        '  "watermark_tamper_audit": false\n'
        '}\n',
        encoding="utf-8",
    )

    auditor = C2paMediaProvenanceAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"C2PA-009", "C2PA-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "C2PA-009" in md
    assert "C2PA-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/C2paMediaProvenanceAuditor"
