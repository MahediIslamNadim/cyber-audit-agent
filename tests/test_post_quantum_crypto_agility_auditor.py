"""Offline pytest suite for RT-100 PostQuantumCryptoAgilityAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.post_quantum_crypto_agility_auditor import PostQuantumCryptoAgilityAuditor


def test_detects_all_twelve_pqc_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (PQC-001..PQC-012) trigger accurately with secret redaction."""
    synthetic_seed = "MLDSA_" + "SeedSecret445566"

    # PQC-001, PQC-002, PQC-003, PQC-004, PQC-005, PQC-006, PQC-007, PQC-008, PQC-009, PQC-010, PQC-012
    (tmp_path / "pqc_policy.yaml").write_text(
        "legacy_algo: rsa-1024\n"
        "rsa_key_size: 2048\n"
        "pqc_hybrid_kex: false\n"
        "min_tls_version: TLSv1.1\n"
        "signature_hash: sha1\n"
        f'pqc_signing_seed: "{synthetic_seed}"\n'
        "cipher_mode: ecb\n"
        "archive_cipher: aes-128-gcm\n"
        "draft_kem: sike-p434\n"
        "crypto_agility_enabled: false\n"
        "cbom_inventory_enabled: false\n",
        encoding="utf-8",
    )

    # PQC-011
    (tmp_path / "keygen.py").write_text(
        "import random\n"
        "nonce_bytes = random.getrandbits(96)\n",
        encoding="utf-8",
    )

    auditor = PostQuantumCryptoAgilityAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"PQC-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 2

    # Verify secret is redacted in evidence
    for finding in report.findings:
        assert synthetic_seed not in finding.evidence
        if finding.rule_id == "PQC-006":
            assert "[REDACTED]" in finding.evidence


def test_hardened_pqc_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened NIST FIPS 203/204/205 PQC-ready baseline passes cleanly."""
    (tmp_path / "pqc_policy.yaml").write_text(
        "kem_algorithm: X25519MLKEM768\n"
        "sig_algorithm: ML-DSA-65\n"
        "rsa_key_size: 4096\n"
        "pqc_hybrid_kex: true\n"
        "min_tls_version: TLSv1.3\n"
        "signature_hash: sha384\n"
        'pqc_signing_seed: "${secrets.HSM_MLDSA_SEED}"\n'
        "cipher_mode: gcm\n"
        "archive_cipher: aes-256-gcm\n"
        "crypto_agility_enabled: true\n"
        "cbom_inventory_enabled: true\n",
        encoding="utf-8",
    )
    (tmp_path / "keygen.py").write_text(
        "import secrets\n"
        "nonce_bytes = secrets.token_bytes(12)\n",
        encoding="utf-8",
    )

    auditor = PostQuantumCryptoAgilityAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No Post-Quantum Cryptography or cryptographic agility issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "tls.yaml"
    target_file.write_text(
        "tls_pqc_enabled: false\n"
        "pqc_telemetry_enabled: false\n",
        encoding="utf-8",
    )

    auditor = PostQuantumCryptoAgilityAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"PQC-003", "PQC-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "PQC-003" in md
    assert "PQC-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/PostQuantumCryptoAgilityAuditor"
