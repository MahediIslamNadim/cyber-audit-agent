"""Offline pytest suite for RT-82 PQCCryptoAgilityAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.pqc_crypto_agility_auditor import PQCCryptoAgilityAuditor


def test_detects_all_12_pqc_and_crypto_agility_rules_with_redaction(tmp_path: Path) -> None:
    pem_header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    synthetic_iv = "01234567" + "89abcdef"
    synthetic_salt = "static_" + "salt_val"

    py_file = tmp_path / "legacy_crypto.py"
    py_file.write_text(
        "\n".join(
            [
                "# Comment with hashlib.md5('ignored') should not trigger",
                "key = RSA.generate(2048)",
                "dsa_key = dsa.generate_private_key(key_size=1024)",
                "cipher = DES3.new(raw_key, DES3.MODE_CBC)",
                "ecb_cipher = AES.new(raw_key, AES.MODE_ECB)",
                "digest = hashlib.md5(payload).hexdigest()",
                f"iv = b'{synthetic_iv}'",
                "ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)",
                f"dk = hashlib.pbkdf2_hmac('sha256', pw, b'{synthetic_salt}', 10000)",
                f"EMBEDDED_KEY = '{pem_header}'",
                "alg = 'aes-128-gcm'",
                "resp = requests.get('https://api.example.com', verify=False)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    tf_file = tmp_path / "kms.tf"
    tf_file.write_text(
        "\n".join(
            [
                'resource "aws_kms_key" "app" {',
                "  enable_key_rotation = false",
                "  validity_days = 1095",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = PQCCryptoAgilityAuditor()
    report = auditor.audit_path(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"PQC-{i:03d}" for i in range(1, 13)}
    assert expected_rules == found_rules
    assert report.files_scanned == 2
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.pqc_readiness == "AT_RISK"

    # Verify sensitive literals are redacted in evidence
    for finding in report.findings:
        assert synthetic_iv not in finding.evidence
        assert synthetic_salt not in finding.evidence


def test_hardened_pqc_ready_baseline_has_zero_findings(tmp_path: Path) -> None:
    hardened_py = tmp_path / "pqc_ready.py"
    hardened_py.write_text(
        "\n".join(
            [
                "import hashlib, os, ssl",
                "from cryptography.hazmat.primitives.ciphers.aead import AESGCM",
                "KEY_EXCHANGE = 'X25519MLKEM768'",
                "SIGNATURE_ALG = 'ML-DSA-65'",
                "nonce = os.urandom(12)",
                "salt = os.urandom(16)",
                "digest = hashlib.sha384(b'payload').hexdigest()",
                "dk = hashlib.pbkdf2_hmac('sha256', b'pw', salt, 600000)",
                "ctx = ssl.create_default_context()",
                "ctx.minimum_version = ssl.TLSVersion.TLSv1_3",
                "ctx.verify_mode = ssl.CERT_REQUIRED",
                "ctx.check_hostname = True",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    hardened_tf = tmp_path / "kms_hardened.tf"
    hardened_tf.write_text(
        "\n".join(
            [
                'resource "aws_kms_key" "pqc_kms" {',
                "  enable_key_rotation = true",
                "  validity_days = 90",
                "}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = PQCCryptoAgilityAuditor()
    report = auditor.audit_path(tmp_path)

    assert report.files_scanned == 2
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert report.pqc_readiness == "READY"
    assert "No cryptographic agility or post-quantum migration risks detected." in report.to_markdown()


def test_single_file_audit_and_export_formats(tmp_path: Path) -> None:
    nginx_conf = tmp_path / "tls.conf"
    nginx_conf.write_text(
        "\n".join(
            [
                "ssl_protocols TLSv1.1 TLSv1.2;",
                "ssl_ciphers TLS_RSA_WITH_AES_256_CBC_SHA;",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = PQCCryptoAgilityAuditor()
    report = auditor.audit_path(nginx_conf)

    assert report.files_scanned == 1
    assert len(report.findings) == 2
    assert all(f.rule_id == "PQC-007" for f in report.findings)
    assert report.pqc_readiness == "TRANSITIONAL"

    data = report.to_dict()
    assert data["rule_pack"] == "RT-82"
    assert data["severity_counts"]["HIGH"] == 2
    assert len(data["findings"]) == 2

    md = report.to_markdown()
    assert "PQC-007" in md
    assert "TRANSITIONAL" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["results"][0]["ruleId"] == "PQC-007"
