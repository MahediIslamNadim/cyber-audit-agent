"""Unit tests for RT-52 Secrets Vault, KMS & Internal PKI/CA Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_vault_pki_auditor import (
    VaultPkiAuditor,
    run_vault_pki_audit,
)


def _fake_vault_token() -> str:
    return "hvs." + ("DemoToken" * 3)


def test_detects_hardcoded_vault_token_and_unseal_key_and_redacts() -> None:
    auditor = VaultPkiAuditor()
    token = _fake_vault_token()
    unseal = "unseal_" + "share_" + "9876543210"
    cfg = f'VAULT_TOKEN="{token}"\nunseal_key="{unseal}"\n'
    findings = auditor.scan_text(cfg, ".env")
    assert len(findings) == 2
    assert all(f.rule_id == "PKI-001" for f in findings)
    assert all(f.severity == "critical" for f in findings)
    assert token not in findings[0].snippet
    assert "[REDACTED]" in findings[0].snippet
    assert unseal not in findings[1].snippet
    assert "[REDACTED]" in findings[1].snippet


def test_detects_vault_dev_mode_and_sudo_policy() -> None:
    auditor = VaultPkiAuditor()
    script = "vault server -dev -dev-listen-address=0.0.0.0:8200\n"
    hcl = 'path "secret/*" {\n  capabilities = ["create", "read", "sudo"]\n}\n'
    f1 = auditor.scan_text(script, "run_vault.sh")
    f2 = auditor.scan_text(hcl, "admin.hcl")
    assert [f.rule_id for f in f1] == ["PKI-002"]
    assert [f.rule_id for f in f2] == ["PKI-002"]


def test_detects_vault_tls_disabled_and_cleartext_addr() -> None:
    auditor = VaultPkiAuditor()
    hcl = 'listener "tcp" {\n  address = "0.0.0.0:8200"\n  tls_disable = 1\n}\n'
    env = "VAULT_ADDR=http://10.0.0.12:8200\nVAULT_SKIP_VERIFY=true\n"
    f1 = auditor.scan_text(hcl, "vault.hcl")
    f2 = auditor.scan_text(env, ".env")
    assert [f.rule_id for f in f1] == ["PKI-003"]
    assert [f.rule_id for f in f2] == ["PKI-003", "PKI-003"]


def test_detects_permissive_pki_role_and_long_cert_lifetime() -> None:
    auditor = VaultPkiAuditor()
    pki_hcl = "allow_any_name = true\nenforce_hostnames = false\nallow_glob_domains = true\n"
    openssl = "default_days = 3650\n"
    f1 = auditor.scan_text(pki_hcl, "pki_role.tf")
    f2 = auditor.scan_text(openssl, "openssl.cnf")
    assert len(f1) == 3
    assert all(f.rule_id == "PKI-004" for f in f1)
    assert [f.rule_id for f in f2] == ["PKI-004"]


def test_detects_disabled_kms_rotation_and_wildcard_policy() -> None:
    auditor = VaultPkiAuditor()
    tf = (
        'resource "aws_kms_key" "main" {\n'
        "  enable_key_rotation = false\n"
        '  actions = ["kms:*"]\n'
        "}\n"
    )
    findings = auditor.scan_text(tf, "kms.tf")
    assert [f.rule_id for f in findings] == ["PKI-005", "PKI-005"]
    assert all(f.severity == "high" for f in findings)


def test_detects_weak_ca_key_size_and_sha1_digest() -> None:
    auditor = VaultPkiAuditor()
    cnf = "default_bits = 1024\ndefault_md = sha1\n"
    findings = auditor.scan_text(cnf, "openssl.cnf")
    assert [f.rule_id for f in findings] == ["PKI-006", "PKI-006"]
    assert all(f.severity == "medium" for f in findings)


def test_clean_hardened_vault_kms_pki_produce_grade_a(tmp_path: Path) -> None:
    (tmp_path / "vault.hcl").write_text(
        'listener "tcp" {\n  address = "127.0.0.1:8200"\n  tls_disable = 0\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "kms.tf").write_text(
        'resource "aws_kms_key" "main" {\n  enable_key_rotation = true\n}\n',
        encoding="utf-8",
    )
    (tmp_path / "openssl.cnf").write_text(
        "default_bits = 4096\ndefault_md = sha256\ndefault_days = 90\n",
        encoding="utf-8",
    )
    report = run_vault_pki_audit(tmp_path)
    assert report.files_scanned == 3
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No Vault, KMS, or internal PKI/CA security issues detected." in report.to_markdown()


def test_skips_oversized_files_and_ignored_directories(tmp_path: Path) -> None:
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "vault.hcl").write_text("tls_disable = 1\n", encoding="utf-8")

    big_file = tmp_path / "huge.hcl"
    big_file.write_text("tls_disable = 1\n" + ("a" * 2048), encoding="utf-8")

    auditor = VaultPkiAuditor(max_file_bytes=512)
    report = auditor.scan_directory(tmp_path)
    assert report.files_scanned == 0
    assert len(report.skipped_files) == 1
    assert report.findings == []


def test_ignores_comment_lines_and_env_placeholders() -> None:
    auditor = VaultPkiAuditor()
    cfg = "# tls_disable = 1\n// allow_any_name = true\nVAULT_TOKEN=${VAULT_TOKEN}\n"
    assert auditor.scan_text(cfg, "vault.hcl") == []


def test_allows_localhost_vault_addr_in_dev_env() -> None:
    auditor = VaultPkiAuditor()
    env = "VAULT_ADDR=http://127.0.0.1:8200\n"
    assert auditor.scan_text(env, ".env") == []


def test_report_serialization_json_dict_and_markdown(tmp_path: Path) -> None:
    (tmp_path / "vault.hcl").write_text(
        "tls_disable = true\n",
        encoding="utf-8",
    )
    (tmp_path / "openssl.cnf").write_text(
        "default_md = md5\n",
        encoding="utf-8",
    )
    report = run_vault_pki_audit(tmp_path)
    data = report.to_dict()
    parsed = json.loads(report.to_json())
    md = report.to_markdown()

    assert data == parsed
    assert data["total_findings"] == 2
    assert data["risk_score"] == 33
    assert data["grade"] == "C"
    assert "PKI-003" in md
    assert "PKI-006" in md
    assert "## Remediation Summary" in md


def test_single_file_audit_entrypoint(tmp_path: Path) -> None:
    target = tmp_path / "kms.tf"
    target.write_text("enable_key_rotation = false\n", encoding="utf-8")
    report = run_vault_pki_audit(target)
    assert report.files_scanned == 1
    assert len(report.findings) == 1
    assert report.grade == "B"
