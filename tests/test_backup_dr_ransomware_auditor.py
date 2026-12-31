"""Offline unit tests for RT-72 Backup, DR & Ransomware Resilience Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.backup_dr_ransomware_auditor import (
    BackupDRRansomwareAuditor,
    audit_backup_dr_stack,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_detects_all_12_backup_dr_rules_and_redacts_secrets(tmp_path: Path) -> None:
    fake_restic_pw = "ResticVault_" + "9988776655Zz!"

    _write(
        tmp_path / "s3_backup.tf",
        (
            'resource "aws_s3_bucket" "backups" {\n'
            '  acl = "public-read"\n'
            "  object_lock_enabled = false\n"
            "  versioning {\n"
            '    status = "Disabled"\n'
            "    mfa_delete = false\n"
            "  }\n"
            "}\n"
            'resource "aws_db_instance" "prod" {\n'
            "  storage_encrypted = false\n"
            "  backup_retention_period = 3\n"
            "}\n"
            'resource "aws_iam_policy" "backup_writer" {\n'
            '  actions = ["s3:PutObject", "backup:DeleteRecoveryPoint"]\n'
            "}\n"
        ),
    )

    _write(
        tmp_path / "velero-bsl.yaml",
        (
            "apiVersion: velero.io/v1\n"
            "kind: BackupStorageLocation\n"
            "spec:\n"
            "  config:\n"
            "    s3Url: http://minio.backup.example.com:9000\n"
            "    insecureSkipTLSVerify: true\n"
            "  vault_lock: false\n"
            "  cross_region_replication: false\n"
            "  backup_audit_log: false\n"
            "  verify_restore: false\n"
        ),
    )

    _write(
        tmp_path / "restic_backup.sh",
        (
            "#!/usr/bin/env bash\n"
            f'export RESTIC_PASSWORD="{fake_restic_pw}"\n'
            "restic backup /var/lib/postgresql --no-check\n"
        ),
    )

    report = audit_backup_dr_stack(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"BDR-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}"
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.scanned_files == 3

    all_evidence = "\n".join(f.evidence for f in report.findings)
    assert fake_restic_pw not in all_evidence
    assert "[REDACTED]" in all_evidence


def test_hardened_backup_dr_stack_produces_zero_findings(tmp_path: Path) -> None:
    _write(
        tmp_path / "s3_backup.tf",
        (
            'resource "aws_s3_bucket" "backups" {\n'
            '  acl = "private"\n'
            "  object_lock_enabled = true\n"
            "  versioning {\n"
            '    status = "Enabled"\n'
            "    mfa_delete = true\n"
            "  }\n"
            "}\n"
            'resource "aws_db_instance" "prod" {\n'
            "  storage_encrypted = true\n"
            "  backup_retention_period = 30\n"
            "}\n"
        ),
    )

    _write(
        tmp_path / "velero-bsl.yaml",
        (
            "apiVersion: velero.io/v1\n"
            "kind: BackupStorageLocation\n"
            "spec:\n"
            "  config:\n"
            "    s3Url: https://minio.backup.example.com:9000\n"
            "    insecureSkipTLSVerify: false\n"
            "  vault_lock: true\n"
            "  min_retention_days: 30\n"
            "  cross_region_replication: true\n"
            "  backup_audit_log: true\n"
            "  verify_restore: true\n"
        ),
    )

    _write(
        tmp_path / "restic_backup.sh",
        (
            "#!/usr/bin/env bash\n"
            'export RESTIC_PASSWORD="${VAULT_RESTIC_PASSWORD}"\n'
            "restic backup /var/lib/postgresql\n"
            "restic check --read-data-subset=5%\n"
        ),
    )

    report = BackupDRRansomwareAuditor().audit_directory(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"


def test_sarif_and_markdown_export_structure(tmp_path: Path) -> None:
    _write(
        tmp_path / "pgbackrest.conf",
        (
            "[global]\n"
            "repo1-cipher-type=none\n"
            "repo1-s3-verify-tls=n\n"
        ),
    )

    report = audit_backup_dr_stack(tmp_path)
    assert len(report.findings) == 2

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cyber-audit-agent/backup-dr-ransomware-auditor"
    assert len(run["results"]) == 2
    assert {r["ruleId"] for r in run["results"]} == {"BDR-003", "BDR-006"}

    md = report.to_markdown()
    assert "# Backup, Disaster Recovery & Ransomware Resilience Audit Report" in md
    assert "BDR-003" in md
    assert "BDR-006" in md
    as_dict = report.to_dict()
    assert as_dict["risk_score"] == 40
    assert as_dict["grade"] == "C"
