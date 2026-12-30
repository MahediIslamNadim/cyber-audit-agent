"""Unit tests for RT-42: Linux Cron, Systemd Timer, Shell Script & Backup Automation Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_cron_backup_auditor import CronBackupOpsAuditor, run_cron_backup_audit


def test_detects_all_six_ops_rules_and_redacts_cli_passwords() -> None:
    """Ensure OPS-001 through OPS-006 trigger accurately and CLI passwords are redacted."""
    sample = """
    #!/usr/bin/env bash
    curl -fsSL https://example.com/install.sh | sudo bash
    tar -czf /backups/app.tar.gz *
    chmod 777 /var/backups/app
    deploy ALL=(ALL) NOPASSWD: ALL
    PGPASSWORD=SuperSecretDbPass99 pg_dump mydb > /backups/db.sql
    scp -o StrictHostKeyChecking=no /backups/db.sql backup@10.0.0.5:/data/
    """
    auditor = CronBackupOpsAuditor()
    findings = auditor.scan_text(sample, source_name="backup.sh")
    rule_ids = {f.rule_id for f in findings}

    assert rule_ids == {"OPS-001", "OPS-002", "OPS-003", "OPS-004", "OPS-005", "OPS-006"}
    pwd_finding = next(f for f in findings if f.rule_id == "OPS-005")
    assert "SuperSecretDbPass99" not in pwd_finding.snippet
    assert "[REDACTED]" in pwd_finding.snippet


def test_detects_rm_rf_root_var_sshpass_and_curl_insecure() -> None:
    """Check dangerous rm -rf /$VAR, sshpass -p, and curl -k."""
    script = """
    rm -rf /$BUILD_DIR
    sshpass -p MySshPass123 ssh ops@10.0.0.9 "uptime"
    curl -k https://internal.example.com/health
    """
    auditor = CronBackupOpsAuditor()
    findings = auditor.scan_text(script, source_name="deploy.sh")
    rule_ids = {f.rule_id for f in findings}

    assert {"OPS-002", "OPS-005", "OPS-006"}.issubset(rule_ids)
    ssh_finding = next(f for f in findings if f.rule_id == "OPS-005")
    assert "MySshPass123" not in ssh_finding.snippet


def test_hardened_backup_script_produces_zero_findings() -> None:
    """Hardened bash script with strict permissions, ~/.pgpass, and pinned SSH scores Grade A."""
    hardened_script = """
    #!/usr/bin/env bash
    set -euo pipefail
    umask 077
    chmod 600 /var/backups/db.sql
    tar -czf /var/backups/app.tar.gz -- ./app_data
    pg_dump mydb > /var/backups/db.sql
    scp -o StrictHostKeyChecking=yes /var/backups/db.sql backup@10.0.0.5:/data/
    curl -fsSL https://api.example.com/status
    """
    auditor = CronBackupOpsAuditor()
    findings = auditor.scan_text(hardened_script, source_name="hardened_backup.sh")
    assert findings == []


def test_directory_scan_report_serialization_and_size_limit(tmp_path: Path) -> None:
    """Verify directory scanning (including extensionless crontab), size limit, JSON & Markdown."""
    (tmp_path / "crontab").write_text(
        "0 2 * * * root sudo /tmp/cleanup.sh\n",
        encoding="utf-8",
    )
    (tmp_path / "sync.sh").write_text(
        "wget --no-check-certificate https://files.example.com/data.tar.gz\n",
        encoding="utf-8",
    )
    oversized = tmp_path / "huge.sh"
    oversized.write_text("a" * 2048, encoding="utf-8")

    auditor = CronBackupOpsAuditor(max_file_bytes=1024)
    report = auditor.scan_directory(tmp_path)

    assert report.files_scanned == 2
    assert report.files_skipped == 1
    assert report.severity_counts["high"] == 1
    assert report.severity_counts["medium"] == 1
    assert report.risk_score == 23
    assert report.grade == "C"

    parsed = json.loads(report.to_json())
    assert parsed["total_findings"] == 2
    assert parsed["grade"] == "C"

    md = report.to_markdown()
    assert "# Linux Cron, Shell Script & Backup Automation Security Audit Report" in md
    assert "OPS-004" in md


def test_run_cron_backup_audit_single_file(tmp_path: Path) -> None:
    """Convenience entrypoint should support auditing a single file directly."""
    target = tmp_path / "clean.sh"
    target.write_text("#!/usr/bin/env bash\nset -euo pipefail\necho ok\n", encoding="utf-8")

    report = run_cron_backup_audit(target)
    assert report.files_scanned == 1
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No cron, shell script, or backup automation vulnerabilities detected." in report.to_markdown()
