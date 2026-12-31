"""Offline pytest suite for RT-60 Relational & NoSQL Database Configuration Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.database_security_auditor import (
    DatabaseSecurityAuditor,
    run_database_security_audit,
)


def test_postgres_configs_detect_trust_wildcard_ssl_md5_logging_and_timeouts(
    tmp_path: Path,
) -> None:
    (tmp_path / "pg_hba.conf").write_text(
        """
        host all all 0.0.0.0/0 trust
        host all app 10.0.0.0/8 md5
        """,
        encoding="utf-8",
    )
    (tmp_path / "postgresql.conf").write_text(
        """
        listen_addresses = '*'
        ssl = off
        password_encryption = md5
        log_connections = off
        statement_timeout = 0
        """,
        encoding="utf-8",
    )

    report = DatabaseSecurityAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert report.scanned_files == 2
    assert {"DB-001", "DB-002", "DB-005", "DB-006", "DB-008", "DB-009", "DB-011"}.issubset(
        rule_ids
    )
    assert report.grade == "F"


def test_mysql_and_mongodb_and_redis_findings_and_secret_redaction(
    tmp_path: Path,
) -> None:
    (tmp_path / "my.cnf").write_text(
        """
        [mysqld]
        bind-address = 0.0.0.0
        local_infile = 1
        default_authentication_plugin = mysql_native_password
        require_secure_transport = OFF
        """,
        encoding="utf-8",
    )
    (tmp_path / "mongod.conf").write_text(
        """
        net:
          bindIp: 0.0.0.0
          tls:
            mode: disabled
        security:
          authorization: disabled
        """,
        encoding="utf-8",
    )
    (tmp_path / "redis.conf").write_text(
        """
        bind 0.0.0.0
        protected-mode no
        requirepass password
        tls-port 0
        """,
        encoding="utf-8",
    )
    (tmp_path / "database_url.py").write_text(
        'DSN = "postgresql://admin:SuperSecretDbPass42@db.example.com:5432/prod?sslmode=disable"\n',
        encoding="utf-8",
    )

    report = DatabaseSecurityAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert {"DB-001", "DB-002", "DB-003", "DB-004", "DB-005", "DB-006", "DB-007", "DB-012"}.issubset(
        rule_ids
    )
    # Secret must be redacted in evidence
    for f in report.findings:
        assert "SuperSecretDbPass42" not in f.evidence
    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
    assert "RT-60 Relational & NoSQL Database Configuration Security Audit" in report.to_markdown()


def test_hardened_database_configs_produce_clean_grade(tmp_path: Path) -> None:
    (tmp_path / "pg_hba.conf").write_text(
        "hostssl appdb appuser 10.10.0.0/24 scram-sha-256\n",
        encoding="utf-8",
    )
    (tmp_path / "postgresql.conf").write_text(
        """
        listen_addresses = '127.0.0.1'
        ssl = on
        password_encryption = scram-sha-256
        log_connections = on
        statement_timeout = 30000
        """,
        encoding="utf-8",
    )
    (tmp_path / "my.cnf").write_text(
        """
        [mysqld]
        bind-address = 127.0.0.1
        local_infile = 0
        require_secure_transport = ON
        """,
        encoding="utf-8",
    )

    result = run_database_security_audit(tmp_path)
    assert result["scanned_files"] == 3
    assert result["total_findings"] == 0
    assert result["risk_score"] == 0
    assert result["grade"] == "A"
