from pathlib import Path

from redteam_db_security import (
    audit_db_path,
    audit_db_server_config,
    audit_pg_hba_conf,
    audit_python_sql_source,
    audit_sql_script,
)


def test_python_ast_detects_sqli_and_insecure_uri():
    vuln_code = '''
def lookup(cursor, user_id):
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    q = "DELETE FROM sessions WHERE token = '%s'" % user_id
    cursor.execute(q)
    dsn = "postgresql://admin:supersecret@db.internal:5432/prod?sslmode=disable"
    return dsn
'''
    findings = audit_python_sql_source(vuln_code, source="app.py")
    ids = [f.rule_id for f in findings]
    assert ids.count("DB-001") == 2
    assert ids.count("DB-002") == 2
    assert any(f.severity == "CRITICAL" for f in findings)


def test_python_parameterized_query_is_clean():
    safe_code = '''
def lookup(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
'''
    assert audit_python_sql_source(safe_code, source="safe.py") == []


def test_sql_grants_and_weak_pragma():
    sql = """
-- Migration
GRANT ALL PRIVILEGES ON DATABASE prod TO PUBLIC;
PRAGMA foreign_keys = OFF;
"""
    findings = audit_sql_script(sql, source="init.sql")
    assert {f.rule_id for f in findings} == {"DB-003", "DB-006"}


def test_pg_hba_trust_md5_and_public_cidr():
    hba = """
# TYPE DATABASE USER ADDRESS METHOD
host all all 0.0.0.0/0 trust
host prod app 10.0.0.0/24 md5
"""
    findings = audit_pg_hba_conf(hba)
    ids = {f.rule_id for f in findings}
    assert {"DB-004", "DB-005"}.issubset(ids)
    assert any(f.severity == "CRITICAL" for f in findings)


def test_db_server_config_public_bind_and_redis_protected_mode():
    conf = """
listen_addresses = '*'
ssl = off
protected-mode no
"""
    findings = audit_db_server_config(conf, source="server.conf")
    assert {f.rule_id for f in findings} == {"DB-002", "DB-005"}
    assert len(findings) == 3


def test_audit_db_path_directory_and_missing(tmp_path: Path):
    (tmp_path / "queries.py").write_text(
        'def f(c, x): c.execute("SELECT * FROM t WHERE a=" + x)\n',
        encoding="utf-8",
    )
    (tmp_path / "pg_hba.conf").write_text(
        "host all all 127.0.0.1/32 scram-sha-256\n",
        encoding="utf-8",
    )
    report = audit_db_path(tmp_path)
    assert report.files_scanned == 2
    assert report.db_security_score == 75
    assert report.risk_grade == "B"
    assert report.to_dict()["severity_counts"]["CRITICAL"] == 1

    missing = audit_db_path("/nonexistent/db/audit/dir")
    assert missing.files_scanned == 0
    assert len(missing.errors) == 1
