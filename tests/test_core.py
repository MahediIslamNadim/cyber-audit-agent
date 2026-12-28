from types import SimpleNamespace
import database
import tools
from auth import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    get_client_ip,
)
from rule_engine import YAMLRuleEngine
from action_executor import _validate_action
from tool_installer import run_security_tool, _normalize_args
from sarif_export import build_sarif_report


def test_password_hashing_and_jwt():
    hashed = hash_password("SuperSecret!2026")
    assert hashed.startswith("pbkdf2_sha256$")
    assert verify_password("SuperSecret!2026", hashed) is True
    assert verify_password("WrongPassword", hashed) is False

    token = create_access_token(username="admin", role="admin")
    payload = decode_access_token(token)
    assert payload is not None
    assert payload["sub"] == "admin"
    assert payload["role"] == "admin"


def test_client_ip_prevents_xff_spoofing():
    req_with_real_ip = SimpleNamespace(
        headers={"x-forwarded-for": "1.2.3.4, 203.0.113.50", "x-real-ip": "203.0.113.50"},
        client=SimpleNamespace(host="127.0.0.1"),
    )
    assert get_client_ip(req_with_real_ip) == "203.0.113.50"

    req_xff_only = SimpleNamespace(
        headers={"x-forwarded-for": "1.2.3.4, 198.51.100.9"},
        client=SimpleNamespace(host="127.0.0.1"),
    )
    assert get_client_ip(req_xff_only) == "198.51.100.9"


def test_finding_deduplication_fp_and_regression(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_audit.db")
    monkeypatch.setattr(database, "DB_NAME", test_db)
    database.init_db()

    first = database.upsert_bug_issue(
        title="SQL Injection in login",
        category="OWASP-Injection",
        severity="HIGH",
        description="Unsanitized string interpolation in SQL query.",
        remediation="Use parameterized queries.",
        file_path="app.py",
        line_number=42,
        cycle_num=1,
    )
    assert first["outcome"] == "new"
    assert first["status"] == "open"

    dup = database.upsert_bug_issue(
        title="SQL Injection in login",
        category="OWASP-Injection",
        severity="HIGH",
        description="Unsanitized string interpolation in SQL query.",
        remediation="Use parameterized queries.",
        file_path="app.py",
        line_number=42,
        cycle_num=2,
    )
    assert dup["outcome"] == "duplicate"
    assert dup["id"] == first["id"]

    assert database.update_bug_issue_status(first["id"], "false_positive", "admin") is True
    fp_res = database.upsert_bug_issue(
        title="SQL Injection in login",
        category="OWASP-Injection",
        severity="HIGH",
        description="Same finding",
        remediation="Use parameterized queries.",
        file_path="app.py",
        line_number=42,
        cycle_num=3,
    )
    assert fp_res["outcome"] == "suppressed_fp"

    assert database.update_bug_issue_status(first["id"], "resolved", "admin") is True
    reg_res = database.upsert_bug_issue(
        title="SQL Injection in login",
        category="OWASP-Injection",
        severity="HIGH",
        description="Reappeared finding",
        remediation="Use parameterized queries.",
        file_path="app.py",
        line_number=42,
        cycle_num=4,
    )
    assert reg_res["outcome"] == "regression"
    assert reg_res["status"] == "open"


def test_db_retention_and_daily_summary(tmp_path, monkeypatch):
    test_db = str(tmp_path / "test_daily.db")
    monkeypatch.setattr(database, "DB_NAME", test_db)
    database.init_db()

    database.save_finding(1, "cycle-1", "HIGH", "Recent report")
    # Insert an old finding from 2020 to verify retention pruning
    with database._db_conn() as conn:
        conn.execute(
            "INSERT INTO findings (iteration, target, severity, report, created_at) VALUES (0, 'old', 'LOW', 'old', '2020-01-01 00:00:00')"
        )

    prune_res = database.prune_old_records(retention_days=30)
    assert prune_res["findings_deleted"] == 1

    stats = database.get_daily_summary_stats()
    assert stats["cycles_24h"] == 1


def test_path_traversal_prefix_bypass_blocked(tmp_path, monkeypatch):
    target_dir = tmp_path / "sample_code"
    sibling_secret_dir = tmp_path / "sample_code_secret"
    target_dir.mkdir()
    sibling_secret_dir.mkdir()
    (sibling_secret_dir / "secret.env").write_text("SECRET=123", encoding="utf-8")

    monkeypatch.setenv("TARGET_AUDIT_DIR", str(target_dir))
    res = tools.read_code_file("../sample_code_secret/secret.env")
    assert "error" in res
    assert "Access denied" in res["error"]


def test_tool_installer_guardrails_and_arg_normalization():
    assert _normalize_args(["-tuln", "-p"]) == ["-tuln", "-p"]
    assert _normalize_args("-tuln --numeric") == ["-tuln", "--numeric"]
    assert _normalize_args(None) == []

    for dangerous in ("bash", "sh", "python3", "nc", "rm", "ufw", "kill", "/bin/sh", "../bin/ls"):
        res = run_security_tool(dangerous, ["-c", "echo hi"])
        assert res["success"] is False
        assert "error" in res


def test_yaml_rule_engine_code_and_log_scans():
    engine = YAMLRuleEngine("./rules")
    assert len(engine.rules) >= 10

    code_res = engine.scan_code_content(
        "demo.py",
        "import subprocess\nsubprocess.run('ls', shell=True)\n",
    )
    assert code_res["match_count"] >= 1
    assert any(m["rule_id"] == "OWASP-PY-CMD-INJ" for m in code_res["matches"])

    log_res = engine.scan_log_content(
        "auth",
        "Dec 25 12:00:00 vps sshd[123]: Failed password for invalid user root from 198.51.100.25 port 5521 ssh2",
    )
    assert log_res["match_count"] >= 1


def test_hitl_guardrails_block_unsafe_targets():
    ok_loopback, _ = _validate_action("block_ip", "127.0.0.1")
    assert ok_loopback is False

    ok_private, _ = _validate_action("block_ip", "192.168.1.10")
    assert ok_private is False

    # RFC 5737 TEST-NET-2 is treated as non-global/private by Python 3.11+ ipaddress
    ok_doc_net, _ = _validate_action("block_ip", "198.51.100.77")
    assert ok_doc_net is False

    ok_public, norm = _validate_action("block_ip", "93.184.216.34")
    assert ok_public is True
    assert norm == "93.184.216.34"

    ok_sys_pid, _ = _validate_action("kill_process", "1")
    assert ok_sys_pid is False


def test_sarif_export_format():
    sample_issues = [
        {
            "id": 1,
            "fingerprint": "abcdef1234567890",
            "title": "Hardcoded Secret",
            "category": "Secrets",
            "severity": "HIGH",
            "file_path": "config.py",
            "line_number": 10,
            "description": "API key committed in plaintext.",
            "remediation": "Move to .env.",
            "status": "open",
            "occurrences": 2,
        },
        {
            "id": 2,
            "fingerprint": "1111222233334444",
            "title": "Ignored FP",
            "category": "Misc",
            "severity": "LOW",
            "file_path": "test.py",
            "line_number": 5,
            "description": "False positive.",
            "remediation": "None",
            "status": "false_positive",
            "occurrences": 1,
        },
    ]
    sarif = build_sarif_report(sample_issues)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 1
    assert sarif["runs"][0]["results"][0]["level"] == "error"
