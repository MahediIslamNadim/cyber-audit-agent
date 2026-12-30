"""Unit tests for RT-34 Cache, Broker & Background Queue Security Auditor."""

from pathlib import Path

from redteam_cache_queue_auditor import (
    audit_cache_queue_directory,
    scan_cache_queue_source,
)


def test_detects_all_six_cache_and_queue_rules():
    vulnerable_py = """
    import redis

    CELERY_ACCEPT_CONTENT = ["json", "pickle"]
    BROKER_URL = "amqp://guest:guest@broker.internal:5672//"
    r = redis.Redis(host="cache.internal", password="supersecretvalue", ssl_cert_reqs=None)

    def run_lua(user_key: str):
        return r.eval(f"return redis.call('GET', '{user_key}')", 0)
    """
    findings_py = scan_cache_queue_source(vulnerable_py, file_path="tasks.py")
    rule_ids = {f.rule_id for f in findings_py}

    assert "QUE-001" in rule_ids
    assert "QUE-003" in rule_ids
    assert "QUE-004" in rule_ids
    assert "QUE-005" in rule_ids
    assert "QUE-006" in rule_ids

    redis_conf = """
    bind 0.0.0.0
    protected-mode no
    requirepass changeme
    """
    findings_conf = scan_cache_queue_source(redis_conf, file_path="redis.conf")
    conf_rules = {f.rule_id for f in findings_conf}
    assert "QUE-002" in conf_rules
    assert "QUE-004" in conf_rules


def test_hardened_cache_and_celery_config_produces_zero_findings():
    hardened_py = """
    import os
    import ssl
    import redis

    # CELERY_TASK_SERIALIZER = "pickle" (comment ignored)
    CELERY_TASK_SERIALIZER = "json"
    CELERY_ACCEPT_CONTENT = ["json"]
    LOCAL_REDIS = "redis://127.0.0.1:6379/0"
    REMOTE_REDIS = "rediss://cache.internal:6380/0"

    r = redis.Redis(
        host="cache.internal",
        password=os.environ.get("REDIS_PASSWORD"),
        ssl=True,
        ssl_cert_reqs=ssl.CERT_REQUIRED,
    )
    """
    assert scan_cache_queue_source(hardened_py, file_path="safe_tasks.py") == []


def test_directory_audit_scoring_ignored_dirs_and_oversized_guard(tmp_path: Path):
    (tmp_path / "celery_app.py").write_text(
        'task_serializer = "pickle"\n', encoding="utf-8"
    )
    (tmp_path / "redis.conf").write_text(
        "bind 0.0.0.0\n", encoding="utf-8"
    )
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "ignored.js").write_text(
        'const url = "redis://remote.host:6379";\n', encoding="utf-8"
    )
    (tmp_path / "huge.py").write_text("x" * 2048, encoding="utf-8")

    report = audit_cache_queue_directory(tmp_path, max_file_bytes=1024)
    assert report.scanned_files == 2
    assert len(report.errors) == 1
    assert "Skipped oversized file" in report.errors[0]
    counts = report.severity_counts()
    assert counts["CRITICAL"] == 2
    assert report.posture_score == 56
    assert report.risk_grade == "D"
    assert "QUE-001" in report.to_markdown()
    assert report.to_dict()["posture_score"] == 56


def test_missing_target_path_reports_error_cleanly(tmp_path: Path):
    report = audit_cache_queue_directory(tmp_path / "does_not_exist")
    assert report.scanned_files == 0
    assert report.posture_score == 100
    assert report.risk_grade == "A"
    assert len(report.errors) == 1
