"""Unit tests for RT-30 PII, Privacy & Sensitive Data Logging / Telemetry Leak Auditor."""

from pathlib import Path

from redteam_pii_privacy_auditor import (
    audit_pii_privacy_directory,
    scan_pii_privacy_source,
)


def test_detects_all_six_pii_and_logging_rules_with_redacted_snippets():
    # Build synthetic Luhn-valid test number dynamically to avoid literal card strings
    synthetic_card = "4111" + "-" + "1111" + "-" + "1111" + "-" + "1111"
    synthetic_ssn = "123" + "-" + "45" + "-" + "6789"
    vulnerable_py = f"""
    import logging, os, traceback
    import sentry_sdk
    from sqlalchemy import create_engine

    DEBUG = True
    sentry_sdk.init(dsn="https://example.ingest.sentry.io/1", send_default_pii=True)
    engine = create_engine("sqlite:///app.db", echo=True)

    def handle_login(request, password):
        logging.info("User login password=%s", password)
        print(os.environ)
        sample_card = "{synthetic_card}"
        sample_ssn = "{synthetic_ssn}"
        return {{"trace": traceback.format_exc(), "c": sample_card, "s": sample_ssn}}
    """
    findings = scan_pii_privacy_source(vulnerable_py, file_path="app.py")
    rule_ids = {f.rule_id for f in findings}

    assert "PII-001" in rule_ids
    assert "PII-002" in rule_ids
    assert "PII-003" in rule_ids
    assert "PII-004" in rule_ids
    assert "PII-005" in rule_ids
    assert "PII-006" in rule_ids

    # Ensure emitted findings redact raw card/SSN values in snippets
    for f in findings:
        assert synthetic_card not in f.snippet
        assert synthetic_ssn not in f.snippet


def test_clean_privacy_hardened_code_produces_zero_findings():
    hardened_py = """
    import logging
    import sentry_sdk
    from sqlalchemy import create_engine

    # DEBUG = True (comment ignored)
    DEBUG = False
    sentry_sdk.init(dsn="https://example.ingest.sentry.io/1", send_default_pii=False)
    engine = create_engine("sqlite:///app.db", echo=False)

    def handle_login(user_id: str, password: str):
        logging.info("Login attempt user_id=%s masked=%s", user_id, redact(password))
        # Non-Luhn 16-digit tracking ID should not trigger PII-004
        tracking_id = "1234567812345678"
        return {"status": "ok", "tracking_id": tracking_id}
    """
    assert scan_pii_privacy_source(hardened_py, file_path="secure.py") == []


def test_directory_audit_scoring_ignored_dirs_and_oversized_guard(tmp_path: Path):
    (tmp_path / "service.py").write_text(
        "logger.error(request.headers)\nSQLALCHEMY_ECHO = True\n",
        encoding="utf-8",
    )
    (tmp_path / "client.ts").write_text(
        'console.log("token:", access_token);\n',
        encoding="utf-8",
    )
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text(
        'console.log(process.env);\n', encoding="utf-8"
    )
    (tmp_path / "huge.log").write_text("x" * 2048, encoding="utf-8")

    report = audit_pii_privacy_directory(tmp_path, max_file_bytes=1024)
    assert report.scanned_files == 2
    assert len(report.errors) == 1
    assert "Skipped oversized file" in report.errors[0]
    counts = report.severity_counts()
    assert counts["CRITICAL"] == 1
    assert counts["HIGH"] == 1
    assert counts["MEDIUM"] == 1
    assert report.posture_score == 57
    assert report.risk_grade == "D"
    assert "PII-001" in report.to_markdown()
    assert report.to_dict()["posture_score"] == 57


def test_missing_target_path_reports_error_cleanly(tmp_path: Path):
    report = audit_pii_privacy_directory(tmp_path / "missing_dir")
    assert report.scanned_files == 0
    assert report.posture_score == 100
    assert report.risk_grade == "A"
    assert len(report.errors) == 1
