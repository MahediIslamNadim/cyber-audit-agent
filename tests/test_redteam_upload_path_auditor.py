"""Unit tests for RT-28 File Upload, Path Traversal & Temporary File Security Auditor."""

from pathlib import Path

from redteam_upload_path_auditor import (
    audit_upload_path_directory,
    scan_upload_path_source,
)


def test_detects_all_six_upload_and_path_security_rules():
    vulnerable_py = """
    import os
    import tempfile

    @app.post("/upload")
    async def upload_avatar(file: UploadFile):
        data = await file.read()
        dest = os.path.join("/var/uploads", file.filename)
        tmp = tempfile.mktemp()
        os.chmod(dest, 0o777)
        return {"saved": dest, "tmp": tmp, "size": len(data)}
    """
    findings = scan_upload_path_source(vulnerable_py, file_path="upload.py")
    rule_ids = {f.rule_id for f in findings}

    assert "UPL-001" in rule_ids
    assert "UPL-002" in rule_ids
    assert "UPL-004" in rule_ids
    assert "UPL-005" in rule_ids
    assert "UPL-006" in rule_ids


def test_detects_dangerous_extensions_and_hardcoded_tmp_write():
    config_py = """
    ALLOWED_EXTENSIONS = {".png", ".jpg", ".svg", ".php"}

    def write_cache(payload: str):
        with open("/tmp/app_cache.txt", "w") as fh:
            fh.write(payload)
    """
    findings = scan_upload_path_source(config_py, file_path="cache.py")
    rule_ids = {f.rule_id for f in findings}

    assert "UPL-003" in rule_ids
    assert "UPL-004" in rule_ids


def test_hardened_upload_handler_produces_zero_findings():
    hardened_py = """
    import os
    import tempfile
    from pathlib import Path

    ALLOWED_EXTENSIONS = {".png", ".jpg", ".pdf"}
    MAX_UPLOAD_BYTES = 5 * 1024 * 1024

    # os.chmod(dest, 0o777) (comment ignored)
    @app.post("/upload")
    async def upload_doc(file: UploadFile):
        safe_name = os.path.basename(file.filename)
        base = Path("/var/uploads").resolve()
        dest = (base / safe_name).resolve()
        if not dest.is_relative_to(base):
            raise ValueError("Invalid path")
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            chunk = await file.read(65536)
            tf.write(chunk)
        os.chmod(dest, 0o600)
        return {"ok": True}
    """
    assert scan_upload_path_source(hardened_py, file_path="secure_upload.py") == []


def test_directory_audit_scoring_ignored_dirs_and_oversized_guard(tmp_path: Path):
    (tmp_path / "routes.py").write_text(
        'from flask import send_file\ndef dl(user_path):\n    return send_file(user_path)\n',
        encoding="utf-8",
    )
    (tmp_path / "express_up.js").write_text(
        'const upload = multer({ dest: "uploads/" });\nfs.chmodSync("a", 0o777);\n',
        encoding="utf-8",
    )
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "ignored.js").write_text(
        'fs.chmodSync("x", 0o777);\n', encoding="utf-8"
    )
    (tmp_path / "huge.py").write_text("x" * 2048, encoding="utf-8")

    report = audit_upload_path_directory(tmp_path, max_file_bytes=1024)
    assert report.scanned_files == 2
    assert len(report.errors) == 1
    assert "Skipped oversized file" in report.errors[0]
    counts = report.severity_counts()
    assert counts["CRITICAL"] == 2
    assert counts["HIGH"] == 1
    assert report.posture_score == 42
    assert report.risk_grade == "D"
    assert "UPL-002" in report.to_markdown()
    assert report.to_dict()["posture_score"] == 42


def test_missing_target_path_reports_error_cleanly(tmp_path: Path):
    report = audit_upload_path_directory(tmp_path / "missing_dir")
    assert report.scanned_files == 0
    assert report.posture_score == 100
    assert report.risk_grade == "A"
    assert len(report.errors) == 1
