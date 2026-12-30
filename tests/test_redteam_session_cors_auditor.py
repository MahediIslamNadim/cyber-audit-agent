"""Unit tests for RT-29 CORS, CSRF, Cookie & Session Security Auditor."""

from pathlib import Path

from redteam_session_cors_auditor import (
    audit_session_cors_directory,
    scan_session_cors_source,
)


def test_detects_all_six_cors_csrf_and_session_rules():
    vulnerable_py = """
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["*"],
        allow_credentials=True,
    )

    @csrf_exempt
    def login(request, response):
        sid = request.args.get("session_id")
        response.set_cookie("sid", sid, httponly=False, samesite="none", max_age=31536000)
        return response
    """
    findings = scan_session_cors_source(vulnerable_py, file_path="app.py")
    rule_ids = {f.rule_id for f in findings}

    assert "SES-001" in rule_ids
    assert "SES-002" in rule_ids
    assert "SES-003" in rule_ids
    assert "SES-004" in rule_ids
    assert "SES-005" in rule_ids
    assert "SES-006" in rule_ids


def test_hardened_session_and_cors_produces_zero_findings():
    hardened_py = """
    # allow_origins=["*"] (comment ignored)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=["https://soc.example.com"],
        allow_credentials=True,
    )

    def login(response, token: str):
        response.set_cookie(
            "session",
            token,
            httponly=True,
            secure=True,
            samesite="lax",
            max_age=3600,
        )
        return response
    """
    assert scan_session_cors_source(hardened_py, file_path="secure_app.py") == []


def test_directory_audit_scoring_ignored_dirs_and_oversized_guard(tmp_path: Path):
    (tmp_path / "settings.py").write_text(
        "WTF_CSRF_ENABLED = False\nSESSION_COOKIE_SECURE = False\n",
        encoding="utf-8",
    )
    (tmp_path / "server.js").write_text(
        'app.use(cors({ origin: "*", credentials: true }));\n',
        encoding="utf-8",
    )
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text(
        'res.cookie("a", "b", { httpOnly: false });\n', encoding="utf-8"
    )
    (tmp_path / "huge.py").write_text("x" * 2048, encoding="utf-8")

    report = audit_session_cors_directory(tmp_path, max_file_bytes=1024)
    assert report.scanned_files == 2
    assert len(report.errors) == 1
    assert "Skipped oversized file" in report.errors[0]
    counts = report.severity_counts()
    assert counts["CRITICAL"] == 1
    assert counts["HIGH"] == 2
    assert report.posture_score == 50
    assert report.risk_grade == "D"
    assert "SES-001" in report.to_markdown()
    assert report.to_dict()["posture_score"] == 50


def test_missing_target_path_reports_error_cleanly(tmp_path: Path):
    report = audit_session_cors_directory(tmp_path / "does_not_exist")
    assert report.scanned_files == 0
    assert report.posture_score == 100
    assert report.risk_grade == "A"
    assert len(report.errors) == 1
