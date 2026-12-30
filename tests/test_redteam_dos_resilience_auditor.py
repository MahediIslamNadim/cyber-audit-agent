"""Unit tests for RT-31 ReDoS, Resource Exhaustion & Timeout Resilience Auditor."""

from pathlib import Path

from redteam_dos_resilience_auditor import (
    audit_dos_resilience_directory,
    scan_dos_resilience_source,
)


def test_detects_all_six_dos_and_resilience_rules():
    vulnerable_py = """
    import gzip, re, subprocess, sys
    from concurrent.futures import ThreadPoolExecutor
    import requests

    BAD_RE = re.compile(r"^(a+)+$")
    sys.setrecursionlimit(20000)

    def fetch_and_run(url, payload):
        resp = requests.get(url)
        raw = gzip.decompress(payload)
        pool = ThreadPoolExecutor()
        subprocess.run(["echo", "hi"])
        while True:
            x = 1 + 1
            y = x * 2
        return resp, raw, pool
    """
    findings = scan_dos_resilience_source(vulnerable_py, file_path="worker.py")
    rule_ids = {f.rule_id for f in findings}

    assert "DOS-001" in rule_ids
    assert "DOS-002" in rule_ids
    assert "DOS-003" in rule_ids
    assert "DOS-004" in rule_ids
    assert "DOS-005" in rule_ids
    assert "DOS-006" in rule_ids


def test_resilient_hardened_code_produces_zero_findings():
    hardened_py = """
    import re, subprocess, sys, time, zlib
    from concurrent.futures import ThreadPoolExecutor
    import requests

    # re.compile(r"(a+)+") (comment ignored)
    SAFE_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
    sys.setrecursionlimit(2000)

    def fetch_safely(url, payload):
        resp = requests.get(url, timeout=10)
        raw = zlib.decompressobj().decompress(payload, 1024 * 1024)
        pool = ThreadPoolExecutor(max_workers=4)
        subprocess.run(["echo", "hi"], timeout=5, check=True)
        while True:
            time.sleep(1)
            break
        return resp, raw, pool
    """
    assert scan_dos_resilience_source(hardened_py, file_path="safe_worker.py") == []


def test_directory_audit_scoring_ignored_dirs_and_oversized_guard(tmp_path: Path):
    (tmp_path / "client.py").write_text(
        'import requests\nrequests.post("https://api.example.com")\n',
        encoding="utf-8",
    )
    (tmp_path / "parser.ts").write_text(
        'const r = new RegExp("(x+)+");\n',
        encoding="utf-8",
    )
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "lib.js").write_text(
        'const r = new RegExp("(a+)+");\n', encoding="utf-8"
    )
    (tmp_path / "huge.py").write_text("x" * 2048, encoding="utf-8")

    report = audit_dos_resilience_directory(tmp_path, max_file_bytes=1024)
    assert report.scanned_files == 2
    assert len(report.errors) == 1
    assert "Skipped oversized file" in report.errors[0]
    counts = report.severity_counts()
    assert counts["HIGH"] == 2
    assert report.resilience_score == 72
    assert report.risk_grade == "C"
    assert "DOS-001" in report.to_markdown()
    assert report.to_dict()["resilience_score"] == 72


def test_missing_target_path_reports_error_cleanly(tmp_path: Path):
    report = audit_dos_resilience_directory(tmp_path / "does_not_exist")
    assert report.scanned_files == 0
    assert report.resilience_score == 100
    assert report.risk_grade == "A"
    assert len(report.errors) == 1
