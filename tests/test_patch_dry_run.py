"""Tests for Step 12: Patch Dry-Run Preview & Dashboard Status Badges."""

from pathlib import Path
import pytest
from fastapi.testclient import TestClient

import auth
import database
import main
from agents.triage_patch_agent import dry_run_patch_diff


@pytest.fixture()
def client(tmp_path: Path, monkeypatch):
    db_file = tmp_path / "patch_dry_run_test.db"
    target_dir = tmp_path / "target_app"
    target_dir.mkdir()
    (target_dir / "app.py").write_text(
        "def get_user(cursor, user_id):\n"
        "    return cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n",
        encoding="utf-8",
    )

    monkeypatch.setattr(database, "DB_NAME", str(db_file))
    monkeypatch.setenv("TARGET_AUDIT_DIR", str(target_dir))
    monkeypatch.setenv("AUTO_START", "false")
    monkeypatch.setenv("ADMIN_USERNAME", "admin")
    monkeypatch.setenv("ADMIN_PASSWORD", "PatchPass!2026")
    monkeypatch.setattr(main.daily_scheduler, "start", lambda: None)
    monkeypatch.setattr(main.daily_scheduler, "stop", lambda: None)
    database.init_db()
    auth.bootstrap_admin_user()
    with TestClient(main.app) as test_client:
        yield test_client, target_dir


def _auth_headers(client: TestClient) -> dict[str, str]:
    res = client.post("/api/auth/login", json={"username": "admin", "password": "PatchPass!2026"})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def test_dry_run_patch_diff_passes_valid_patch_without_mutating_source(tmp_path: Path) -> None:
    src = tmp_path / "app.py"
    original = (
        "def get_user(cursor, user_id):\n"
        "    return cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
    )
    src.write_text(original, encoding="utf-8")

    valid_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def get_user(cursor, user_id):\n"
        "-    return cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
        "+    return cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
    )

    result = dry_run_patch_diff("app.py", valid_diff, target_dir=str(tmp_path))
    assert result["applicable"] is True
    assert result["status"] == "applicable"
    assert result["badge"] == "Dry-Run Passed"
    # Source file must remain untouched
    assert src.read_text(encoding="utf-8") == original


def test_dry_run_patch_diff_catches_conflicts_invalid_diffs_and_traversal(tmp_path: Path) -> None:
    (tmp_path / "app.py").write_text("print('hello')\n", encoding="utf-8")

    bad_hunk = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,1 +1,1 @@\n"
        "-print('does_not_exist')\n"
        "+print('fixed')\n"
    )
    conflict = dry_run_patch_diff("app.py", bad_hunk, target_dir=str(tmp_path))
    assert conflict["applicable"] is False
    assert conflict["status"] == "conflict"
    assert conflict["badge"] == "Apply Failed"

    invalid = dry_run_patch_diff("app.py", "just plain text, not a diff", target_dir=str(tmp_path))
    assert invalid["applicable"] is False
    assert invalid["status"] == "invalid_diff"
    assert invalid["badge"] == "Invalid Diff"

    traversal = dry_run_patch_diff("../../etc/passwd", bad_hunk, target_dir=str(tmp_path))
    assert traversal["applicable"] is False
    assert traversal["status"] == "blocked"
    assert traversal["badge"] == "Blocked"

    server_only = dry_run_patch_diff("vps-server", bad_hunk, target_dir=str(tmp_path))
    assert server_only["applicable"] is False
    assert server_only["status"] == "no_local_target"
    assert server_only["badge"] == "Manual Review"


def test_patch_preview_api_endpoint_and_dashboard_template_markers(client) -> None:
    test_client, _ = client
    headers = _auth_headers(test_client)

    issue = database.upsert_bug_issue(
        title="SQL Injection in get_user",
        category="OWASP-Injection",
        severity="HIGH",
        description="Unsanitized SQL interpolation",
        remediation="Use parameterized query",
        file_path="app.py",
        line_number=2,
        cycle_num=1,
    )
    issue_id = issue["id"]

    valid_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def get_user(cursor, user_id):\n"
        "-    return cursor.execute(f'SELECT * FROM users WHERE id = {user_id}')\n"
        "+    return cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
    )
    database.save_bug_issue_patch(issue_id, valid_diff)

    preview_res = test_client.get(f"/api/issues/{issue_id}/patch-preview", headers=headers)
    assert preview_res.status_code == 200
    preview_data = preview_res.json()
    assert preview_data["ok"] is True
    assert preview_data["dry_run"]["applicable"] is True
    assert preview_data["dry_run"]["badge"] == "Dry-Run Passed"

    # /api/issues includes patch_dry_run badge metadata
    issues_res = test_client.get("/api/issues", headers=headers)
    assert issues_res.status_code == 200
    fetched = issues_res.json()["issues"][0]
    assert fetched["patch_dry_run"]["badge"] == "Dry-Run Passed"

    # Verify dashboard template includes dry-run badge renderer & preview action
    html = Path("templates/index.html").read_text(encoding="utf-8")
    assert "patch-preview" in html
    assert "renderDryRunBadge" in html
