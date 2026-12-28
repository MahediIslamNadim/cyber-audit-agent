from pathlib import Path
from typing import Any, List, Tuple

import pytest

from agents.base import AgentResult
from agents.code_audit_agent import CodeAuditAgent, verify_cited_files
from agents.triage_patch_agent import (
    AutoPatchAgent,
    FindingTriageAgent,
    verify_triage_finding,
    verify_unified_diff,
)


class StubRouter:
    def __init__(self, responses: List[Tuple[str, str]]):
        self._responses = iter(responses)
        self.calls: List[str] = []

    def generate_text(self, agent_name: str, system_instruction: str, prompt: str, temperature: float = 0.1):
        self.calls.append(agent_name)
        item = next(self._responses)
        if isinstance(item, Exception):
            raise item
        return item


def test_verify_unified_diff_passes_valid_python_patch(tmp_path: Path):
    app_py = tmp_path / "app.py"
    app_py.write_text(
        "def get_user(cursor, uid):\n"
        '    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
        "    return cursor.fetchone()\n",
        encoding="utf-8",
    )

    valid_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        " def get_user(cursor, uid):\n"
        '-    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
        '+    cursor.execute("SELECT * FROM users WHERE id = ?", (uid,))\n'
        "     return cursor.fetchone()\n"
    )

    res = verify_unified_diff(valid_diff, file_path="app.py", target_dir=str(tmp_path))
    assert res["verified"] is True
    assert res["applicable"] is True
    assert res["syntax_valid"] is True
    assert res["mode"] == "sandbox_git_apply"
    assert res["errors"] == []


def test_verify_unified_diff_catches_git_apply_mismatch(tmp_path: Path):
    app_py = tmp_path / "app.py"
    app_py.write_text("x = 1\n", encoding="utf-8")

    bad_context_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        "-y = 999\n"
        "+y = 1000\n"
    )

    res = verify_unified_diff(bad_context_diff, file_path="app.py", target_dir=str(tmp_path))
    assert res["verified"] is False
    assert res["applicable"] is False
    assert any("git apply --check" in e for e in res["errors"])


def test_verify_unified_diff_catches_python_syntax_error(tmp_path: Path):
    app_py = tmp_path / "app.py"
    app_py.write_text("def greet():\n    return 'hi'\n", encoding="utf-8")

    broken_syntax_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,2 +1,2 @@\n"
        " def greet():\n"
        "-    return 'hi'\n"
        "+    return 'hi' (\n"
    )

    res = verify_unified_diff(broken_syntax_diff, file_path="app.py", target_dir=str(tmp_path))
    assert res["applicable"] is True
    assert res["syntax_valid"] is False
    assert res["verified"] is False
    assert any("Python syntax error" in e for e in res["errors"])


def test_verify_unified_diff_blocks_path_traversal_and_handles_structural_mode(tmp_path: Path):
    traversal_diff = (
        "--- a/../../etc/passwd\n"
        "+++ b/../../etc/passwd\n"
        "@@ -1,1 +1,1 @@\n"
        "-root:x:0:0\n"
        "+root:x:0:0\n"
    )
    res_bad = verify_unified_diff(traversal_diff, file_path="app.py", target_dir=str(tmp_path))
    assert res_bad["verified"] is False
    assert any("Unsafe path" in e for e in res_bad["errors"])

    config_diff = (
        "--- a/nginx.conf\n"
        "+++ b/nginx.conf\n"
        "@@ -1,1 +1,2 @@\n"
        " server {\n"
        "+    server_tokens off;\n"
    )
    res_struct = verify_unified_diff(config_diff, file_path="vps-server", target_dir=str(tmp_path))
    assert res_struct["verified"] is True
    assert res_struct["mode"] == "structural_only"


def test_auto_patch_agent_critic_repairs_broken_diff(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    app_py = tmp_path / "app.py"
    app_py.write_text("import os\ndef run(cmd):\n    os.system(cmd)\n", encoding="utf-8")
    monkeypatch.setenv("TARGET_AUDIT_DIR", str(tmp_path))

    saved_patches: List[Tuple[int, str]] = []
    monkeypatch.setattr(
        "agents.triage_patch_agent.get_bug_issue_by_id",
        lambda issue_id: {
            "id": issue_id,
            "title": "Command Injection in run",
            "category": "OWASP-Injection",
            "severity": "HIGH",
            "file_path": "app.py",
            "line_number": 3,
            "description": "Unsanitized os.system call",
            "remediation": "Use subprocess.run with list args",
        },
    )
    monkeypatch.setattr(
        "agents.triage_patch_agent.save_bug_issue_patch",
        lambda issue_id, diff: saved_patches.append((issue_id, diff)),
    )

    broken_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        " import os\n"
        " def run(cmd):\n"
        "-    os.system(cmd)\n"
        "+    subprocess.run([cmd], check=True\n"  # syntax error
    )
    repaired_diff = (
        "--- a/app.py\n"
        "+++ b/app.py\n"
        "@@ -1,3 +1,3 @@\n"
        "-import os\n"
        "+import subprocess\n"
        " def run(cmd):\n"
        "-    os.system(cmd)\n"
        "+    subprocess.run([cmd], check=True)\n"
    )

    router = StubRouter([(broken_diff, "freellmapi"), (repaired_diff, "freellmapi")])
    agent = AutoPatchAgent()
    result = agent.generate_patch_for_issue(router, issue_id=42, max_critic_retries=1)

    assert result["ok"] is True
    assert result["critic_attempts"] == 1
    assert result["verification"]["verified"] is True
    assert router.calls == ["AutoPatchAgent", "AutoPatchAgentCritic"]
    assert len(saved_patches) == 1
    assert "subprocess.run([cmd], check=True)" in saved_patches[0][1]


def test_triage_critic_filters_hallucinated_files_and_known_fps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    real_file = tmp_path / "auth.py"
    real_file.write_text("line1\nline2\nline3\n", encoding="utf-8")
    monkeypatch.setenv("TARGET_AUDIT_DIR", str(tmp_path))

    known_fps = [{"title": "Harmless debug print", "file_path": "auth.py", "category": "General"}]

    # Hallucinated file rejected
    bad_file = verify_triage_finding({"title": "SQLi", "file_path": "ghost.py", "line_number": 5}, str(tmp_path))
    assert bad_file["valid"] is False
    assert "hallucinated_file_path" in bad_file["reason"]

    # Known false positive rejected
    fp_res = verify_triage_finding(
        {"title": "  Harmless   debug print ", "file_path": "auth.py", "line_number": 2},
        str(tmp_path),
        known_fps=known_fps,
    )
    assert fp_res["valid"] is False
    assert fp_res["reason"] == "matched_known_false_positive"

    # Valid finding has out-of-range line clamped to file length
    ok_res = verify_triage_finding({"title": "Weak token", "file_path": "auth.py", "line_number": 999}, str(tmp_path))
    assert ok_res["valid"] is True
    assert ok_res["line_number"] == 3

    # Full FindingTriageAgent.triage_report integration
    persisted: List[dict[str, Any]] = []
    monkeypatch.setattr("agents.triage_patch_agent.get_false_positive_summaries", lambda limit=30: known_fps)
    monkeypatch.setattr(
        "agents.triage_patch_agent.upsert_bug_issue",
        lambda **kwargs: (persisted.append(kwargs) or {"id": len(persisted), "outcome": "new"}),
    )

    triage_json = (
        '[{"title": "SQLi in ghost", "category": "OWASP-Injection", "severity": "HIGH", '
        '"file_path": "ghost.py", "line_number": 10, "description": "fake", "remediation": "fix"}, '
        '{"title": "Harmless debug print", "category": "General", "severity": "LOW", '
        '"file_path": "auth.py", "line_number": 1, "description": "fp", "remediation": "ignore"}, '
        '{"title": "Weak JWT secret", "category": "Auth", "severity": "HIGH", '
        '"file_path": "auth.py", "line_number": 99, "description": "hardcoded", "remediation": "use env"}]'
    )
    router = StubRouter([(triage_json, "freellmapi")])
    report = AgentResult(agent_name="ReportAgent", severity="HIGH", summary="Findings report")

    stats = FindingTriageAgent().triage_report(router, cycle_num=1, report_result=report)
    assert stats["new"] == 1
    assert stats["critic_rejected"] == 2
    assert stats["suppressed_fp"] == 1
    assert len(persisted) == 1
    assert persisted[0]["line_number"] == 3


def test_code_audit_agent_critic_verifies_files_and_downgrades_fp(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    (tmp_path / "real.py").write_text("print('ok')\n", encoding="utf-8")
    monkeypatch.setenv("TARGET_AUDIT_DIR", str(tmp_path))
    monkeypatch.setattr("agents.code_audit_agent.get_learned_patterns", lambda limit=12: [])
    monkeypatch.setattr("agents.code_audit_agent.get_false_positive_summaries", lambda limit=15: [])

    cited = verify_cited_files("Checked `real.py:1` and `missing.py:42`.", str(tmp_path))
    assert cited["existing"] == ["real.py"]
    assert cited["missing"] == ["missing.py"]

    agent = CodeAuditAgent(enable_critic=True)
    draft = AgentResult(
        agent_name="CodeAuditAgent",
        severity="HIGH",
        summary="SEVERITY: HIGH\nFound SQLi in `missing.py:42`.",
        tools_used=["list_audit_files"],
        provider_used="freellmapi",
    )
    monkeypatch.setattr(agent, "run_sync", lambda **kwargs: draft)

    router = StubRouter([("SEVERITY: INFO\nAll cited findings were false positives or missing files.", "freellmapi")])
    verified = agent.execute_cycle(router, cycle_num=1)
    assert verified.severity == "INFO"
    assert router.calls == ["CodeAuditCritic"]

    # Graceful fallback if Critic LLM fails
    failing_router = StubRouter([RuntimeError("LLM unavailable")])
    fallback = agent.execute_cycle(failing_router, cycle_num=2)
    assert fallback.severity == "HIGH"
    assert fallback.summary == draft.summary
