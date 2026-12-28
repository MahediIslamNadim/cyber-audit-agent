from pathlib import Path
import tomllib
import yaml


REPO_ROOT = Path(__file__).resolve().parent.parent
CI_WORKFLOW_CANDIDATES = (
    REPO_ROOT / ".github" / "workflows" / "ci.yml",
    REPO_ROOT / "scripts" / "github-actions-ci.yml",
)
PYPROJECT_PATH = REPO_ROOT / "pyproject.toml"
RUN_CI_SCRIPT = REPO_ROOT / "scripts" / "run_ci.sh"


def _load_ci_workflow() -> dict:
    existing = next((p for p in CI_WORKFLOW_CANDIDATES if p.exists()), None)
    assert existing is not None, "Expected CI workflow YAML in .github/workflows/ci.yml or scripts/github-actions-ci.yml."
    raw = existing.read_text(encoding="utf-8")
    data = yaml.safe_load(raw)
    assert isinstance(data, dict)
    return data


def test_ci_workflow_triggers_and_least_privilege():
    wf = _load_ci_workflow()
    # PyYAML parses unquoted 'on' as boolean True in YAML 1.1
    triggers = wf.get("on") if "on" in wf else wf.get(True)
    assert isinstance(triggers, dict)

    assert "push" in triggers
    assert "main" in triggers["push"].get("branches", [])
    assert "pull_request" in triggers
    assert "main" in triggers["pull_request"].get("branches", [])
    assert "pull_request_target" not in triggers

    permissions = wf.get("permissions")
    assert isinstance(permissions, dict)
    assert permissions.get("contents") == "read"


def test_ci_workflow_runs_pytest_ruff_and_bandit():
    wf = _load_ci_workflow()
    jobs = wf.get("jobs", {})
    assert isinstance(jobs, dict)
    assert len(jobs) >= 2

    all_commands = []
    for job in jobs.values():
        for step in job.get("steps", []):
            cmd = step.get("run")
            if isinstance(cmd, str):
                all_commands.append(cmd)

    joined = "\n".join(all_commands)
    assert "ruff check" in joined
    assert "bandit " in joined
    assert "pytest " in joined


def test_pyproject_and_local_ci_script():
    assert PYPROJECT_PATH.exists(), "Expected pyproject.toml to exist."
    data = tomllib.loads(PYPROJECT_PATH.read_text(encoding="utf-8"))

    ruff_lint = data.get("tool", {}).get("ruff", {}).get("lint", {})
    assert "F" in ruff_lint.get("select", [])
    assert "E" in ruff_lint.get("select", [])
    assert "B" in ruff_lint.get("select", [])

    bandit_cfg = data.get("tool", {}).get("bandit", {})
    assert "tests" in bandit_cfg.get("exclude_dirs", [])

    assert RUN_CI_SCRIPT.exists(), "Expected scripts/run_ci.sh to exist."
    script_text = RUN_CI_SCRIPT.read_text(encoding="utf-8")
    assert "ruff check ." in script_text
    assert "bandit -r ." in script_text
    assert "pytest -v" in script_text
