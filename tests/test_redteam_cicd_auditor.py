from pathlib import Path

from redteam_cicd_auditor import (
    audit_cicd_path,
    audit_github_workflow,
    audit_gitlab_ci,
)


def test_pwn_request_script_injection_and_unpinned_action():
    workflow = {
        "name": "Vulnerable PR Workflow",
        "on": ["pull_request_target"],
        "permissions": "write-all",
        "jobs": {
            "build": {
                "runs-on": "self-hosted",
                "steps": [
                    {
                        "name": "Checkout PR",
                        "uses": "actions/checkout@v4",
                        "with": {"ref": "${{ github.event.pull_request.head.sha }}"},
                    },
                    {
                        "name": "Echo title",
                        "run": 'echo "PR: ${{ github.event.pull_request.title }}"',
                    },
                    {
                        "name": "Install tool",
                        "run": "curl -sSL https://example.invalid/install.sh | bash",
                    },
                    {
                        "name": "Leak secret",
                        "run": "echo ${{ secrets.DEPLOY_TOKEN }}",
                    },
                ],
            }
        },
    }
    findings = audit_github_workflow(workflow, source="vuln.yml")
    ids = {f.rule_id for f in findings}
    assert {"CICD-001", "CICD-002", "CICD-003", "CICD-004", "CICD-005", "CICD-006", "CICD-007", "CICD-008"}.issubset(ids)
    assert any(f.severity == "CRITICAL" for f in findings)


def test_hardened_github_workflow_is_clean():
    sha = "a" * 40
    workflow = {
        "name": "Hardened CI",
        "on": {"push": {"branches": ["main"]}},
        "permissions": {"contents": "read"},
        "jobs": {
            "test": {
                "runs-on": "ubuntu-latest",
                "timeout-minutes": 15,
                "steps": [
                    {"name": "Checkout", "uses": f"actions/checkout@{sha}"},
                    {"name": "Run pytest", "run": "pytest -q"},
                ],
            }
        },
    }
    findings = audit_github_workflow(workflow, source="clean.yml")
    assert findings == []


def test_gitlab_ci_dind_and_pipe_shell():
    gl_cfg = {
        "stages": ["build"],
        "build_job": {
            "services": ["docker:dind"],
            "variables": {"DOCKER_TLS_CERTDIR": ""},
            "script": ["wget -qO- https://example.invalid/s.sh | sh"],
        },
    }
    findings = audit_gitlab_ci(gl_cfg)
    ids = {f.rule_id for f in findings}
    assert {"CICD-007", "CICD-009"}.issubset(ids)


def test_audit_cicd_path_directory_scan(tmp_path: Path):
    wf_dir = tmp_path / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yml").write_text(
        """
name: CI
on: [push]
jobs:
  lint:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: echo ok
""",
        encoding="utf-8",
    )
    report = audit_cicd_path(tmp_path)
    assert report.files_scanned == 1
    assert report.pipeline_score < 100
    assert report.to_dict()["severity_counts"]["HIGH"] >= 1


def test_audit_cicd_path_missing_target():
    report = audit_cicd_path("/nonexistent/cicd/audit/path")
    assert report.files_scanned == 0
    assert len(report.errors) == 1
