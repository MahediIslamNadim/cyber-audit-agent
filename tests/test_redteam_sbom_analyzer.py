"""Offline unit and API integration tests for RT-17 Software Supply-Chain & SBOM Analyzer."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import main as app_main
import redteam_sbom_analyzer as sbom


def test_manifest_parsing_risk_detection_dedup_and_cyclonedx(tmp_path: Path) -> None:
    db_file = str(tmp_path / "sbom_test.db")

    req_content = """
    # Sample insecure requirements
    PyYAML==5.3.1
    reqeusts==2.31.0
    fastapi>=0.100.0
    custom-pkg @ git+http://insecure.example.com/org/repo.git
    unpinned-git @ git+https://github.com/org/repo.git@main
    uvicorn==0.30.1
    """

    res1 = sbom.scan_manifest_content(
        "requirements.txt",
        req_content,
        target="demo-service",
        custom_advisories=[
            {
                "advisory_id": "CUSTOM-2026-001",
                "ecosystem": "pypi",
                "package": "uvicorn",
                "fixed_version": "0.31.0",
                "severity": "MEDIUM",
                "title": "Custom test advisory for uvicorn",
            }
        ],
        db_path=db_file,
    )

    assert res1["components_count"] == 6
    rule_ids = {f["rule_id"] for f in res1["findings"]}
    assert {"SC-01", "SC-02", "SC-03", "SC-04"}.issubset(rule_ids)

    advisory_ids = {f["advisory_id"] for f in res1["findings"] if f["advisory_id"]}
    assert "CVE-2020-14343" in advisory_ids
    assert "CUSTOM-2026-001" in advisory_ids

    # Verify typosquat detection caught 'reqeusts' -> 'requests'
    typo_findings = [f for f in res1["findings"] if f["rule_id"] == "SC-03"]
    assert len(typo_findings) == 1
    assert typo_findings[0]["package_name"] == "reqeusts"

    # Verify CycloneDX 1.5 SBOM structure
    cdx = res1["sbom"]
    assert cdx["bomFormat"] == "CycloneDX"
    assert cdx["specVersion"] == "1.5"
    assert cdx["serialNumber"].startswith("urn:uuid:")
    assert len(cdx["components"]) == 6
    assert any(c["purl"].startswith("pkg:pypi/pyyaml@5.3.1") for c in cdx["components"])
    assert any(v["id"] == "CVE-2020-14343" for v in cdx["vulnerabilities"])

    # Re-scanning the same manifest must deduplicate findings and increment occurrences
    res2 = sbom.scan_manifest_content(
        "requirements.txt",
        req_content,
        target="demo-service",
        db_path=db_file,
    )
    assert all(f["occurrences"] == 2 for f in res2["findings"])

    # Triage status update + summary check
    target_finding_id = res2["findings"][0]["id"]
    updated = sbom.update_sbom_finding_status(
        target_finding_id,
        "mitigated",
        triage_note="Upgraded dependency in PR",
        db_path=db_file,
    )
    assert updated["status"] == "mitigated"
    assert updated["triage_note"] == "Upgraded dependency in PR"

    summary = sbom.get_sbom_summary(db_path=db_file)
    assert summary["total_runs"] == 2
    assert summary["by_status"]["mitigated"] == 1
    assert summary["by_ecosystem"]["pypi"] >= 5


def test_directory_scan_lockfile_hygiene_and_path_confinement(tmp_path: Path) -> None:
    db_file = str(tmp_path / "sbom_dir.db")
    project_dir = tmp_path / "sample_app"
    project_dir.mkdir()

    (project_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-app",
                "dependencies": {
                    "lodash": "4.17.19",
                    "lodahs": "1.0.0",
                    "express": "*",
                },
            }
        ),
        encoding="utf-8",
    )
    (project_dir / "pyproject.toml").write_text(
        '[project]\nname = "sample"\ndependencies = ["jinja2==3.1.2"]\n',
        encoding="utf-8",
    )

    result = sbom.scan_project_directory(
        str(project_dir),
        allowed_root=str(tmp_path),
        db_path=db_file,
    )
    assert result["components_count"] == 4
    assert result["ecosystem"] == "npm,pypi"

    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert {"SC-01", "SC-03", "SC-04", "SC-05"}.issubset(rule_ids)
    assert any(f["advisory_id"] == "CVE-2021-23337" for f in result["findings"])
    assert any(f["advisory_id"] == "CVE-2024-34064" for f in result["findings"])

    # Path traversal outside allowed_root must be rejected
    outside_dir = tmp_path.parent
    with pytest.raises(ValueError, match="outside the allowed audit root"):
        sbom.scan_project_directory(
            str(outside_dir),
            allowed_root=str(project_dir),
            db_path=db_file,
        )


def test_sbom_fastapi_endpoints_auth_and_workflow(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = str(tmp_path / "sbom_api.db")
    monkeypatch.setattr(sbom, "DB_NAME", db_file)
    monkeypatch.setattr(app_main, "log_auth_event", lambda *args, **kwargs: None)

    client = TestClient(app_main.app)

    # Unauthenticated request must return 401
    unauth = client.get("/api/redteam/sbom/summary")
    assert unauth.status_code == 401

    # Authenticate via dependency override for isolated offline test
    app_main.app.dependency_overrides[app_main.require_auth] = lambda: {"username": "admin", "role": "admin"}
    try:
        scan_resp = client.post(
            "/api/redteam/sbom/scan-manifest",
            json={
                "filename": "package.json",
                "target": "web-frontend",
                "content": json.dumps({"dependencies": {"minimist": "1.2.5", "axios": "latest"}}),
            },
        )
        assert scan_resp.status_code == 200
        scan_data = scan_resp.json()
        assert scan_data["components_count"] == 2
        assert scan_data["findings_count"] >= 2

        export_resp = client.get("/api/redteam/sbom/export")
        assert export_resp.status_code == 200
        assert export_resp.json()["sbom"]["bomFormat"] == "CycloneDX"

        findings_resp = client.get("/api/redteam/sbom/findings?severity=CRITICAL")
        assert findings_resp.status_code == 200
        crit_findings = findings_resp.json()["findings"]
        assert len(crit_findings) == 1
        fid = crit_findings[0]["id"]

        triage_resp = client.post(
            f"/api/redteam/sbom/findings/{fid}/status",
            json={"status": "accepted_risk", "triage_note": "Dev-only transitive tool"},
        )
        assert triage_resp.status_code == 200
        assert triage_resp.json()["finding"]["status"] == "accepted_risk"

        summary_resp = client.get("/api/redteam/sbom/summary")
        assert summary_resp.status_code == 200
        assert summary_resp.json()["total_runs"] == 1
        assert summary_resp.json()["by_status"]["accepted_risk"] == 1
    finally:
        app_main.app.dependency_overrides.pop(app_main.require_auth, None)
