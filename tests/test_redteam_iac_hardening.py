"""Offline unit and FastAPI integration tests for RT-18 IaC & Linux Hardening Auditor."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import main as app_main
import redteam_iac_hardening as iac


def test_systemd_nginx_sshd_audits_and_dedup(tmp_path: Path) -> None:
    db_file = str(tmp_path / "iac_test.db")

    systemd_unit = """
    [Unit]
    Description=Demo Service
    [Service]
    User=root
    ExecStart=/usr/bin/python3 /opt/app/main.py
    Environment=API_KEY=super_secret_demo_token_12345
    """
    res1 = iac.audit_config_content("demo.service", systemd_unit, target="vps-01", db_path=db_file)
    rule_ids = {f["rule_id"] for f in res1["findings"]}
    assert {"IAC-SYS-01", "IAC-SYS-02", "IAC-SYS-03", "IAC-SYS-04"}.issubset(rule_ids)
    assert res1["hardening_score"] < 70
    assert res1["hardening_grade"] in {"D", "F"}

    # Re-auditing same unit must deduplicate and increment occurrences
    res2 = iac.audit_config_content("demo.service", systemd_unit, target="vps-01", db_path=db_file)
    assert all(f["occurrences"] == 2 for f in res2["findings"])

    nginx_conf = """
    server {
        listen 443 ssl;
        ssl_certificate /etc/ssl/cert.pem;
        ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
        autoindex on;
    }
    """
    ngx = iac.audit_config_content("site.conf", nginx_conf, target="vps-01", db_path=db_file)
    ngx_rules = {f["rule_id"] for f in ngx["findings"]}
    assert {"IAC-NGX-01", "IAC-NGX-02", "IAC-NGX-03", "IAC-NGX-04", "IAC-NGX-05"}.issubset(ngx_rules)

    sshd_conf = """
    PermitRootLogin yes
    PasswordAuthentication yes
    PermitEmptyPasswords yes
    X11Forwarding yes
    """
    ssh = iac.audit_config_content("sshd_config", sshd_conf, target="vps-01", db_path=db_file)
    ssh_rules = {f["rule_id"] for f in ssh["findings"]}
    assert {"IAC-SSH-01", "IAC-SSH-02", "IAC-SSH-03", "IAC-SSH-04"}.issubset(ssh_rules)


def test_directory_audit_dockerfile_compose_and_path_confinement(tmp_path: Path) -> None:
    db_file = str(tmp_path / "iac_dir.db")
    infra_dir = tmp_path / "infra"
    infra_dir.mkdir()

    (infra_dir / "Dockerfile").write_text(
        """
        FROM python:latest
        ENV DB_PASSWORD=hardcoded_password_12345
        ADD https://example.com/install.sh /tmp/install.sh
        RUN curl -fsSL https://example.com/setup.sh | bash
        CMD ["python3", "main.py"]
        """,
        encoding="utf-8",
    )
    (infra_dir / "docker-compose.yml").write_text(
        """
        services:
          api:
            image: myapp:1.0
            privileged: true
            network_mode: host
            volumes:
              - /var/run/docker.sock:/var/run/docker.sock
            ports:
              - "0.0.0.0:5432:5432"
        """,
        encoding="utf-8",
    )

    result = iac.audit_iac_directory(str(infra_dir), allowed_root=str(tmp_path), db_path=db_file)
    assert result["files_scanned"] == 2
    assert set(result["config_types"]) == {"compose_k8s", "dockerfile"}

    rule_ids = {f["rule_id"] for f in result["findings"]}
    assert {
        "IAC-DOC-01",
        "IAC-DOC-02",
        "IAC-DOC-03",
        "IAC-DOC-04",
        "IAC-DOC-05",
        "IAC-CNT-01",
        "IAC-CNT-02",
        "IAC-CNT-03",
        "IAC-CNT-05",
    }.issubset(rule_ids)

    # Path traversal outside allowed_root must be rejected
    with pytest.raises(ValueError, match="outside the allowed audit root"):
        iac.audit_iac_directory(str(tmp_path.parent), allowed_root=str(infra_dir), db_path=db_file)


def test_iac_fastapi_endpoints_auth_and_triage(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db_file = str(tmp_path / "iac_api.db")
    monkeypatch.setattr(iac, "DB_NAME", db_file)
    monkeypatch.setattr(app_main, "log_auth_event", lambda *args, **kwargs: None)

    client = TestClient(app_main.app)

    # Unauthenticated request must return 401
    assert client.get("/api/redteam/iac/summary").status_code == 401

    app_main.app.dependency_overrides[app_main.require_auth] = lambda: {"username": "admin", "role": "admin"}
    try:
        resp = client.post(
            "/api/redteam/iac/audit-config",
            json={
                "filename": "sshd_config",
                "target": "prod-vps",
                "content": "PermitRootLogin yes\nPasswordAuthentication yes\n",
            },
        )
        assert resp.status_code == 200
        data = resp.json()
        assert data["findings_count"] == 2
        assert data["hardening_score"] == 60

        findings_resp = client.get("/api/redteam/iac/findings?severity=CRITICAL")
        assert findings_resp.status_code == 200
        crits = findings_resp.json()["findings"]
        assert len(crits) == 1
        fid = crits[0]["id"]

        triage_resp = client.post(
            f"/api/redteam/iac/findings/{fid}/status",
            json={"status": "mitigated", "triage_note": "Set PermitRootLogin no on prod-vps"},
        )
        assert triage_resp.status_code == 200
        assert triage_resp.json()["finding"]["status"] == "mitigated"

        summary_resp = client.get("/api/redteam/iac/summary")
        assert summary_resp.status_code == 200
        summary = summary_resp.json()
        assert summary["total_runs"] == 1
        assert summary["by_status"]["mitigated"] == 1
        assert summary["by_config_type"]["sshd"] == 2
    finally:
        app_main.app.dependency_overrides.pop(app_main.require_auth, None)
