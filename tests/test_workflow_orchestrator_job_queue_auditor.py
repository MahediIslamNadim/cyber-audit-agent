"""Offline pytest suite for RT-88 WorkflowOrchestratorJobQueueAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.workflow_orchestrator_job_queue_auditor import WorkflowOrchestratorJobQueueAuditor


def test_detects_all_12_workflow_queue_rules_and_redacts_secrets(tmp_path: Path) -> None:
    synthetic_fernet = "fernet_key_" + "1234567890" + "abcdef=="
    synthetic_broker_pass = "brokerPass" + "987654"

    celery_py = tmp_path / "celery_app.py"
    celery_py.write_text(
        "\n".join(
            [
                "# Comment with task_serializer = 'pickle' is ignored",
                "task_serializer = 'pickle'",
                f"CELERY_BROKER_URL = 'redis://:{synthetic_broker_pass}@redis.internal:6379/0'",
                "broker_use_ssl = False",
                "task_time_limit = None",
                "sync_user.delay(user_id=42, password=raw_pw)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    dag_py = tmp_path / "etl_dag.py"
    dag_py.write_text(
        "\n".join(
            [
                "t1 = BashOperator(task_id='run', bash_command='echo {{ dag_run.conf[\"cmd\"] }}')",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    airflow_cfg = tmp_path / "airflow.cfg"
    airflow_cfg.write_text(
        "\n".join(
            [
                f"fernet_key = {synthetic_fernet}",
                "authenticate = False",
                "expose_config = True",
                "dag_signature_check = False",
                "C_FORCE_ROOT = 1",
                "webserver_host = 0.0.0.0",
                "airflow_audit_log = False",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = WorkflowOrchestratorJobQueueAuditor()
    report = auditor.audit_path(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"WFQ-{i:03d}" for i in range(1, 13)}
    assert expected_rules == found_rules
    assert report.files_scanned == 3
    assert report.risk_score == 100
    assert report.grade == "F"

    for finding in report.findings:
        assert synthetic_fernet not in finding.evidence
        assert synthetic_broker_pass not in finding.evidence


def test_hardened_workflow_queue_baseline_has_zero_findings(tmp_path: Path) -> None:
    celery_py = tmp_path / "celery_safe.py"
    celery_py.write_text(
        "\n".join(
            [
                "import os",
                "task_serializer = 'json'",
                "accept_content = ['json']",
                "broker_use_ssl = True",
                "task_time_limit = 300",
                "sync_user.delay(user_id=42)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    airflow_cfg = tmp_path / "airflow_hardened.cfg"
    airflow_cfg.write_text(
        "\n".join(
            [
                "authenticate = True",
                "expose_config = False",
                "dag_signature_check = True",
                "webserver_host = 127.0.0.1",
                "airflow_audit_log = True",
                "enable_xcom_pickling = False",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = WorkflowOrchestratorJobQueueAuditor()
    report = auditor.audit_path(tmp_path)

    assert report.files_scanned == 2
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No workflow orchestrator or job queue security issues detected." in report.to_markdown()


def test_single_file_audit_and_export_formats(tmp_path: Path) -> None:
    cfg = tmp_path / "worker.yaml"
    cfg.write_text(
        "\n".join(
            [
                "temporal_auth_enabled: false",
                "workflow_audit_enabled: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = WorkflowOrchestratorJobQueueAuditor()
    report = auditor.audit_path(cfg)

    assert report.files_scanned == 1
    assert len(report.findings) == 2
    assert {f.rule_id for f in report.findings} == {"WFQ-002", "WFQ-012"}

    data = report.to_dict()
    assert data["rule_pack"] == "RT-88"
    assert data["severity_counts"]["CRITICAL"] == 1
    assert data["severity_counts"]["MEDIUM"] == 1

    md = report.to_markdown()
    assert "WFQ-002" in md
    assert "WFQ-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {"WFQ-002", "WFQ-012"}
