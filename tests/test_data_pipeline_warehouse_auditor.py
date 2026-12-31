"""Offline pytest suite for RT-67 Data Warehouse, ETL & Analytics Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.data_pipeline_warehouse_auditor import (
    DATA_RULES,
    DataPipelineWarehouseAuditor,
    audit_data_pipeline_warehouse,
    redact_evidence,
)


def _synthetic_dapi_token() -> str:
    return "da" + "pi" + "0123456789abcdef0123456789abcdef"


def test_insecure_etl_warehouse_triggers_all_rules(tmp_path: Path) -> None:
    dapi_tok = _synthetic_dapi_token()
    (tmp_path / "etl_dag.py").write_text(
        f"""
DATABRICKS_TOKEN = "{dapi_tok}"
task = BashOperator(
    task_id="run",
    bash_command="python run.py --arg {{{{ dag_run.conf['cmd'] }}}}",
    execution_timeout=None,
)
obj = cloudpickle.loads(raw_bytes)
""",
        encoding="utf-8",
    )

    (tmp_path / "airflow.cfg").write_text(
        """
[webserver]
authenticate = False
webserver_secret_key = temporary_key
[core]
load_examples = True
hide_sensitive_var_conn_fields = False
""",
        encoding="utf-8",
    )

    (tmp_path / "profiles.yml").write_text(
        """
prod:
  outputs:
    snowflake:
      role: ACCOUNTADMIN
      password: HardcodedSnowflakePass99
      sslmode: disable
""",
        encoding="utf-8",
    )

    (tmp_path / "warehouse_export.sql").write_text(
        """
GRANT SELECT ON ALL TABLES IN SCHEMA prod TO ROLE PUBLIC;
COPY INTO @ext_stage FROM (SELECT id, ssn, email FROM customers);
ALTER SESSION SET STATEMENT_TIMEOUT_IN_SECONDS = 0;
""",
        encoding="utf-8",
    )

    (tmp_path / "spark-defaults.conf").write_text(
        """
spark.authenticate false
spark.ssl.enabled false
spark.eventLog.enabled false
""",
        encoding="utf-8",
    )

    report = audit_data_pipeline_warehouse(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"DATA-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids)
    assert report.scanned_files == 5
    assert report.risk_score == 100
    assert report.grade == "F"

    for f in report.findings:
        assert dapi_tok not in f.evidence
        assert "HardcodedSnowflakePass99" not in f.evidence

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
    assert "DATA-001" in report.to_markdown()


def test_hardened_data_platform_scores_grade_a(tmp_path: Path) -> None:
    (tmp_path / "airflow.cfg").write_text(
        """
[webserver]
authenticate = True
[core]
load_examples = False
hide_sensitive_var_conn_fields = True
""",
        encoding="utf-8",
    )

    (tmp_path / "profiles.yml").write_text(
        """
prod:
  outputs:
    snowflake:
      role: DBT_TRANSFORM_ROLE
      password: "{{ env_var('SNOWFLAKE_PASSWORD') }}"
      sslmode: verify-full
""",
        encoding="utf-8",
    )

    (tmp_path / "spark-defaults.conf").write_text(
        """
spark.authenticate true
spark.ssl.enabled true
spark.network.crypto.enabled true
spark.eventLog.enabled true
""",
        encoding="utf-8",
    )

    report = audit_data_pipeline_warehouse(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No data warehouse, ETL pipeline, or analytics security issues detected." in report.to_markdown()


def test_redaction_and_rule_catalog_integrity() -> None:
    assert len(DATA_RULES) == 12
    tok = _synthetic_dapi_token()
    redacted = redact_evidence(f'DATABRICKS_TOKEN="{tok}"')
    assert tok not in redacted
    assert "***REDACTED***" in redacted

    auditor = DataPipelineWarehouseAuditor()
    findings = auditor.audit_content(
        "ENABLE_TEMPLATE_PROCESSING = True\n", "superset_config.py"
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "DATA-008"
