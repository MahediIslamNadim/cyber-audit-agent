"""Offline pytest suite for RT-58 Message Queue, Event Bus & Streaming Broker Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.message_queue_auditor import MessageQueueAuditor, run_message_queue_audit


def test_kafka_server_properties_detects_plaintext_acl_sasl_tls_and_auto_topics(
    tmp_path: Path,
) -> None:
    kafka = tmp_path / "kafka-server.properties"
    kafka.write_text(
        """
        listeners=PLAINTEXT://0.0.0.0:9092,SASL_PLAINTEXT://0.0.0.0:9093
        security.inter.broker.protocol=PLAINTEXT
        allow.everyone.if.no.acl.found=true
        ssl.endpoint.identification.algorithm=
        auto.create.topics.enable=true
        zookeeper.ssl.client.enable=false
        ssl.keystore.password=SuperSecretKeystorePass99
        audit.log.enabled=false
        """,
        encoding="utf-8",
    )

    report = MessageQueueAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert report.scanned_files == 1
    assert {"MQ-001", "MQ-004", "MQ-005", "MQ-008", "MQ-009", "MQ-011", "MQ-012"}.issubset(
        rule_ids
    )
    assert report.grade == "F"
    for f in report.findings:
        assert "SuperSecretKeystorePass99" not in f.evidence


def test_rabbitmq_and_celery_detects_pickle_default_creds_wildcard_and_mgmt(
    tmp_path: Path,
) -> None:
    (tmp_path / "rabbitmq.conf").write_text(
        """
        loopback_users.guest = none
        default_pass = guest
        management.tcp.ip = 0.0.0.0
        ssl_options.verify = verify_none
        """,
        encoding="utf-8",
    )
    (tmp_path / "rabbit_definitions.json").write_text(
        """
        {
          "permissions": [
            {"user": "svc", "configure": ".*", "write": ".*", "read": ".*"}
          ]
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "celery_config.py").write_text(
        """
        BROKER_URL = "amqp://guest:guest@broker.internal:5672//"
        CELERY_ACCEPT_CONTENT = ["json", "pickle"]
        ssl_cert_reqs = ssl.CERT_NONE
        """,
        encoding="utf-8",
    )

    report = MessageQueueAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert {"MQ-001", "MQ-002", "MQ-003", "MQ-004", "MQ-005", "MQ-006", "MQ-007"}.issubset(
        rule_ids
    )
    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)


def test_nats_detects_wildcard_subjects_and_unbounded_limits(tmp_path: Path) -> None:
    (tmp_path / "nats-server.conf").write_text(
        """
        http: "0.0.0.0:8222"
        max_payload: -1
        permissions {
            publish: ">"
            subscribe: ">"
        }
        """,
        encoding="utf-8",
    )

    report = MessageQueueAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert {"MQ-006", "MQ-007", "MQ-010"}.issubset(rule_ids)
    md = report.to_markdown()
    assert "RT-58 Message Queue, Event Bus & Streaming Broker Security Audit" in md


def test_hardened_broker_configs_produce_clean_grade(tmp_path: Path) -> None:
    (tmp_path / "server.properties").write_text(
        """
        listeners=SASL_SSL://10.0.0.5:9093
        security.inter.broker.protocol=SASL_SSL
        allow.everyone.if.no.acl.found=false
        ssl.endpoint.identification.algorithm=https
        auto.create.topics.enable=false
        zookeeper.ssl.client.enable=true
        ssl.keystore.password=${KAFKA_KEYSTORE_PASSWORD}
        audit.log.enabled=true
        """,
        encoding="utf-8",
    )
    (tmp_path / "celery_app.py").write_text(
        """
        BROKER_URL = "amqps://worker:${AMQP_PASS}@broker.internal:5671//"
        CELERY_ACCEPT_CONTENT = ["json"]
        CELERY_TASK_SERIALIZER = "json"
        """,
        encoding="utf-8",
    )

    result = run_message_queue_audit(tmp_path)
    assert result["scanned_files"] == 2
    assert result["total_findings"] == 0
    assert result["risk_score"] == 0
    assert result["grade"] == "A"
