"""Offline pytest suite for RT-87 SearchVectorDBAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.search_vector_db_auditor import SearchVectorDBAuditor


def test_detects_all_12_search_vector_db_rules_and_redacts_secrets(tmp_path: Path) -> None:
    synthetic_api_key = "pcsk_fake_" + "1234567890" + "abcdef"

    es_yaml = tmp_path / "elasticsearch.yml"
    es_yaml.write_text(
        "\n".join(
            [
                "# Comment with xpack.security.enabled: false is ignored",
                "xpack.security.enabled: false",
                "network.host: 0.0.0.0",
                "xpack.security.http.ssl.enabled: false",
                "script.painless.regex.enabled: true",
                "index.max_result_window: 500000",
                "xpack.security.audit.enabled: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    rag_py = tmp_path / "rag_retriever.py"
    rag_py.write_text(
        "\n".join(
            [
                f"PINECONE_API_KEY = '{synthetic_api_key}'",
                "es = Elasticsearch('https://es.internal:9200', verify_certs=False)",
                "res = es.search(index='docs', body=request.json)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    vdb_yaml = tmp_path / "vector_store.yaml"
    vdb_yaml.write_text(
        "\n".join(
            [
                "tenant_isolation: false",
                "snapshot_repo_public: true",
                "redact_before_embedding: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = SearchVectorDBAuditor()
    report = auditor.audit_path(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"VDB-{i:03d}" for i in range(1, 13)}
    assert expected_rules == found_rules
    assert report.files_scanned == 3
    assert report.risk_score == 100
    assert report.grade == "F"

    for finding in report.findings:
        assert synthetic_api_key not in finding.evidence


def test_hardened_search_vector_baseline_has_zero_findings(tmp_path: Path) -> None:
    es_yaml = tmp_path / "elasticsearch_hardened.yml"
    es_yaml.write_text(
        "\n".join(
            [
                "xpack.security.enabled: true",
                "network.host: 127.0.0.1",
                "xpack.security.http.ssl.enabled: true",
                "xpack.security.transport.ssl.enabled: true",
                "script.painless.regex.enabled: false",
                "index.max_result_window: 10000",
                "xpack.security.audit.enabled: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    vdb_yaml = tmp_path / "vector_hardened.yaml"
    vdb_yaml.write_text(
        "\n".join(
            [
                "tenant_isolation: true",
                "snapshot_repo_public: false",
                "redact_before_embedding: true",
                "vector_audit_log: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = SearchVectorDBAuditor()
    report = auditor.audit_path(tmp_path)

    assert report.files_scanned == 2
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No search engine or vector database security issues detected." in report.to_markdown()


def test_single_file_audit_and_export_formats(tmp_path: Path) -> None:
    cfg = tmp_path / "opensearch.yml"
    cfg.write_text(
        "\n".join(
            [
                "plugins.security.disabled: true",
                "plugins.security.audit.type: noop",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = SearchVectorDBAuditor()
    report = auditor.audit_path(cfg)

    assert report.files_scanned == 1
    assert len(report.findings) == 2
    assert {f.rule_id for f in report.findings} == {"VDB-001", "VDB-012"}

    data = report.to_dict()
    assert data["rule_pack"] == "RT-87"
    assert data["severity_counts"]["CRITICAL"] == 1
    assert data["severity_counts"]["MEDIUM"] == 1

    md = report.to_markdown()
    assert "VDB-001" in md
    assert "VDB-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {"VDB-001", "VDB-012"}
