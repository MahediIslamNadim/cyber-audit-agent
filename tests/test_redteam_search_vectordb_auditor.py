"""Unit tests for RT-45 Search Engine & Vector Database Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_search_vectordb_auditor import (
    SearchVectorDBAuditReport,
    SearchVectorDBSecurityAuditor,
    redact_secrets,
    run_search_vectordb_audit,
)


class TestRuleSV001AuthDisabled:
    def test_detects_disabled_auth_across_search_and_vector_dbs(self) -> None:
        cfg = (
            "xpack.security.enabled: false\n"
            "plugins.security.disabled: true\n"
            "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=true\n"
            "authorizationEnabled: false\n"
            "QDRANT__SERVICE__API_KEY=\n"
        )
        auditor = SearchVectorDBSecurityAuditor()
        findings = auditor.scan_text(cfg, "elasticsearch.yml")
        sv001 = [f for f in findings if f.rule_id == "SV-001"]
        assert len(sv001) == 5
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-306" for f in sv001)

    def test_allows_hardened_auth_configs(self) -> None:
        cfg = (
            "xpack.security.enabled: true\n"
            "plugins.security.disabled: false\n"
            "AUTHENTICATION_ANONYMOUS_ACCESS_ENABLED=false\n"
            "authorizationEnabled: true\n"
            "QDRANT__SERVICE__API_KEY=${QDRANT_KEY}\n"
        )
        auditor = SearchVectorDBSecurityAuditor()
        findings = auditor.scan_text(cfg, "elasticsearch.yml")
        assert [f for f in findings if f.rule_id == "SV-001"] == []


class TestRuleSV002PublicBind:
    def test_detects_public_wildcard_bindings(self) -> None:
        cfg = (
            "network.host: 0.0.0.0\n"
            "QDRANT__SERVICE__HOST=0.0.0.0\n"
            '  - "0.0.0.0:9200:9200"\n'
            "CHROMA_SERVER_HOST=0.0.0.0\n"
        )
        auditor = SearchVectorDBSecurityAuditor()
        findings = auditor.scan_text(cfg, "docker-compose.yml")
        sv002 = [f for f in findings if f.rule_id == "SV-002"]
        assert len(sv002) == 4
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-284" for f in sv002)

    def test_allows_loopback_bindings(self) -> None:
        cfg = (
            "network.host: 127.0.0.1\n"
            "QDRANT__SERVICE__HOST=127.0.0.1\n"
            '  - "127.0.0.1:9200:9200"\n'
        )
        auditor = SearchVectorDBSecurityAuditor()
        findings = auditor.scan_text(cfg, "docker-compose.yml")
        assert [f for f in findings if f.rule_id == "SV-002"] == []


class TestRuleSV003TransportTLS:
    def test_detects_disabled_tls_and_remote_http_clients(self) -> None:
        code = (
            "xpack.security.http.ssl.enabled: false\n"
            "QDRANT__SERVICE__ENABLE_TLS=false\n"
            "es = Elasticsearch(['https://search.internal:9200'], verify_certs=False)\n"
            "q = QdrantClient(url='http://vector.prod.internal:6333')\n"
        )
        auditor = SearchVectorDBSecurityAuditor()
        findings = auditor.scan_text(code, "client.py")
        sv003 = [f for f in findings if f.rule_id == "SV-003"]
        assert len(sv003) == 4
        assert all(f.severity == "HIGH" and f.cwe == "CWE-319" for f in sv003)

    def test_allows_localhost_http_and_verified_https(self) -> None:
        code = (
            "xpack.security.http.ssl.enabled: true\n"
            "es = Elasticsearch(['https://search.internal:9200'], verify_certs=True)\n"
            "q = QdrantClient(url='http://127.0.0.1:6333')\n"
        )
        auditor = SearchVectorDBSecurityAuditor()
        findings = auditor.scan_text(code, "safe_client.py")
        assert [f for f in findings if f.rule_id == "SV-003"] == []


class TestRuleSV004DynamicScripting:
    def test_detects_dynamic_scripting_and_solr_remote_streaming(self) -> None:
        cfg = (
            "script.disable_dynamic: false\n"
            "script.painless.regex.enabled: true\n"
            '<requestParsers enableRemoteStreaming="true" />\n'
        )
        auditor = SearchVectorDBSecurityAuditor()
        findings = auditor.scan_text(cfg, "solrconfig.xml")
        sv004 = [f for f in findings if f.rule_id == "SV-004"]
        assert len(sv004) == 3
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-94" for f in sv004)


class TestRuleSV005QueryInjection:
    def test_detects_interpolated_search_queries_and_filters(self) -> None:
        code = (
            'res = es.search(index="docs", q=f"title:{user_input}")\n'
            'dsl = {"query_string": {"query": f"{raw_term}"}}\n'
            'hits = collection.query(filter=f"tenant == {tenant_id}")\n'
        )
        auditor = SearchVectorDBSecurityAuditor()
        findings = auditor.scan_text(code, "search_api.py")
        sv005 = [f for f in findings if f.rule_id == "SV-005"]
        assert len(sv005) == 3
        assert all(f.severity == "HIGH" and f.cwe == "CWE-943" for f in sv005)


class TestRuleSV006CorsResetAndRepo:
    def test_detects_wildcard_cors_destructive_delete_and_reset(self) -> None:
        cfg = (
            'http.cors.allow-origin: "*"\n'
            "action.destructive_requires_name: false\n"
            "ALLOW_RESET=true\n"
            'path.repo: ["/tmp"]\n'
        )
        auditor = SearchVectorDBSecurityAuditor()
        findings = auditor.scan_text(cfg, "opensearch.yml")
        sv006 = [f for f in findings if f.rule_id == "SV-006"]
        assert len(sv006) == 4
        assert all(f.severity == "HIGH" and f.cwe == "CWE-200" for f in sv006)


class TestRedactionDirectoryAndReporting:
    def test_secret_redaction_in_evidence(self) -> None:
        synth_key = "sk_" + "live_abcdef1234567890"
        line = f"es = Elasticsearch(['http://elastic:mysecretpass@es.prod.internal:9200'], api_key='{synth_key}')"
        masked = redact_secrets(line)
        assert "mysecretpass" not in masked
        assert synth_key not in masked
        assert "[REDACTED]" in masked

        auditor = SearchVectorDBSecurityAuditor()
        findings = auditor.scan_text(line, "connect.py")
        assert len(findings) == 1
        assert "mysecretpass" not in findings[0].evidence
        assert synth_key not in findings[0].evidence

    def test_directory_scan_and_reporting(self, tmp_path: Path) -> None:
        (tmp_path / "elasticsearch.yml").write_text(
            "xpack.security.enabled: false\n"
            "action.destructive_requires_name: false\n",
            encoding="utf-8",
        )
        ignored = tmp_path / "node_modules"
        ignored.mkdir()
        (ignored / "bad.yml").write_text("network.host: 0.0.0.0\n", encoding="utf-8")

        report = run_search_vectordb_audit(tmp_path)
        assert isinstance(report, SearchVectorDBAuditReport)
        assert report.files_scanned == 1
        assert report.risk_score == 40
        assert report.grade == "D"

        parsed = json.loads(report.to_json())
        assert parsed["total_findings"] == 2
        assert parsed["severity_counts"]["CRITICAL"] == 1
        assert parsed["severity_counts"]["HIGH"] == 1

        md = report.to_markdown()
        assert "RT-45 Search Engine & Vector Database Security Audit" in md
        assert "SV-001" in md
        assert "SV-006" in md

    def test_clean_directory_gets_grade_a(self, tmp_path: Path) -> None:
        (tmp_path / "clean.yml").write_text(
            "xpack.security.enabled: true\nnetwork.host: 127.0.0.1\n",
            encoding="utf-8",
        )
        report = run_search_vectordb_audit(tmp_path)
        assert report.risk_score == 0
        assert report.grade == "A"
        assert "No search engine or vector database security vulnerabilities detected." in report.to_markdown()
