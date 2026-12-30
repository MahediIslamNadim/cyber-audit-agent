"""Unit tests for RT-46 Observability, Metrics, Debug Console & Admin Panel Exposure Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_observability_admin_auditor import (
    ObservabilityAdminAuditReport,
    ObservabilityAdminSecurityAuditor,
    redact_secrets,
    run_observability_admin_audit,
)


class TestRuleOA001DebugConsole:
    def test_detects_debug_mode_and_werkzeug_pin_bypass(self) -> None:
        code = (
            "DEBUG = True\n"
            "app.run(host='0.0.0.0', debug=True)\n"
            "WERKZEUG_DEBUG_PIN=off\n"
            "APP_DEBUG=true\n"
        )
        auditor = ObservabilityAdminSecurityAuditor()
        findings = auditor.scan_text(code, "settings.py")
        oa001 = [f for f in findings if f.rule_id == "OA-001"]
        assert len(oa001) == 4
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-489" for f in oa001)

    def test_allows_production_debug_false(self) -> None:
        code = (
            "DEBUG = False\n"
            "app.run(host='127.0.0.1', debug=False)\n"
            "APP_DEBUG=false\n"
        )
        auditor = ObservabilityAdminSecurityAuditor()
        findings = auditor.scan_text(code, "settings.py")
        assert [f for f in findings if f.rule_id == "OA-001"] == []


class TestRuleOA002Grafana:
    def test_detects_grafana_anonymous_and_default_admin(self) -> None:
        cfg = (
            "GF_AUTH_ANONYMOUS_ENABLED=true\n"
            "GF_AUTH_ANONYMOUS_ORG_ROLE=Admin\n"
            "GF_USERS_ALLOW_SIGN_UP=true\n"
            "GF_SECURITY_ADMIN_PASSWORD=admin\n"
        )
        auditor = ObservabilityAdminSecurityAuditor()
        findings = auditor.scan_text(cfg, "docker-compose.yml")
        oa002 = [f for f in findings if f.rule_id == "OA-002"]
        assert len(oa002) == 4
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-306" for f in oa002)

    def test_allows_hardened_grafana_config(self) -> None:
        cfg = (
            "GF_AUTH_ANONYMOUS_ENABLED=false\n"
            "GF_USERS_ALLOW_SIGN_UP=false\n"
            "GF_SECURITY_ADMIN_PASSWORD=${GRAFANA_ADMIN_SECRET}\n"
        )
        auditor = ObservabilityAdminSecurityAuditor()
        findings = auditor.scan_text(cfg, "docker-compose.yml")
        assert [f for f in findings if f.rule_id == "OA-002"] == []


class TestRuleOA003Prometheus:
    def test_detects_prometheus_admin_and_lifecycle_flags(self) -> None:
        unit = (
            "ExecStart=/usr/bin/prometheus --web.enable-admin-api --web.enable-lifecycle\n"
            "ExecStart=/usr/bin/prometheus --web.listen-address=0.0.0.0:9090\n"
        )
        auditor = ObservabilityAdminSecurityAuditor()
        findings = auditor.scan_text(unit, "prometheus.service")
        oa003 = [f for f in findings if f.rule_id == "OA-003"]
        assert len(oa003) == 2
        assert all(f.severity == "HIGH" and f.cwe == "CWE-284" for f in oa003)


class TestRuleOA004SpringActuator:
    def test_detects_actuator_wildcard_and_heapdump(self) -> None:
        props = (
            "management.endpoints.web.exposure.include=*\n"
            "management.endpoints.web.exposure.include=health,env,heapdump\n"
            "management.endpoint.shutdown.enabled=true\n"
        )
        auditor = ObservabilityAdminSecurityAuditor()
        findings = auditor.scan_text(props, "application.properties")
        oa004 = [f for f in findings if f.rule_id == "OA-004"]
        assert len(oa004) == 3
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-200" for f in oa004)

    def test_allows_health_info_only_actuator(self) -> None:
        props = (
            "management.endpoints.web.exposure.include=health,info\n"
            "management.endpoint.shutdown.enabled=false\n"
        )
        auditor = ObservabilityAdminSecurityAuditor()
        findings = auditor.scan_text(props, "application.properties")
        assert [f for f in findings if f.rule_id == "OA-004"] == []


class TestRuleOA005AdminProfiler:
    def test_detects_flower_pprof_and_public_admin_ports(self) -> None:
        code = (
            "celery -A app flower --unauthenticated_api\n"
            'http.ListenAndServe("0.0.0.0:6060", nil)\n'
            '  - "0.0.0.0:5601:5601"\n'
            "PGADMIN_CONFIG_SERVER_MODE=False\n"
        )
        auditor = ObservabilityAdminSecurityAuditor()
        findings = auditor.scan_text(code, "ops.sh")
        oa005 = [f for f in findings if f.rule_id == "OA-005"]
        assert len(oa005) == 4
        assert all(f.severity == "HIGH" and f.cwe == "CWE-306" for f in oa005)


class TestRuleOA006VerboseErrors:
    def test_detects_php_display_errors_sourcemaps_and_phpinfo(self) -> None:
        cfg = (
            "display_errors = On\n"
            "expose_php = On\n"
            "module.exports = { productionSourceMap: true }\n"
            "<?php phpinfo(); ?>\n"
        )
        auditor = ObservabilityAdminSecurityAuditor()
        findings = auditor.scan_text(cfg, "php.ini")
        oa006 = [f for f in findings if f.rule_id == "OA-006"]
        assert len(oa006) == 4
        assert all(f.severity == "MEDIUM" and f.cwe == "CWE-200" for f in oa006)


class TestRedactionDirectoryAndReporting:
    def test_secret_redaction_in_evidence(self) -> None:
        synth_key = "sk_" + "live_1122334455667788"
        line = f"celery -A app flower --unauthenticated_api --broker=https://admin:topsecret@mq.internal/ --api_key={synth_key}"
        masked = redact_secrets(line)
        assert "topsecret" not in masked
        assert synth_key not in masked
        assert "[REDACTED]" in masked

        auditor = ObservabilityAdminSecurityAuditor()
        findings = auditor.scan_text(line, "start.sh")
        assert len(findings) == 1
        assert "topsecret" not in findings[0].evidence
        assert synth_key not in findings[0].evidence

    def test_directory_scan_and_reporting(self, tmp_path: Path) -> None:
        (tmp_path / "application.properties").write_text(
            "management.endpoints.web.exposure.include=*\n",
            encoding="utf-8",
        )
        (tmp_path / "php.ini").write_text("display_errors = On\n", encoding="utf-8")
        ignored = tmp_path / ".venv"
        ignored.mkdir()
        (ignored / "settings.py").write_text("DEBUG = True\n", encoding="utf-8")

        report = run_observability_admin_audit(tmp_path)
        assert isinstance(report, ObservabilityAdminAuditReport)
        assert report.files_scanned == 2
        assert report.risk_score == 33
        assert report.grade == "C"

        parsed = json.loads(report.to_json())
        assert parsed["total_findings"] == 2
        assert parsed["severity_counts"]["CRITICAL"] == 1
        assert parsed["severity_counts"]["MEDIUM"] == 1

        md = report.to_markdown()
        assert "RT-46 Observability, Metrics, Debug Console & Admin Panel Exposure Audit" in md
        assert "OA-004" in md
        assert "OA-006" in md

    def test_clean_directory_gets_grade_a(self, tmp_path: Path) -> None:
        (tmp_path / "settings.py").write_text("DEBUG = False\n", encoding="utf-8")
        report = run_observability_admin_audit(tmp_path)
        assert report.risk_score == 0
        assert report.grade == "A"
        assert "No observability, debug console, or admin panel exposure vulnerabilities detected." in report.to_markdown()
