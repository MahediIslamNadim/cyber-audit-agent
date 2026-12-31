"""Offline unit tests for RT-68 Observability, SIEM & Telemetry Stack Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.observability_telemetry_auditor import (
    ObservabilityTelemetryAuditor,
    audit_observability_stack,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_detects_all_12_observability_rules_and_redacts_secrets(tmp_path: Path) -> None:
    # Construct synthetic test secrets dynamically to avoid static secret scanners
    fake_dd_key = "dd_" + "9f8e7d6c5b4a3210fedcba9876543210"
    fake_splunk_tok = "splk_" + "a1b2c3d4e5f60718293a4b5c6d7e8f90"

    _write(
        tmp_path / "grafana.ini",
        (
            "[security]\n"
            "admin_password = admin\n"
            "secret_key = SW2YcwTIb9zpOOhoPsMm\n"
            "allow_embedding = true\n"
            "disable_sanitize_html = true\n"
            "[plugins]\n"
            "allow_loading_unsigned_plugins = custom-redteam-panel\n"
            "[auth.anonymous]\n"
            "enabled = true\n"
            "org_role = Admin\n"
        ),
    )

    _write(
        tmp_path / "otel-collector-config.yaml",
        (
            "receivers:\n"
            "  otlp:\n"
            "    protocols:\n"
            "      grpc:\n"
            "        endpoint: 0.0.0.0:4317\n"
            "      http:\n"
            "        cors:\n"
            '          allowed_origins: ["*"]\n'
            "exporters:\n"
            "  otlp:\n"
            "    endpoint: collector.internal:4317\n"
            "    tls:\n"
            "      insecure: true\n"
            "      insecure_skip_verify: true\n"
        ),
    )

    _write(
        tmp_path / "prometheus.yml",
        (
            "global:\n"
            "  scrape_interval: 15s\n"
            "  sample_limit: 0\n"
            "remote_write:\n"
            "  - url: http://metrics-ingest.example.com/api/v1/write\n"
            f"    bearer_token: {fake_splunk_tok}\n"
        ),
    )

    _write(
        tmp_path / "prometheus.service",
        (
            "[Service]\n"
            "ExecStart=/usr/bin/prometheus --web.enable-admin-api --storage.tsdb.retention.time=2d\n"
        ),
    )

    _write(
        tmp_path / "logstash.conf",
        (
            "filter {\n"
            '  ruby { code => "system(event.get(\'cmd\'))" }\n'
            "}\n"
        ),
    )

    _write(
        tmp_path / "datadog.yaml",
        (
            f"api_key: {fake_dd_key}\n"
            "scrub_args: false\n"
            "log_level: off\n"
        ),
    )

    _write(
        tmp_path / "sentry.conf.py",
        (
            "import sentry_sdk\n"
            "sentry_sdk.init(\n"
            "    send_default_pii=True,\n"
            "    traces_sample_rate=1.0,\n"
            ")\n"
        ),
    )

    report = audit_observability_stack(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"OBS-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}"
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.scanned_files == 7

    # Ensure synthetic secrets are redacted in evidence
    all_evidence = "\n".join(f.evidence for f in report.findings)
    assert fake_dd_key not in all_evidence
    assert fake_splunk_tok not in all_evidence
    assert "[REDACTED]" in all_evidence


def test_hardened_observability_stack_produces_zero_findings(tmp_path: Path) -> None:
    _write(
        tmp_path / "grafana.ini",
        (
            "[security]\n"
            "admin_password = ${GF_SECURITY_ADMIN_PASSWORD}\n"
            "secret_key = ${GF_SECURITY_SECRET_KEY}\n"
            "allow_embedding = false\n"
            "disable_sanitize_html = false\n"
            "[auth.anonymous]\n"
            "enabled = false\n"
        ),
    )

    _write(
        tmp_path / "otel-collector-config.yaml",
        (
            "receivers:\n"
            "  otlp:\n"
            "    protocols:\n"
            "      grpc:\n"
            "        endpoint: 127.0.0.1:4317\n"
            "      http:\n"
            "        cors:\n"
            '          allowed_origins: ["https://metrics.internal.example"]\n'
            "exporters:\n"
            "  otlp:\n"
            "    endpoint: https://collector.internal.example:4317\n"
            "    tls:\n"
            "      insecure: false\n"
            "      insecure_skip_verify: false\n"
        ),
    )

    _write(
        tmp_path / "prometheus.yml",
        (
            "global:\n"
            "  scrape_interval: 15s\n"
            "  sample_limit: 50000\n"
            "remote_write:\n"
            "  - url: https://metrics.internal.example/api/v1/write\n"
            "    bearer_token: ${PROM_REMOTE_TOKEN}\n"
        ),
    )

    _write(
        tmp_path / "sentry.conf.py",
        (
            "import sentry_sdk\n"
            "sentry_sdk.init(\n"
            "    send_default_pii=False,\n"
            "    traces_sample_rate=0.1,\n"
            ")\n"
        ),
    )

    report = ObservabilityTelemetryAuditor().audit_directory(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"


def test_sarif_and_markdown_export_structure(tmp_path: Path) -> None:
    _write(
        tmp_path / "kibana.yml",
        (
            "xpack.security.enabled: false\n"
            "elasticsearch.ssl.verificationMode: none\n"
            "xpack.security.audit.enabled: false\n"
        ),
    )

    report = audit_observability_stack(tmp_path)
    assert len(report.findings) >= 2

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"]) == 1
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cyber-audit-agent/observability-telemetry-auditor"
    assert len(run["results"]) == len(report.findings)
    assert all(r["level"] in {"error", "warning", "note"} for r in run["results"])

    md = report.to_markdown()
    assert "# Observability, SIEM & Telemetry Stack Security Audit Report" in md
    assert "OBS-001" in md
    assert "OBS-011" in md
    as_dict = report.to_dict()
    assert as_dict["risk_score"] == report.risk_score
    assert as_dict["grade"] == report.grade
