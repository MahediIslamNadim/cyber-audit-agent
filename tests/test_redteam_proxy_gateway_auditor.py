"""Unit tests for RT-41: Reverse Proxy, Load Balancer & API Gateway Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_proxy_gateway_auditor import ProxyGatewayAuditor, run_proxy_gateway_audit


def test_detects_all_six_proxy_gateway_rules_in_nginx() -> None:
    """Ensure PRX-001 through PRX-006 trigger accurately on vulnerable Nginx config."""
    nginx_conf = """
    server {
        server_tokens on;
        client_max_body_size 0;
        set_real_ip_from 0.0.0.0/0;

        location /static {
            alias /var/www/static/;
            autoindex on;
        }

        location /proxy {
            proxy_ssl_verify off;
            proxy_pass http://$http_host/api;
        }
    }
    """
    auditor = ProxyGatewayAuditor()
    findings = auditor.scan_text(nginx_conf, source_name="nginx.conf")
    rule_ids = {f.rule_id for f in findings}

    assert rule_ids == {"PRX-001", "PRX-002", "PRX-003", "PRX-004", "PRX-005", "PRX-006"}
    alias_finding = next(f for f in findings if f.rule_id == "PRX-001")
    assert alias_finding.severity == "critical"
    assert alias_finding.cwe == "CWE-22"


def test_detects_traefik_caddy_and_haproxy_misconfigs() -> None:
    """Verify multi-proxy coverage for Traefik, Caddy, and HAProxy."""
    multi_cfg = """
    # Traefik
    api.insecure: true
    serversTransport:
      insecureSkipVerify: true
    forwardedHeaders: { insecure: true }
    # HAProxy
    server app1 10.0.0.5:443 ssl verify none
    # Caddy
    trusted_proxies 0.0.0.0/0
    """
    auditor = ProxyGatewayAuditor()
    findings = auditor.scan_text(multi_cfg, source_name="traefik.yml")
    rule_ids = {f.rule_id for f in findings}

    assert {"PRX-002", "PRX-003", "PRX-004"}.issubset(rule_ids)


def test_hardened_nginx_config_produces_zero_findings() -> None:
    """Hardened Nginx config with matched trailing slashes and TLS verify scores Grade A."""
    hardened_nginx = """
    server {
        server_tokens off;
        client_max_body_size 10m;
        merge_slashes on;
        ignore_invalid_headers on;
        set_real_ip_from 10.0.0.10;
        proxy_set_header X-Real-IP $remote_addr;

        location /static/ {
            alias /var/www/static/;
            autoindex off;
        }

        location /api/ {
            proxy_ssl_verify on;
            proxy_pass https://127.0.0.1:8000;
        }
    }
    """
    auditor = ProxyGatewayAuditor()
    findings = auditor.scan_text(hardened_nginx, source_name="hardened.conf")
    assert findings == []


def test_directory_scan_report_serialization_and_size_limit(tmp_path: Path) -> None:
    """Verify directory scanning (including Caddyfile), skipping oversized files, JSON & Markdown."""
    (tmp_path / "Caddyfile").write_text(
        "reverse_proxy https://backend {\n    transport http {\n        tls_insecure_skip_verify\n    }\n}\n",
        encoding="utf-8",
    )
    (tmp_path / "site.conf").write_text(
        "merge_slashes off;\nproxy_pass http://$arg_target;\n",
        encoding="utf-8",
    )
    oversized = tmp_path / "huge.conf"
    oversized.write_text("x" * 2048, encoding="utf-8")

    auditor = ProxyGatewayAuditor(max_file_bytes=1024)
    report = auditor.scan_directory(tmp_path)

    assert report.files_scanned == 2
    assert report.files_skipped == 1
    assert report.severity_counts["critical"] == 1
    assert report.severity_counts["high"] == 1
    assert report.severity_counts["medium"] == 1
    assert report.risk_score == 48
    assert report.grade == "D"

    parsed = json.loads(report.to_json())
    assert parsed["total_findings"] == 3
    assert parsed["grade"] == "D"

    md = report.to_markdown()
    assert "# Reverse Proxy, Load Balancer & API Gateway Security Audit Report" in md
    assert "PRX-004" in md


def test_run_proxy_gateway_audit_single_file(tmp_path: Path) -> None:
    """Convenience entrypoint should support auditing a single file directly."""
    target = tmp_path / "clean.conf"
    target.write_text("server_tokens off;\nclient_max_body_size 5m;\n", encoding="utf-8")

    report = run_proxy_gateway_audit(target)
    assert report.files_scanned == 1
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No reverse proxy or API gateway security misconfigurations detected." in report.to_markdown()
