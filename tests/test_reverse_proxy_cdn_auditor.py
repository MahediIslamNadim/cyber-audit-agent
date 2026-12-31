"""Offline pytest suite for RT-61 Reverse Proxy, CDN, WAF & Edge Ingress Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.reverse_proxy_cdn_auditor import (
    EDGE_RULES,
    ReverseProxyCDNAuditor,
    audit_reverse_proxy_cdn,
    redact_evidence,
)


def test_insecure_nginx_triggers_critical_and_high_rules(tmp_path: Path) -> None:
    nginx_conf = tmp_path / "nginx.conf"
    nginx_conf.write_text(
        """
server {
    listen 443 ssl;
    server_tokens on;
    ignore_invalid_headers off;
    set_real_ip_from 0.0.0.0/0;
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
    client_max_body_size 0;

    location /static {
        alias /var/www/static/;
        autoindex on;
    }

    location /proxy {
        proxy_pass http://$http_host;
        proxy_ssl_verify off;
        proxy_ignore_headers Set-Cookie Cache-Control;
        add_header Access-Control-Allow-Origin "$http_origin";
        add_header Access-Control-Allow-Credentials "true";
        add_header Strict-Transport-Security "max-age=0";
    }

    location /nginx_status {
        stub_status on;
    }
}
""",
        encoding="utf-8",
    )

    report = audit_reverse_proxy_cdn(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {
        "EDGE-001",
        "EDGE-002",
        "EDGE-003",
        "EDGE-004",
        "EDGE-005",
        "EDGE-006",
        "EDGE-007",
        "EDGE-008",
        "EDGE-009",
        "EDGE-010",
        "EDGE-011",
    }
    assert expected.issubset(rule_ids)
    assert report.scanned_files == 1
    assert report.risk_score == 100
    assert report.grade == "F"

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
    md = report.to_markdown()
    assert "EDGE-001" in md
    assert "Risk Score" in md


def test_haproxy_traefik_and_waf_rules(tmp_path: Path) -> None:
    haproxy = tmp_path / "haproxy.cfg"
    haproxy.write_text(
        """
defaults
    option accept-invalid-http-request
    ssl-server-verify none

listen stats
    bind *:8404
    stats enable
""",
        encoding="utf-8",
    )

    traefik = tmp_path / "traefik.yml"
    traefik.write_text(
        """
api:
  insecure: true
entryPoints:
  web:
    forwardedHeaders:
      insecure: true
serversTransport:
  insecureSkipVerify: true
""",
        encoding="utf-8",
    )

    modsec = tmp_path / "modsecurity.conf"
    modsec.write_text("SecRuleEngine DetectionOnly\n", encoding="utf-8")

    report = audit_reverse_proxy_cdn(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert "EDGE-001" in rule_ids
    assert "EDGE-004" in rule_ids
    assert "EDGE-006" in rule_ids
    assert "EDGE-008" in rule_ids
    assert "EDGE-012" in rule_ids
    assert report.scanned_files == 3


def test_hardened_config_scores_grade_a(tmp_path: Path) -> None:
    nginx_conf = tmp_path / "nginx.conf"
    nginx_conf.write_text(
        """
# Hardened production Nginx config
server {
    listen 443 ssl http2;
    server_tokens off;
    ignore_invalid_headers on;
    merge_slashes on;
    set_real_ip_from 10.0.0.0/8;
    ssl_protocols TLSv1.2 TLSv1.3;
    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256;
    client_max_body_size 10m;
    client_body_timeout 15s;

    add_header Strict-Transport-Security "max-age=63072000; includeSubDomains" always;
    add_header X-Frame-Options "DENY" always;

    location /static/ {
        alias /var/www/static/;
        autoindex off;
    }

    location /api/ {
        proxy_pass https://backend_pool;
        proxy_ssl_verify on;
    }

    location /nginx_status {
        stub_status on;
        allow 127.0.0.1;
        deny all;
    }
}
""",
        encoding="utf-8",
    )
    modsec = tmp_path / "modsecurity.conf"
    modsec.write_text("SecRuleEngine On\n", encoding="utf-8")

    report = audit_reverse_proxy_cdn(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No reverse proxy, CDN, or WAF security issues detected." in report.to_markdown()


def test_redaction_and_rule_catalog_integrity() -> None:
    assert len(EDGE_RULES) == 12
    redacted_auth = redact_evidence("stats auth admin:SuperSecretPass123")
    assert "SuperSecretPass123" not in redacted_auth
    assert "***REDACTED***" in redacted_auth

    redacted_url = redact_evidence("proxy_pass https://svc:MyTopSecret99@internal.local;")
    assert "MyTopSecret99" not in redacted_url
    assert "***REDACTED***" in redacted_url

    auditor = ReverseProxyCDNAuditor()
    findings = auditor.audit_content("ProxyRequests On\n", "httpd.conf")
    assert len(findings) == 1
    assert findings[0].rule_id == "EDGE-003"
