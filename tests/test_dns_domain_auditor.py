"""Offline pytest suite for RT-56 DNS, Resolver, Zone File & Subdomain Takeover Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.dns_domain_auditor import DNSDomainAuditor, run_dns_domain_audit


def test_bind_named_conf_detects_zone_transfer_open_recursion_ddns_dnssec_and_rrl(
    tmp_path: Path,
) -> None:
    named = tmp_path / "named.conf.options"
    named.write_text(
        """
        options {
            directory "/var/cache/bind";
            recursion yes;
            allow-transfer { any; };
            allow-update { any; };
            dnssec-validation no;
            version "BIND 9.18.1";
            rate-limit { responses-per-second 0; };
        };
        """,
        encoding="utf-8",
    )

    report = DNSDomainAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert report.scanned_files == 1
    assert {"DNS-001", "DNS-002", "DNS-004", "DNS-005", "DNS-009", "DNS-011"}.issubset(rule_ids)
    assert report.risk_score >= 80
    assert report.grade == "F"


def test_zone_file_detects_takeover_spf_dmarc_wildcard_and_private_ip_leak(
    tmp_path: Path,
) -> None:
    zone = tmp_path / "example.com.zone"
    zone.write_text(
        """
        $TTL 3600
        @       IN  TXT "v=spf1 include:_spf.google.com +all"
        _dmarc  IN  TXT "v=DMARC1; p=none; rua=mailto:sec@example.com"
        legacy  IN  CNAME old-bucket.s3-website-us-east-1.amazonaws.com.
        *       IN  A 203.0.113.10
        db      IN  A 10.24.0.15
        """,
        encoding="utf-8",
    )

    report = DNSDomainAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert {"DNS-003", "DNS-006", "DNS-007", "DNS-008", "DNS-012"}.issubset(rule_ids)
    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)


def test_coredns_and_unbound_plaintext_forwarding_and_open_acl(tmp_path: Path) -> None:
    (tmp_path / "Corefile").write_text(
        """
        .:53 {
            forward . 8.8.8.8 1.1.1.1
            cache 30
        }
        """,
        encoding="utf-8",
    )
    (tmp_path / "unbound.conf").write_text(
        """
        server:
            access-control: 0.0.0.0/0 allow
            val-permissive-mode: yes
            hide-version: no
        forward-zone:
            name: "."
            forward-tls-upstream: no
        """,
        encoding="utf-8",
    )

    report = DNSDomainAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert {"DNS-002", "DNS-005", "DNS-009", "DNS-010"}.issubset(rule_ids)
    md = report.to_markdown()
    assert "RT-56 DNS, Resolver & Subdomain Takeover Security Audit" in md
    assert "DNS-010" in md


def test_hardened_dns_configs_and_private_zone_produce_clean_grade(tmp_path: Path) -> None:
    (tmp_path / "named.conf").write_text(
        """
        options {
            recursion no;
            allow-transfer { none; };
            allow-update { none; };
            dnssec-validation auto;
            version "none";
            rate-limit { responses-per-second 10; window 5; };
        };
        """,
        encoding="utf-8",
    )
    # Private internal zone should NOT trigger DNS-012 RFC1918 leakage
    (tmp_path / "internal-corp.zone").write_text(
        """
        @       IN  TXT "v=spf1 include:_spf.google.com -all"
        _dmarc  IN  TXT "v=DMARC1; p=reject; pct=100; rua=mailto:sec@example.com"
        app     IN  A 10.10.1.25
        """,
        encoding="utf-8",
    )

    result = run_dns_domain_audit(tmp_path)
    assert result["scanned_files"] == 2
    assert result["total_findings"] == 0
    assert result["risk_score"] == 0
    assert result["grade"] == "A"


def test_tsig_secret_redaction_and_terraform_dns_detection(tmp_path: Path) -> None:
    tf = tmp_path / "route53_dns.tf"
    tf.write_text(
        """
        resource "aws_route53_record" "staging" {
          name    = "*.staging.example.com"
          type    = "CNAME"
          records = ["abandoned-app.azurewebsites.net"]
        }
        """,
        encoding="utf-8",
    )
    bind = tmp_path / "named.conf.local"
    bind.write_text(
        'allow-transfer { any; }; // secret "SuperSecretTSIGKey123456=="\n',
        encoding="utf-8",
    )

    report = DNSDomainAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}
    assert {"DNS-001", "DNS-003", "DNS-008"}.issubset(rule_ids)
    # Ensure TSIG secret is redacted in evidence
    for f in report.findings:
        assert "SuperSecretTSIGKey123456==" not in f.evidence
