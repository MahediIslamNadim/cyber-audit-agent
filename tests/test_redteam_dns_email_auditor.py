"""Unit tests for RT-32 DNS, Email Auth (SPF/DKIM/DMARC) & Subdomain Takeover Auditor."""

import json
from pathlib import Path

from redteam_dns_email_auditor import (
    CnameRecord,
    DomainDnsSnapshot,
    audit_dns_inventory_file,
    audit_domain_snapshot,
)


def test_detects_all_six_dns_email_and_takeover_rules():
    snap = DomainDnsSnapshot(
        domain="example.com",
        txt_records=[
            "v=spf1 include:a.com include:b.com include:c.com include:d.com include:e.com "
            "include:f.com include:g.com include:h.com include:i.com include:j.com include:k.com +all"
        ],
        dmarc_records=["v=DMARC1; p=none; pct=50"],
        dkim_records=["v=DKIM1; k=rsa; t=y; h=sha1; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"],
        caa_records=[],
        cnames=[
            CnameRecord(
                host="docs.example.com",
                target="org-docs.github.io",
                dangling=True,
            )
        ],
        named_conf='zone "example.com" { type master; allow-transfer { any; }; };',
    )
    findings = audit_domain_snapshot(snap)
    rule_ids = {f.rule_id for f in findings}

    assert "DNS-001" in rule_ids
    assert "DNS-002" in rule_ids
    assert "DNS-003" in rule_ids
    assert "DNS-004" in rule_ids
    assert "DNS-005" in rule_ids
    assert "DNS-006" in rule_ids


def test_hardened_domain_produces_zero_findings():
    snap = DomainDnsSnapshot(
        domain="secure.example.com",
        txt_records=["v=spf1 include:_spf.google.com -all"],
        dmarc_records=[
            "v=DMARC1; p=reject; rua=mailto:dmarc@secure.example.com; pct=100; adkim=s; aspf=s"
        ],
        dkim_records=["v=DKIM1; k=rsa; h=sha256; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A"],
        caa_records=['0 issue "letsencrypt.org"'],
        cnames=[
            CnameRecord(
                host="www.secure.example.com",
                target="active.cloudfront.net",
                dangling=False,
            )
        ],
        named_conf='zone "secure.example.com" { allow-transfer { 198.51.100.2; }; };',
    )
    assert audit_domain_snapshot(snap) == []


def test_inventory_file_audit_scoring_and_markdown(tmp_path: Path):
    inv_path = tmp_path / "dns_inventory.json"
    inv_path.write_text(
        json.dumps(
            {
                "domains": [
                    {
                        "domain": "legacy.example.org",
                        "txt_records": [],
                        "dmarc_records": [],
                        "caa_records": [],
                        "cnames": [
                            {
                                "host": "blog.legacy.example.org",
                                "target": "old-blog.herokuapp.com",
                                "dangling": True,
                            }
                        ],
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    report = audit_dns_inventory_file(inv_path)
    assert report.domains_audited == 1
    assert report.errors == []
    counts = report.severity_counts()
    assert counts["CRITICAL"] == 1
    assert counts["HIGH"] == 2
    assert counts["MEDIUM"] == 1
    assert report.posture_score == 43
    assert report.risk_grade == "D"
    assert "DNS-004" in report.to_markdown()
    assert report.to_dict()["domains_audited"] == 1


def test_missing_and_invalid_inventory_files_handle_errors_cleanly(tmp_path: Path):
    missing_report = audit_dns_inventory_file(tmp_path / "missing.json")
    assert missing_report.domains_audited == 0
    assert missing_report.posture_score == 100
    assert len(missing_report.errors) == 1

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not-valid-json", encoding="utf-8")
    bad_report = audit_dns_inventory_file(bad_json)
    assert bad_report.domains_audited == 0
    assert len(bad_report.errors) == 1
