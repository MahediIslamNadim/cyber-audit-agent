"""Offline pytest suite for RT-86 EmailSMTPDMARCAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.email_smtp_dmarc_auditor import EmailSMTPDMARCAuditor


def test_detects_all_12_email_smtp_dmarc_rules_and_redacts_secrets(tmp_path: Path) -> None:
    synthetic_mail_key = "SG_fake_" + "1234567890" + "abcdef"

    postfix_cf = tmp_path / "main.cf"
    postfix_cf.write_text(
        "\n".join(
            [
                "# Comment with mynetworks = 0.0.0.0/0 is ignored",
                "mynetworks = 127.0.0.0/8 0.0.0.0/0",
                "smtpd_tls_security_level = none",
                "disable_vrfy_command = no",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    dns_zone = tmp_path / "example.zone"
    dns_zone.write_text(
        "\n".join(
            [
                'example.com. IN TXT "v=spf1 include:_spf.example.com +all"',
                '_dmarc.example.com. IN TXT "v=DMARC1; p=none; rua=mailto:dmarc@example.com"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    mailer_py = tmp_path / "mailer.py"
    mailer_py.write_text(
        "\n".join(
            [
                f"SENDGRID_API_KEY = '{synthetic_mail_key}'",
                "msg['Subject'] = request.form['subject']",
                "send_mail(to=user.email, raw_password=temp_pass)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    mail_yaml = tmp_path / "mail_config.yaml"
    mail_yaml.write_text(
        "\n".join(
            [
                "smtp_verify_tls: false",
                "dkim_key_bits: 1024",
                "verify_mailgun_signature: false",
                "mta_sts_mode: none",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = EmailSMTPDMARCAuditor()
    report = auditor.audit_path(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"MAIL-{i:03d}" for i in range(1, 13)}
    assert expected_rules == found_rules
    assert report.files_scanned == 4
    assert report.risk_score == 100
    assert report.grade == "F"

    for finding in report.findings:
        assert synthetic_mail_key not in finding.evidence


def test_hardened_email_baseline_has_zero_findings(tmp_path: Path) -> None:
    postfix_cf = tmp_path / "main.cf"
    postfix_cf.write_text(
        "\n".join(
            [
                "mynetworks = 127.0.0.0/8 [::1]/128",
                "smtpd_tls_security_level = encrypt",
                "disable_vrfy_command = yes",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    dns_zone = tmp_path / "hardened.zone"
    dns_zone.write_text(
        "\n".join(
            [
                'example.com. IN TXT "v=spf1 include:_spf.example.com -all"',
                '_dmarc.example.com. IN TXT "v=DMARC1; p=reject; sp=reject; rua=mailto:dmarc@example.com"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    mail_yaml = tmp_path / "mail_hardened.yaml"
    mail_yaml.write_text(
        "\n".join(
            [
                "smtp_verify_tls: true",
                "dkim_key_bits: 2048",
                "verify_mailgun_signature: true",
                "mta_sts_mode: enforce",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = EmailSMTPDMARCAuditor()
    report = auditor.audit_path(tmp_path)

    assert report.files_scanned == 3
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No SMTP, SPF/DKIM/DMARC, or transactional email security issues detected." in report.to_markdown()


def test_single_file_audit_and_export_formats(tmp_path: Path) -> None:
    zone = tmp_path / "records.zone"
    zone.write_text(
        "\n".join(
            [
                'example.org. IN TXT "v=spf1 +all"',
                '_dmarc.example.org. IN TXT "v=DMARC1; p=none"',
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = EmailSMTPDMARCAuditor()
    report = auditor.audit_path(zone)

    assert report.files_scanned == 1
    assert len(report.findings) == 2
    assert {f.rule_id for f in report.findings} == {"MAIL-005", "MAIL-006"}

    data = report.to_dict()
    assert data["rule_pack"] == "RT-86"
    assert data["severity_counts"]["CRITICAL"] == 1
    assert data["severity_counts"]["HIGH"] == 1

    md = report.to_markdown()
    assert "MAIL-005" in md
    assert "MAIL-006" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {"MAIL-005", "MAIL-006"}
