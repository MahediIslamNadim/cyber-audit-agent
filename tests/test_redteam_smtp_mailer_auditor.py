"""Unit tests for RT-48 Email Server, SMTP Relay & Transactional Mailer Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_smtp_mailer_auditor import (
    SmtpMailerAuditReport,
    SmtpMailerSecurityAuditor,
    redact_secrets,
    run_smtp_mailer_audit,
)


class TestRuleEM001OpenRelay:
    def test_detects_open_relay_postfix_and_exim(self) -> None:
        cfg = (
            "mynetworks = 127.0.0.0/8 0.0.0.0/0\n"
            "smtpd_relay_restrictions = permit\n"
            "relay_from_hosts = *\n"
        )
        auditor = SmtpMailerSecurityAuditor()
        findings = auditor.scan_text(cfg, "main.cf")
        em001 = [f for f in findings if f.rule_id == "EM-001"]
        assert len(em001) == 3
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-284" for f in em001)

    def test_allows_restricted_postfix_relay(self) -> None:
        cfg = (
            "mynetworks = 127.0.0.0/8 [::1]/128\n"
            "smtpd_relay_restrictions = permit_mynetworks, permit_sasl_authenticated, reject_unauth_destination\n"
        )
        auditor = SmtpMailerSecurityAuditor()
        findings = auditor.scan_text(cfg, "main.cf")
        assert [f for f in findings if f.rule_id == "EM-001"] == []


class TestRuleEM002WeakTLS:
    def test_detects_disabled_tls_across_postfix_django_and_nodemailer(self) -> None:
        code = (
            "smtpd_tls_security_level = none\n"
            "EMAIL_USE_TLS = False\n"
            "MAIL_ENCRYPTION=null\n"
            "const transport = nodemailer.createTransport({ ignoreTLS: true, tls: { rejectUnauthorized: false } });\n"
        )
        auditor = SmtpMailerSecurityAuditor()
        findings = auditor.scan_text(code, "mailer.js")
        em002 = [f for f in findings if f.rule_id == "EM-002"]
        assert len(em002) == 4
        assert all(f.severity == "HIGH" and f.cwe == "CWE-319" for f in em002)


class TestRuleEM003HeaderInjection:
    def test_detects_crlf_header_injection(self) -> None:
        code = (
            'msg["Subject"] = f"Reset for {user_name}"\n'
            'msg["Reply-To"] = request.form.get("email")\n'
            'mail($to, $subj, $body, "From: " . $_POST["sender"]);\n'
        )
        auditor = SmtpMailerSecurityAuditor()
        findings = auditor.scan_text(code, "send_mail.py")
        em003 = [f for f in findings if f.rule_id == "EM-003"]
        assert len(em003) == 3
        assert all(f.severity == "HIGH" and f.cwe == "CWE-93" for f in em003)


class TestRuleEM004HtmlEmailInjection:
    def test_detects_unescaped_html_email_body(self) -> None:
        code = (
            'part = MIMEText(f"<p>Hello {name}</p>", "html")\n'
            'send_mail(subj, text, sender, [to], html_message=f"<b>{msg}</b>")\n'
        )
        auditor = SmtpMailerSecurityAuditor()
        findings = auditor.scan_text(code, "notify.py")
        em004 = [f for f in findings if f.rule_id == "EM-004"]
        assert len(em004) == 2
        assert all(f.severity == "MEDIUM" and f.cwe == "CWE-79" for f in em004)

    def test_allows_html_escaped_email_body(self) -> None:
        code = (
            "safe_name = html.escape(name)\n"
            'part = MIMEText(f"<p>Hello {safe_name}</p>", "html")\n'
        )
        auditor = SmtpMailerSecurityAuditor()
        findings = auditor.scan_text(code, "safe_notify.py")
        assert [f for f in findings if f.rule_id == "EM-004"] == []


class TestRuleEM005HardcodedSmtpCredentials:
    def test_detects_hardcoded_smtp_url_and_password_with_redaction(self) -> None:
        fake_pass = "Super" + "SecretMailPass99"
        code = (
            f'SMTP_URL = "smtps://mailer:{fake_pass}@smtp.example.com:465"\n'
            f'EMAIL_HOST_PASSWORD = "{fake_pass}"\n'
        )
        auditor = SmtpMailerSecurityAuditor()
        findings = auditor.scan_text(code, "settings.py")
        em005 = [f for f in findings if f.rule_id == "EM-005"]
        assert len(em005) == 2
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-798" for f in em005)
        for f in em005:
            assert fake_pass not in f.evidence
            assert "[REDACTED]" in f.evidence

    def test_allows_env_var_smtp_password(self) -> None:
        code = 'EMAIL_HOST_PASSWORD = "${SMTP_SECRET}"\n'
        auditor = SmtpMailerSecurityAuditor()
        findings = auditor.scan_text(code, "settings.py")
        assert [f for f in findings if f.rule_id == "EM-005"] == []


class TestRuleEM006AbuseAndVrfy:
    def test_detects_disabled_rate_limit_and_vrfy_enabled(self) -> None:
        cfg = (
            "smtpd_client_message_rate_limit = 0\n"
            "disable_vrfy_command = no\n"
            "smtpd_helo_required = no\n"
        )
        auditor = SmtpMailerSecurityAuditor()
        findings = auditor.scan_text(cfg, "main.cf")
        em006 = [f for f in findings if f.rule_id == "EM-006"]
        assert len(em006) == 3
        assert all(f.severity == "MEDIUM" and f.cwe == "CWE-770" for f in em006)


class TestDirectoryAndReporting:
    def test_redact_secrets_masks_smtp_urls(self) -> None:
        masked = redact_secrets("smtp://relay:hunter2pass@mail.internal:587")
        assert "hunter2pass" not in masked
        assert "[REDACTED]" in masked

    def test_directory_scan_and_reporting(self, tmp_path: Path) -> None:
        (tmp_path / "main.cf").write_text(
            "mynetworks = 0.0.0.0/0\n"
            "disable_vrfy_command = no\n",
            encoding="utf-8",
        )
        ignored = tmp_path / ".git"
        ignored.mkdir()
        (ignored / "main.cf").write_text("smtpd_tls_security_level = none\n", encoding="utf-8")

        report = run_smtp_mailer_audit(tmp_path)
        assert isinstance(report, SmtpMailerAuditReport)
        assert report.files_scanned == 1
        assert report.risk_score == 33
        assert report.grade == "C"

        parsed = json.loads(report.to_json())
        assert parsed["total_findings"] == 2
        assert parsed["severity_counts"]["CRITICAL"] == 1
        assert parsed["severity_counts"]["MEDIUM"] == 1

        md = report.to_markdown()
        assert "RT-48 Email Server, SMTP Relay & Transactional Mailer Security Audit" in md
        assert "EM-001" in md
        assert "EM-006" in md

    def test_clean_directory_gets_grade_a(self, tmp_path: Path) -> None:
        (tmp_path / "main.cf").write_text(
            "mynetworks = 127.0.0.0/8\ndisable_vrfy_command = yes\n",
            encoding="utf-8",
        )
        report = run_smtp_mailer_audit(tmp_path)
        assert report.risk_score == 0
        assert report.grade == "A"
        assert "No SMTP relay or transactional mailer security vulnerabilities detected." in report.to_markdown()
