"""Offline pytest suite for RT-66 CMS, Headless CMS & Low-Code Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.cms_lowcode_security_auditor import (
    CMS_RULES,
    CMSLowCodeSecurityAuditor,
    audit_cms_lowcode,
    redact_evidence,
)


def test_insecure_wordpress_and_n8n_triggers_all_rules(tmp_path: Path) -> None:
    (tmp_path / "wp-config.php").write_text(
        """<?php
define('WP_DEBUG', true);
define('DISALLOW_FILE_EDIT', false);
define('AUTH_KEY', 'put your unique phrase here');
define('ALLOW_UNFILTERED_UPLOADS', true);
define('FORCE_SSL_ADMIN', false);
define('AUTOMATIC_UPDATER_DISABLED', true);
""",
        encoding="utf-8",
    )

    (tmp_path / "custom_plugin.php").write_text(
        """<?php
$wpdb->query("SELECT * FROM wp_users WHERE id = " . $_GET['id']);
""",
        encoding="utf-8",
    )

    (tmp_path / "n8n.env").write_text(
        """
N8N_BASIC_AUTH_ACTIVE=false
N8N_BLOCK_ENV_ACCESS_IN_NODE=false
N8N_ENCRYPTION_KEY=changeme
N8N_SECURE_COOKIE=false
N8N_DISABLE_SSRF_PROTECTION=true
ENABLE_XMLRPC=true
EXPOSE_STACK_TRACE=true
CSRF_PROTECTION=false
""",
        encoding="utf-8",
    )

    report = audit_cms_lowcode(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"CMS-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids)
    assert report.scanned_files == 3
    assert report.risk_score == 100
    assert report.grade == "F"

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
    assert "CMS-001" in report.to_markdown()


def test_hardened_cms_scores_grade_a(tmp_path: Path) -> None:
    (tmp_path / "wp-config.php").write_text(
        """<?php
define('WP_DEBUG', false);
define('WP_DEBUG_DISPLAY', false);
define('DISALLOW_FILE_EDIT', true);
define('DISALLOW_FILE_MODS', true);
define('FORCE_SSL_ADMIN', true);
define('WP_AUTO_UPDATE_CORE', 'minor');
""",
        encoding="utf-8",
    )

    (tmp_path / "n8n.env").write_text(
        """
N8N_BASIC_AUTH_ACTIVE=true
N8N_BLOCK_ENV_ACCESS_IN_NODE=true
N8N_SECURE_COOKIE=true
CSRF_PROTECTION=true
""",
        encoding="utf-8",
    )

    report = audit_cms_lowcode(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No CMS or low-code platform security issues detected." in report.to_markdown()


def test_redaction_and_rule_catalog_integrity() -> None:
    assert len(CMS_RULES) == 12
    redacted = redact_evidence('ADMIN_JWT_SECRET="SuperSecretJwt99"')
    assert "SuperSecretJwt99" not in redacted
    assert "***REDACTED***" in redacted

    auditor = CMSLowCodeSecurityAuditor()
    findings = auditor.audit_content("Options +Indexes\n", ".htaccess")
    assert len(findings) == 1
    assert findings[0].rule_id == "CMS-010"
