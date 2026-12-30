"""Unit tests for RT-35: OAuth2, OIDC, SAML & SSO Flow Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_oauth_sso_auditor import OAuthSSOAuditor, run_oauth_sso_audit


def test_detects_all_six_sso_rules_and_redacts_secrets() -> None:
    """Ensure SSO-001 through SSO-006 trigger accurately and secrets are redacted."""
    sample = """
    # Vulnerable OAuth2 / OIDC / SAML configuration
    OAUTH_CONFIG = {
        "redirect_uri": "https://*.example.com/callback",
        "verify_state": False,
        "response_type": "token",
        "wantAssertionsSigned": False,
        "verify_aud": False,
    }
    url = "https://api.example.com/profile?access_token=eyJhbGciOiJSUzI1NiJ9SuperSecretToken123"
    """
    auditor = OAuthSSOAuditor()
    findings = auditor.scan_text(sample, source_name="auth_config.py")
    rule_ids = {f.rule_id for f in findings}

    assert rule_ids == {"SSO-001", "SSO-002", "SSO-003", "SSO-004", "SSO-005", "SSO-006"}
    token_finding = next(f for f in findings if f.rule_id == "SSO-006")
    assert "SuperSecretToken123" not in token_finding.snippet
    assert "[REDACTED]" in token_finding.snippet


def test_detects_saml_xml_and_js_localstorage_and_pkce_plain() -> None:
    """Check SAML XML metadata, JS localStorage token storage, and plain PKCE."""
    xml_and_js = """
    <md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="false">
    </md:SPSSODescriptor>
    localStorage.setItem("access_token", resp.access_token);
    const code_challenge_method = "plain";
    const redirect_uri = req.query.redirect_uri;
    """
    auditor = OAuthSSOAuditor()
    findings = auditor.scan_text(xml_and_js, source_name="sso_client.ts")
    rule_ids = {f.rule_id for f in findings}

    assert {"SSO-001", "SSO-003", "SSO-004", "SSO-006"}.issubset(rule_ids)


def test_secure_oauth_oidc_saml_config_produces_zero_findings() -> None:
    """Hardened OAuth2 + PKCE S256 + OIDC + SAML config should score Grade A."""
    secure_code = """
    # Hardened SSO settings
    OAUTH_CONFIG = {
        "redirect_uri": "https://app.example.com/oauth/callback",
        "dev_redirect_uri": "http://localhost:8000/callback",
        "verify_state": True,
        "response_type": "code",
        "use_pkce": True,
        "code_challenge_method": "S256",
        "wantAssertionsSigned": True,
        "verify_aud": True,
        "verify_iss": True,
        "verify_nonce": True,
    }
    headers = {"Authorization": f"Bearer {token}"}
    """
    auditor = OAuthSSOAuditor()
    findings = auditor.scan_text(secure_code, source_name="secure_sso.py")
    assert findings == []


def test_directory_scan_report_serialization_and_size_limit(tmp_path: Path) -> None:
    """Verify directory scanning, skipping oversized files, JSON & Markdown output."""
    (tmp_path / "oauth.yaml").write_text(
        'redirect_uri: "http://insecure.example.com/cb"\nskip_nonce_check: true\n',
        encoding="utf-8",
    )
    (tmp_path / "saml.json").write_text(
        '{"want_assertions_signed": false}\n',
        encoding="utf-8",
    )
    # Ignored directory
    ignored_dir = tmp_path / "node_modules"
    ignored_dir.mkdir()
    (ignored_dir / "bad.js").write_text('localStorage.setItem("access_token", x);\n', encoding="utf-8")

    # Oversized file skipped
    big_file = tmp_path / "oversized.json"
    big_file.write_text("x" * 2048, encoding="utf-8")

    auditor = OAuthSSOAuditor(max_file_bytes=1024)
    report = auditor.scan_directory(tmp_path)

    assert report.files_scanned == 2
    assert report.files_skipped == 1
    assert report.severity_counts["critical"] == 1
    assert report.severity_counts["high"] == 2
    assert report.risk_score == 55
    assert report.grade == "D"

    parsed = json.loads(report.to_json())
    assert parsed["total_findings"] == 3
    assert parsed["grade"] == "D"

    md = report.to_markdown()
    assert "# OAuth2 / OIDC / SAML SSO Security Audit Report" in md
    assert "SSO-004" in md


def test_run_oauth_sso_audit_single_file(tmp_path: Path) -> None:
    """Convenience entrypoint should support auditing a single file directly."""
    target_file = tmp_path / "clean.py"
    target_file.write_text('redirect_uri = "https://auth.example.com/cb"\n', encoding="utf-8")

    report = run_oauth_sso_audit(target_file)
    assert report.files_scanned == 1
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No OAuth2, OIDC, or SAML SSO misconfigurations detected." in report.to_markdown()
