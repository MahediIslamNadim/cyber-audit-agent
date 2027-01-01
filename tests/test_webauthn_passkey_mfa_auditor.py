"""Offline pytest suite for RT-92 WebAuthnPasskeyMfaAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.webauthn_passkey_mfa_auditor import WebAuthnPasskeyMfaAuditor


def test_detects_all_twelve_mfa_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (MFA-001..MFA-012) trigger accurately with secret redaction."""
    synthetic_totp = "JBSWY3DP" + "EHPK3PXP99"
    synthetic_bypass = "BYPASS-" + "99441122"
    synthetic_challenge = "STATIC_" + "CHALLENGE_ABC"

    # MFA-001, MFA-002, MFA-003, MFA-004
    (tmp_path / "webauthn_config.py").write_text(
        'user_verification = "discouraged"\n'
        'expected_origin = "*"\n'
        "verify_sign_count = False\n"
        f'webauthn_challenge = "{synthetic_challenge}"\n',
        encoding="utf-8",
    )

    # MFA-005, MFA-006, MFA-007, MFA-008
    (tmp_path / "otp_verify.py").write_text(
        "if otp_code == expected_otp:\n"
        "    pass\n"
        f'TOTP_SECRET = "{synthetic_totp}"\n'
        f'MFA_BYPASS_CODE = "{synthetic_bypass}"\n'
        "mfa_rate_limit = False\n"
        "allow_sms_mfa_fallback = True\n"
        'totp_algorithm = "sha1"\n',
        encoding="utf-8",
    )

    # MFA-009, MFA-010, MFA-011, MFA-012
    (tmp_path / "auth_policy.yaml").write_text(
        "require_mfa: false\n"
        "hash_recovery_codes: false\n"
        "mfa_cookie_secure: false\n"
        "mfa_audit_log: false\n",
        encoding="utf-8",
    )

    auditor = WebAuthnPasskeyMfaAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"MFA-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 3

    # Verify secrets are redacted in evidence
    for finding in report.findings:
        assert synthetic_totp not in finding.evidence
        assert synthetic_bypass not in finding.evidence
        assert synthetic_challenge not in finding.evidence
        if finding.rule_id == "MFA-006":
            assert "[REDACTED]" in finding.evidence


def test_hardened_webauthn_mfa_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened WebAuthn/Passkey & MFA config passes with zero findings."""
    (tmp_path / "webauthn_config.py").write_text(
        "import os\n"
        "import secrets\n"
        'user_verification = "required"\n'
        'expected_origin = "https://app.example.com"\n'
        "verify_sign_count = True\n"
        "webauthn_challenge = secrets.token_urlsafe(32)\n"
        'TOTP_SECRET = os.getenv("TOTP_SECRET")\n',
        encoding="utf-8",
    )
    (tmp_path / "auth_policy.yaml").write_text(
        "require_mfa: true\n"
        "hash_recovery_codes: true\n"
        "mfa_cookie_secure: true\n"
        "mfa_audit_log: true\n"
        "mfa_rate_limit: true\n"
        "totp_algorithm: sha256\n",
        encoding="utf-8",
    )

    auditor = WebAuthnPasskeyMfaAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No WebAuthn, Passkey, or MFA security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "recovery.yaml"
    target_file.write_text(
        "mfa_cookie_httponly: false\n"
        "log_passkey_enrollment: false\n",
        encoding="utf-8",
    )

    auditor = WebAuthnPasskeyMfaAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"MFA-011", "MFA-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "MFA-011" in md
    assert "MFA-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/WebAuthnPasskeyMfaAuditor"
