"""Offline pytest suite for RT-83 FeatureFlagsRemoteConfigAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.feature_flags_remote_config_auditor import FeatureFlagsRemoteConfigAuditor


def test_detects_all_12_feature_flag_rules_and_redacts_sdk_keys(tmp_path: Path) -> None:
    synthetic_sdk_key = "sdk-" + "1234567890abcdef" + "fedcba"

    py_file = tmp_path / "flags_service.py"
    py_file.write_text(
        "\n".join(
            [
                "# Comment mentioning bypass_auth: true should be ignored",
                f"LAUNCHDARKLY_SDK_KEY = '{synthetic_sdk_key}'",
                "is_admin = ld_client.variation('admin_override_flag', user, True)",
                "unleash_url = 'http://flags.internal.example.com/api'",
                "ld_context = {'user_id': uid, 'ssn': user.ssn, 'credit_card': user.cc}",
                "result = eval(remote_config.get_string_value('pricing_expr'))",
                "resp = requests.get(remote_config.get_string_value('webhook_url'))",
                "bootstrap = ld_client.all_flags_state(ctx, client_side_only=False)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    js_file = tmp_path / "client_flags.ts"
    js_file.write_text(
        "\n".join(
            [
                "// Comment with localStorage.getItem('ff_admin') is ignored",
                "const override = localStorage.getItem('ff_admin_panel');",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    cfg_file = tmp_path / "remote_config.yaml"
    cfg_file.write_text(
        "\n".join(
            [
                "bypass_auth: true",
                "verify_config_signature: false",
                "audit_flag_changes: false",
                "flag_admin_auth: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = FeatureFlagsRemoteConfigAuditor()
    report = auditor.audit_path(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"FF-{i:03d}" for i in range(1, 13)}
    assert expected_rules == found_rules
    assert report.files_scanned == 3
    assert report.risk_score == 100
    assert report.grade == "F"

    for finding in report.findings:
        assert synthetic_sdk_key not in finding.evidence


def test_hardened_feature_flag_baseline_has_zero_findings(tmp_path: Path) -> None:
    safe_py = tmp_path / "safe_flags.py"
    safe_py.write_text(
        "\n".join(
            [
                "import os",
                "sdk_key = os.environ['LAUNCHDARKLY_SDK_KEY']",
                "unleash_url = 'https://flags.example.com/api'",
                "is_beta = ld_client.variation('new_dashboard_ui', ctx, False)",
                "ld_context = {'key': hashed_user_id, 'plan': 'enterprise'}",
                "bootstrap = ld_client.all_flags_state(ctx, client_side_only=True)",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    safe_yaml = tmp_path / "safe_flags.yaml"
    safe_yaml.write_text(
        "\n".join(
            [
                "bypass_auth: false",
                "verify_config_signature: true",
                "audit_flag_changes: true",
                "flag_admin_auth: true",
                "allow_client_override: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = FeatureFlagsRemoteConfigAuditor()
    report = auditor.audit_path(tmp_path)

    assert report.files_scanned == 2
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No feature-flag or remote-config security issues detected." in report.to_markdown()


def test_single_file_audit_and_export_formats(tmp_path: Path) -> None:
    cfg = tmp_path / "flags.yaml"
    cfg.write_text(
        "\n".join(
            [
                "disable_mfa: true",
                "webhook_verify_hmac: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    auditor = FeatureFlagsRemoteConfigAuditor()
    report = auditor.audit_path(cfg)

    assert report.files_scanned == 1
    assert len(report.findings) == 2
    assert {f.rule_id for f in report.findings} == {"FF-003", "FF-011"}

    data = report.to_dict()
    assert data["rule_pack"] == "RT-83"
    assert data["severity_counts"]["CRITICAL"] == 1
    assert data["severity_counts"]["MEDIUM"] == 1

    md = report.to_markdown()
    assert "FF-003" in md
    assert "FF-011" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert {r["ruleId"] for r in sarif["runs"][0]["results"]} == {"FF-003", "FF-011"}
