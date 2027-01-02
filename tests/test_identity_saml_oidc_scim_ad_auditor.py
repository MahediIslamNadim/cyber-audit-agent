"""Offline unit tests for Enterprise Identity Federation, SAML, OIDC, SCIM & AD Auditor (RT-112)."""

from __future__ import annotations

import json
from pathlib import Path

from agents.identity_saml_oidc_scim_ad_auditor import (
    IdentitySAMLOIDCSCIMADAuditor,
    audit_identity_saml_oidc_scim_ad,
)


def test_detects_all_twelve_identity_federation_rules_and_redacts_secrets(tmp_path: Path) -> None:
    vuln_cfg = tmp_path / "idp_federation_insecure.yaml"
    synthetic_secret = "ScimBearerTestSecret334455"
    vuln_cfg.write_text(
        "\n".join(
            [
                "saml_want_assertions_signed: false",
                "kerberos_allow_rc4: true",
                "oauth_pkce_required: false",
                f"scim_bearer_token: {synthetic_secret}",
                "ldap_url: ldap://dc01.corp.internal:389",
                "adcs_enrollee_supplies_subject: true",
                "scim_allow_admin_role_sync: true",
                "oidc_verify_audience: false",
                "idp_audit_logging: false",
                "oauth_refresh_token_rotation: false",
                "ad_smart_lockout_enabled: false",
                "ldap_anonymous_bind: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_identity_saml_oidc_scim_ad(tmp_path)
    found_ids = {f.rule_id for f in report.findings}
    expected_ids = {f"IDIAM-{i:03d}" for i in range(1, 13)}

    assert report.files_scanned == 1
    assert found_ids == expected_ids
    assert report.risk_score == 100
    assert report.grade == "F"

    # Verify hardcoded SCIM token is automatically redacted
    secret_finding = next(f for f in report.findings if f.rule_id == "IDIAM-004")
    assert synthetic_secret not in secret_finding.evidence
    assert "[REDACTED]" in secret_finding.evidence
    assert synthetic_secret not in report.to_markdown()
    assert synthetic_secret not in json.dumps(report.to_sarif())


def test_hardened_identity_federation_baseline_scores_grade_a(tmp_path: Path) -> None:
    hardened = tmp_path / "idp_federation_hardened.yaml"
    hardened.write_text(
        "\n".join(
            [
                "saml_want_assertions_signed: true",
                "saml_strict_xml_schema: true",
                "kerberos_allow_rc4: false",
                "ad_unconstrained_delegation: false",
                "oauth_pkce_required: true",
                "oauth_allow_wildcard_redirect: false",
                "scim_bearer_token: ${SCIM_VAULT_TOKEN}",
                "ldap_url: ldaps://dc01.corp.internal:636",
                "ldap_signing_required: true",
                "ldap_channel_binding: true",
                "adcs_enrollee_supplies_subject: false",
                "adcs_http_web_enrollment: false",
                "scim_auth_required: true",
                "scim_allow_admin_role_sync: false",
                "oidc_verify_audience: true",
                "jwt_allow_alg_none: false",
                "idp_audit_logging: true",
                "oauth_refresh_token_rotation: true",
                "ad_smart_lockout_enabled: true",
                "ldap_anonymous_bind: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = IdentitySAMLOIDCSCIMADAuditor().audit_path(tmp_path)
    assert report.files_scanned == 1
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No SAML, OIDC/OAuth, SCIM, or Active Directory security findings detected." in report.to_markdown()


def test_single_json_file_audit_and_export_formats(tmp_path: Path) -> None:
    json_cfg = tmp_path / "oidc_rp.json"
    json_cfg.write_text(
        json.dumps(
            {
                "oauth_implicit_flow_enabled": True,
                "jwt_allow_alg_none": True,
                "saml_debug_dump_assertions": True,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    report = audit_identity_saml_oidc_scim_ad(json_cfg)
    found_ids = {f.rule_id for f in report.findings}
    assert found_ids == {"IDIAM-003", "IDIAM-008", "IDIAM-012"}
    assert report.risk_score == 43
    assert report.grade == "D"

    as_dict = report.to_dict()
    assert as_dict["auditor"] == "identity_saml_oidc_scim_ad_auditor"
    assert as_dict["total_findings"] == 3
    assert as_dict["severity_counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1}

    markdown = report.to_markdown()
    assert "IDIAM-003" in markdown
    assert "IDIAM-008" in markdown
    assert "IDIAM-012" in markdown

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 3
