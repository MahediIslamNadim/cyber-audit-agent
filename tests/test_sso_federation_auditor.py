"""Offline pytest suite for RT-57 SSO, SAML 2.0, OAuth 2.0 / OIDC & Federated Identity Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.sso_federation_auditor import SSOFederationAuditor, run_sso_federation_audit


def test_saml_metadata_and_parser_detects_unsigned_sha1_http_and_xxe(tmp_path: Path) -> None:
    saml_xml = tmp_path / "saml_sp_metadata.xml"
    saml_xml.write_text(
        """
        <EntityDescriptor>
          <SPSSODescriptor WantAssertionsSigned="false">
            <AssertionConsumerService Location="http://portal.example.com/saml/acs" />
            <SignatureMethod Algorithm="http://www.w3.org/2000/09/xmldsig#rsa-sha1" />
          </SPSSODescriptor>
        </EntityDescriptor>
        """,
        encoding="utf-8",
    )
    parser_py = tmp_path / "saml_auth.py"
    parser_py.write_text(
        """
        parser = XMLParser(resolve_entities=True)
        disable_replay_check = True
        """,
        encoding="utf-8",
    )

    report = SSOFederationAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert report.scanned_files == 2
    assert {"SSO-001", "SSO-008", "SSO-009", "SSO-012"}.issubset(rule_ids)
    assert report.grade in {"D", "F"}


def test_keycloak_realm_detects_wildcard_redirect_implicit_ropc_and_rotation(tmp_path: Path) -> None:
    realm = tmp_path / "keycloak-realm.json"
    realm.write_text(
        """
        {
          "realm": "enterprise",
          "verifyEmail": false,
          "revokeRefreshToken": false,
          "clients": [
            {
              "clientId": "web-app",
              "redirectUris": ["https://*.example.com/*"],
              "implicitFlowEnabled": true,
              "directAccessGrantsEnabled": true
            }
          ]
        }
        """,
        encoding="utf-8",
    )

    report = SSOFederationAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert {"SSO-003", "SSO-006", "SSO-010", "SSO-011"}.issubset(rule_ids)
    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)


def test_oauth_oidc_code_detects_jwt_bypass_state_pkce_and_redacts_secret(tmp_path: Path) -> None:
    oauth_py = tmp_path / "oidc_auth.py"
    oauth_py.write_text(
        """
        CLIENT_SECRET = "live_oauth_secret_9988776655"
        verify_state = False
        use_pkce = False
        claims = jwt.decode(id_token, options={"verify_signature": False})
        """,
        encoding="utf-8",
    )

    report = SSOFederationAuditor().audit_directory(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    assert {"SSO-002", "SSO-004", "SSO-005", "SSO-007"}.issubset(rule_ids)
    # Secret must be redacted in evidence
    for f in report.findings:
        assert "live_oauth_secret_9988776655" not in f.evidence
    md = report.to_markdown()
    assert "RT-57 SSO, SAML 2.0, OAuth 2.0 / OIDC & Federated Identity Audit" in md


def test_hardened_sso_configs_produce_clean_grade(tmp_path: Path) -> None:
    (tmp_path / "saml_sp.xml").write_text(
        """
        <SPSSODescriptor WantAssertionsSigned="true">
          <AssertionConsumerService Location="https://portal.example.com/saml/acs" />
          <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256" />
        </SPSSODescriptor>
        """,
        encoding="utf-8",
    )
    (tmp_path / "oauth_client.json").write_text(
        """
        {
          "redirect_uris": ["https://app.example.com/callback"],
          "client_secret": "${OAUTH_CLIENT_SECRET}",
          "use_pkce": true,
          "code_challenge_method": "S256",
          "verify_state": true,
          "revokeRefreshToken": true,
          "verifyEmail": true
        }
        """,
        encoding="utf-8",
    )
    # Localhost dev callback over http should NOT trigger SSO-009
    (tmp_path / "oidc_dev.yaml").write_text(
        "redirect_uri: http://localhost:8000/callback\n",
        encoding="utf-8",
    )

    result = run_sso_federation_audit(tmp_path)
    assert result["scanned_files"] == 3
    assert result["total_findings"] == 0
    assert result["risk_score"] == 0
    assert result["grade"] == "A"
