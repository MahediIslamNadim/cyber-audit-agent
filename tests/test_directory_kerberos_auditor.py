"""Offline unit tests for RT-70 LDAP, Active Directory & Kerberos Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.directory_kerberos_auditor import (
    DirectoryKerberosAuditor,
    audit_directory_services,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_detects_all_12_directory_kerberos_rules_and_redacts_secrets(tmp_path: Path) -> None:
    fake_bind_pw = "DirSvc_" + "9876543210XyZ!"

    _write(
        tmp_path / "ldap_client.py",
        (
            "import ldap3\n"
            "def find_user(conn, username):\n"
            '    query = f"(sAMAccountName={username})"\n'
            '    conn.search("dc=corp,dc=local", query)\n'
        ),
    )

    _write(
        tmp_path / "slapd.conf",
        (
            "allow bind_anon_dn\n"
            f"rootpw {fake_bind_pw}\n"
            "loglevel 0\n"
            "access to attrs=userPassword\n"
            "    by * write\n"
        ),
    )

    _write(
        tmp_path / "ldap.conf",
        (
            "URI ldap://dc01.corp.example.com\n"
            "TLS_REQCERT never\n"
        ),
    )

    _write(
        tmp_path / "krb5.conf",
        (
            "[libdefaults]\n"
            "  default_realm = CORP.EXAMPLE.COM\n"
            "  permitted_enctypes = aes256-cts-hmac-sha1-96 rc4-hmac\n"
            "  ticket_lifetime = 7d\n"
            "  renew_lifetime = 30d\n"
        ),
    )

    _write(
        tmp_path / "smb.conf",
        (
            "[global]\n"
            "  restrict anonymous = 0\n"
            "  server min protocol = NT1\n"
            "  server signing = disabled\n"
        ),
    )

    _write(
        tmp_path / "ad_policy.yaml",
        (
            "domain:\n"
            "  TrustedForDelegation: true\n"
            "  does_not_require_preauth: true\n"
            "  min_pwd_length: 8\n"
            "  lockoutThreshold: 0\n"
        ),
    )

    report = audit_directory_services(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"AD-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}"
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.scanned_files == 6

    all_evidence = "\n".join(f.evidence for f in report.findings)
    assert fake_bind_pw not in all_evidence
    assert "[REDACTED]" in all_evidence


def test_hardened_directory_config_produces_zero_findings(tmp_path: Path) -> None:
    _write(
        tmp_path / "slapd.conf",
        (
            "disallow bind_anon\n"
            "rootpw {ARGON2}$argon2id$v=19$m=65536,t=3,p=1$examplehash\n"
            "loglevel stats\n"
            "access to attrs=userPassword\n"
            "    by self write\n"
            "    by anonymous auth\n"
            "    by * none\n"
        ),
    )

    _write(
        tmp_path / "ldap.conf",
        (
            "URI ldaps://dc01.corp.example.com\n"
            "TLS_REQCERT demand\n"
        ),
    )

    _write(
        tmp_path / "krb5.conf",
        (
            "[libdefaults]\n"
            "  default_realm = CORP.EXAMPLE.COM\n"
            "  permitted_enctypes = aes256-cts-hmac-sha1-96 aes256-cts-hmac-sha384-192\n"
            "  ticket_lifetime = 8h\n"
            "  renew_lifetime = 7d\n"
        ),
    )

    _write(
        tmp_path / "smb.conf",
        (
            "[global]\n"
            "  restrict anonymous = 2\n"
            "  server min protocol = SMB3\n"
            "  server signing = mandatory\n"
            "  log level = 2\n"
        ),
    )

    _write(
        tmp_path / "ad_policy.yaml",
        (
            "domain:\n"
            "  TrustedForDelegation: false\n"
            "  does_not_require_preauth: false\n"
            "  min_pwd_length: 14\n"
            "  lockoutThreshold: 5\n"
        ),
    )

    report = DirectoryKerberosAuditor().audit_directory(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"


def test_sarif_and_markdown_export_structure(tmp_path: Path) -> None:
    _write(
        tmp_path / "krb5.conf",
        (
            "[libdefaults]\n"
            "  permitted_enctypes = des-cbc-md5 rc4-hmac\n"
        ),
    )

    report = audit_directory_services(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "AD-005"

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cyber-audit-agent/directory-kerberos-auditor"
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "AD-005"

    md = report.to_markdown()
    assert "# LDAP, Active Directory & Kerberos Security Audit Report" in md
    assert "AD-005" in md
    as_dict = report.to_dict()
    assert as_dict["risk_score"] == 25
    assert as_dict["grade"] == "C"
