"""Unit tests for RT-54 LDAP, Active Directory, Kerberos & SMB Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_ldap_ad_auditor import (
    LdapAdAuditor,
    run_ldap_ad_audit,
)


def _fake_bind_pw() -> str:
    return "ldap_" + "bind_" + "secret99"


def test_detects_hardcoded_ldap_bind_password_and_redacts() -> None:
    auditor = LdapAdAuditor()
    pw = _fake_bind_pw()
    cfg = f"bindpw {pw}\n"
    py = f'conn.simple_bind_s("cn=admin,dc=corp,dc=local", "{pw}")\n'
    f1 = auditor.scan_text(cfg, "ldap.conf")
    f2 = auditor.scan_text(py, "auth.py")

    assert [f.rule_id for f in f1] == ["LDAP-001"]
    assert pw not in f1[0].snippet
    assert "[REDACTED]" in f1[0].snippet
    assert [f.rule_id for f in f2] == ["LDAP-001"]
    assert pw not in f2[0].snippet
    assert "[REDACTED]" in f2[0].snippet


def test_detects_ldap_filter_injection_and_skips_escaped() -> None:
    auditor = LdapAdAuditor()
    vuln = 'query = f"(uid={username})"\nquery2 = "(sAMAccountName=%s)" % user\n'
    safe = 'query = f"(uid={escape_filter_chars(username)})"\n'

    f_vuln = auditor.scan_text(vuln, "login.py")
    f_safe = auditor.scan_text(safe, "login.py")
    assert [f.rule_id for f in f_vuln] == ["LDAP-002", "LDAP-002"]
    assert f_safe == []


def test_detects_cleartext_ldap_smb_signing_disabled_and_anon_bind() -> None:
    auditor = LdapAdAuditor()
    cfg = (
        "URI ldap://dc01.corp.internal:389\n"
        "ldap_id_use_start_tls = false\n"
        "server signing = disabled\n"
        "allow bind_anon_dn\n"
    )
    findings = auditor.scan_text(cfg, "sssd.conf")
    assert len(findings) == 4
    assert all(f.rule_id == "LDAP-003" for f in findings)
    assert all(f.severity == "critical" for f in findings)


def test_detects_disabled_ldap_tls_cert_verification() -> None:
    auditor = LdapAdAuditor()
    cfg = "TLS_REQCERT never\nldap_tls_reqcert = allow\n"
    py = "ldap.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_NEVER)\n"
    f1 = auditor.scan_text(cfg, "ldap.conf")
    f2 = auditor.scan_text(py, "client.py")
    assert [f.rule_id for f in f1] == ["LDAP-004", "LDAP-004"]
    assert [f.rule_id for f in f2] == ["LDAP-004"]


def test_detects_weak_kerberos_ciphers_and_smbv1() -> None:
    auditor = LdapAdAuditor()
    krb = "allow_weak_crypto = true\ndefault_tgs_enctypes = arcfour-hmac des-cbc-md5\n"
    smb = "server min protocol = NT1\n"
    f1 = auditor.scan_text(krb, "krb5.conf")
    f2 = auditor.scan_text(smb, "smb.conf")
    assert [f.rule_id for f in f1] == ["LDAP-005", "LDAP-005"]
    assert [f.rule_id for f in f2] == ["LDAP-005"]


def test_detects_smb_guest_access() -> None:
    auditor = LdapAdAuditor()
    smb = "guest ok = yes\npublic = yes\nmap to guest = Bad User\n"
    findings = auditor.scan_text(smb, "smb.conf")
    assert len(findings) == 3
    assert all(f.rule_id == "LDAP-006" for f in findings)
    assert all(f.severity == "medium" for f in findings)


def test_clean_hardened_directory_configs_produce_grade_a(tmp_path: Path) -> None:
    (tmp_path / "ldap.conf").write_text(
        "URI ldaps://dc01.corp.internal:636\n"
        "TLS_REQCERT demand\n"
        "bindpw ${LDAP_BIND_PW}\n",
        encoding="utf-8",
    )
    (tmp_path / "krb5.conf").write_text(
        "allow_weak_crypto = false\n"
        "default_tgs_enctypes = aes256-cts-hmac-sha1-96\n",
        encoding="utf-8",
    )
    (tmp_path / "smb.conf").write_text(
        "server min protocol = SMB3\n"
        "server signing = mandatory\n"
        "guest ok = no\n"
        "map to guest = Never\n",
        encoding="utf-8",
    )
    report = run_ldap_ad_audit(tmp_path)
    assert report.files_scanned == 3
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No LDAP, Active Directory, Kerberos, or SMB security issues detected." in report.to_markdown()


def test_skips_oversized_files_and_ignored_directories(tmp_path: Path) -> None:
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "smb.conf").write_text("guest ok = yes\n", encoding="utf-8")

    big_file = tmp_path / "huge.conf"
    big_file.write_text("guest ok = yes\n" + ("a" * 2048), encoding="utf-8")

    auditor = LdapAdAuditor(max_file_bytes=512)
    report = auditor.scan_directory(tmp_path)
    assert report.files_scanned == 0
    assert len(report.skipped_files) == 1
    assert report.findings == []


def test_ignores_comment_lines_and_ssha_hashes() -> None:
    auditor = LdapAdAuditor()
    cfg = "# TLS_REQCERT never\n; guest ok = yes\nrootpw {SSHA}hashedvaluehere123\n"
    assert auditor.scan_text(cfg, "slapd.conf") == []


def test_allows_localhost_ldap_uri() -> None:
    auditor = LdapAdAuditor()
    assert auditor.scan_text("URI ldap://127.0.0.1:389\n", "ldap.conf") == []


def test_report_serialization_json_dict_and_markdown(tmp_path: Path) -> None:
    (tmp_path / "smb.conf").write_text(
        "server signing = disabled\nguest ok = yes\n",
        encoding="utf-8",
    )
    report = run_ldap_ad_audit(tmp_path)
    data = report.to_dict()
    parsed = json.loads(report.to_json())
    md = report.to_markdown()

    assert data == parsed
    assert data["total_findings"] == 2
    assert data["risk_score"] == 33
    assert data["grade"] == "C"
    assert "LDAP-003" in md
    assert "LDAP-006" in md
    assert "## Remediation Summary" in md


def test_single_file_audit_entrypoint(tmp_path: Path) -> None:
    target = tmp_path / "krb5.conf"
    target.write_text("allow_weak_crypto = true\n", encoding="utf-8")
    report = run_ldap_ad_audit(target)
    assert report.files_scanned == 1
    assert len(report.findings) == 1
    assert report.grade == "B"
