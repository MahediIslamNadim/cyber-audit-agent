"""Unit tests for RT-53 VPN, WireGuard, OpenVPN & IPsec Remote Access Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_vpn_bastion_auditor import (
    VpnBastionAuditor,
    run_vpn_bastion_audit,
)


def _fake_wg_key() -> str:
    return ("ABCD1234efgh5678" * 2) + "IJKL9012mno="


def test_detects_wireguard_private_key_and_ipsec_psk_and_redacts() -> None:
    auditor = VpnBastionAuditor()
    wg_key = _fake_wg_key()
    psk = "my_" + "ipsec_" + "preshared_99"
    wg_cfg = f"[Interface]\nPrivateKey = {wg_key}\n"
    ipsec = f'10.0.0.1 10.0.0.2 : PSK "{psk}"\n'

    f1 = auditor.scan_text(wg_cfg, "wg0.conf")
    f2 = auditor.scan_text(ipsec, "ipsec.secrets")
    assert [f.rule_id for f in f1] == ["VPN-001"]
    assert wg_key not in f1[0].snippet
    assert "[REDACTED]" in f1[0].snippet
    assert [f.rule_id for f in f2] == ["VPN-001"]
    assert psk not in f2[0].snippet
    assert "[REDACTED]" in f2[0].snippet


def test_detects_unauthenticated_openvpn_and_wildcard_mesh_acl() -> None:
    auditor = VpnBastionAuditor()
    ovpn = "client-cert-not-required\nverify-client-cert none\n"
    acl = '{"acls": [{"action": "accept", "src": ["*"], "dst": ["*:*"]}]}\n'

    f1 = auditor.scan_text(ovpn, "server.conf")
    f2 = auditor.scan_text(acl, "policy.hujson")
    assert [f.rule_id for f in f1] == ["VPN-002", "VPN-002"]
    assert [f.rule_id for f in f2] == ["VPN-002"]


def test_detects_legacy_vpn_ciphers_and_ikev1() -> None:
    auditor = VpnBastionAuditor()
    ovpn = "cipher BF-CBC\nauth SHA1\n"
    ipsec = "keyexchange=ikev1\naggressive=yes\nike=aes128-sha256-modp1024\n"

    f1 = auditor.scan_text(ovpn, "client.ovpn")
    f2 = auditor.scan_text(ipsec, "ipsec.conf")
    assert [f.rule_id for f in f1] == ["VPN-003", "VPN-003"]
    assert [f.rule_id for f in f2] == ["VPN-003", "VPN-003", "VPN-003"]


def test_detects_deprecated_tls_version_and_disabled_cert_check() -> None:
    auditor = VpnBastionAuditor()
    cfg = "tls-version-min 1.0\ninsecure-skip-verify\n"
    findings = auditor.scan_text(cfg, "vpn.conf")
    assert [f.rule_id for f in findings] == ["VPN-004", "VPN-004"]
    assert all(f.severity == "high" for f in findings)


def test_detects_client_to_client_and_duplicate_cn() -> None:
    auditor = VpnBastionAuditor()
    ovpn = "client-to-client\nduplicate-cn\n"
    findings = auditor.scan_text(ovpn, "server.conf")
    assert [f.rule_id for f in findings] == ["VPN-005", "VPN-005"]
    assert all(f.severity == "high" for f in findings)


def test_detects_voracle_compression_and_script_security_3() -> None:
    auditor = VpnBastionAuditor()
    ovpn = "comp-lzo yes\ncompress lz4-v2\nscript-security 3\n"
    findings = auditor.scan_text(ovpn, "server.conf")
    assert [f.rule_id for f in findings] == ["VPN-006", "VPN-006", "VPN-006"]
    assert all(f.severity == "medium" for f in findings)


def test_clean_hardened_vpn_configs_produce_grade_a(tmp_path: Path) -> None:
    (tmp_path / "server.conf").write_text(
        "data-ciphers AES-256-GCM:CHACHA20-POLY1305\n"
        "auth SHA256\n"
        "tls-version-min 1.2\n"
        "allow-compression no\n"
        "script-security 2\n",
        encoding="utf-8",
    )
    (tmp_path / "ipsec.conf").write_text(
        "keyexchange=ikev2\n"
        "ike=aes256gcm16-prfsha384-ecp384\n",
        encoding="utf-8",
    )
    (tmp_path / "wg0.conf").write_text(
        "[Interface]\n"
        "Address = 10.10.0.1/24\n"
        "PrivateKey = ${WG_PRIVATE_KEY}\n",
        encoding="utf-8",
    )
    report = run_vpn_bastion_audit(tmp_path)
    assert report.files_scanned == 3
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No VPN, WireGuard, OpenVPN, or IPsec security issues detected." in report.to_markdown()


def test_skips_oversized_files_and_ignored_directories(tmp_path: Path) -> None:
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "server.conf").write_text("client-to-client\n", encoding="utf-8")

    big_file = tmp_path / "huge.conf"
    big_file.write_text("client-to-client\n" + ("x" * 2048), encoding="utf-8")

    auditor = VpnBastionAuditor(max_file_bytes=512)
    report = auditor.scan_directory(tmp_path)
    assert report.files_scanned == 0
    assert len(report.skipped_files) == 1
    assert report.findings == []


def test_ignores_comment_lines() -> None:
    auditor = VpnBastionAuditor()
    cfg = "# cipher BF-CBC\n; comp-lzo yes\n// client-to-client\n"
    assert auditor.scan_text(cfg, "server.conf") == []


def test_report_serialization_json_dict_and_markdown(tmp_path: Path) -> None:
    (tmp_path / "server.conf").write_text(
        "cipher BF-CBC\ncomp-lzo\n",
        encoding="utf-8",
    )
    report = run_vpn_bastion_audit(tmp_path)
    data = report.to_dict()
    parsed = json.loads(report.to_json())
    md = report.to_markdown()

    assert data == parsed
    assert data["total_findings"] == 2
    assert data["risk_score"] == 33
    assert data["grade"] == "C"
    assert "VPN-003" in md
    assert "VPN-006" in md
    assert "## Remediation Summary" in md


def test_single_file_audit_entrypoint(tmp_path: Path) -> None:
    target = tmp_path / "client.ovpn"
    target.write_text("tls-version-min 1.1\n", encoding="utf-8")
    report = run_vpn_bastion_audit(target)
    assert report.files_scanned == 1
    assert len(report.findings) == 1
    assert report.grade == "B"


def test_grade_f_when_multiple_critical_findings(tmp_path: Path) -> None:
    (tmp_path / "bad.ovpn").write_text(
        "client-cert-not-required\n"
        "cipher BF-CBC\n"
        "auth MD5\n",
        encoding="utf-8",
    )
    report = run_vpn_bastion_audit(tmp_path)
    assert report.risk_score == 75
    assert report.grade == "F"
