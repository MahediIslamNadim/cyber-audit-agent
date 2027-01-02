"""Offline pytest suite for RT-97 SmbNfsCupsStorageAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.smb_nfs_cups_storage_auditor import SmbNfsCupsStorageAuditor


def test_detects_all_twelve_storage_print_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (NAS-001..NAS-012) trigger accurately with secret redaction."""
    synthetic_chap = "CHAP_" + "SecretKey998877"

    # NAS-001, NAS-002, NAS-003, NAS-004, NAS-011
    (tmp_path / "smb.conf").write_text(
        "[global]\n"
        "server min protocol = NT1\n"
        "server signing = disabled\n"
        "smb encrypt = off\n"
        "[public]\n"
        "guest ok = yes\n"
        "wide links = yes\n",
        encoding="utf-8",
    )

    # NAS-005, NAS-006, NAS-007
    (tmp_path / "exports").write_text(
        "/srv/data *(rw,sync,no_root_squash,sec=sys)\n",
        encoding="utf-8",
    )

    # NAS-008, NAS-009
    (tmp_path / "iscsid.conf").write_text(
        "node.session.auth.authmethod = None\n"
        f"node.session.auth.password = {synthetic_chap}\n",
        encoding="utf-8",
    )

    # NAS-010, NAS-012
    (tmp_path / "cupsd.conf").write_text(
        "Listen *:631\n"
        "BrowseAllow all\n"
        "AccessLog none\n",
        encoding="utf-8",
    )

    auditor = SmbNfsCupsStorageAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"NAS-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 4

    # Verify secret is redacted in evidence
    for finding in report.findings:
        assert synthetic_chap not in finding.evidence
        if finding.rule_id == "NAS-009":
            assert "[REDACTED]" in finding.evidence


def test_hardened_storage_print_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify hardened SMB, NFS, iSCSI & CUPS configs produce zero findings."""
    (tmp_path / "smb.conf").write_text(
        "[global]\n"
        "server min protocol = SMB3_02\n"
        "server signing = mandatory\n"
        "smb encrypt = required\n"
        "[finance]\n"
        "guest ok = no\n"
        "wide links = no\n"
        "create mask = 0640\n",
        encoding="utf-8",
    )
    (tmp_path / "exports").write_text(
        "/srv/data 10.20.0.0/24(ro,sync,root_squash,sec=krb5p)\n",
        encoding="utf-8",
    )
    (tmp_path / "iscsid.conf").write_text(
        "node.session.auth.authmethod = CHAP\n"
        'node.session.auth.password = "${secrets.ISCSI_CHAP}"\n',
        encoding="utf-8",
    )
    (tmp_path / "cupsd.conf").write_text(
        "Listen localhost:631\n"
        "BrowseRemoteProtocols none\n"
        "LogLevel info\n",
        encoding="utf-8",
    )

    auditor = SmbNfsCupsStorageAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No SMB, NFS, iSCSI, or CUPS security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "storage.yaml"
    target_file.write_text(
        "smb_signing_required: false\n"
        "smb_audit_enabled: false\n",
        encoding="utf-8",
    )

    auditor = SmbNfsCupsStorageAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"NAS-002", "NAS-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "NAS-002" in md
    assert "NAS-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/SmbNfsCupsStorageAuditor"
