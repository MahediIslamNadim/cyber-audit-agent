"""Offline pytest suite for RT-65 Linux Kernel, Sysctl, PAM, Sudoers & SSH Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.linux_host_hardening_auditor import (
    LINUX_RULES,
    LinuxHostHardeningAuditor,
    audit_linux_host_hardening,
    redact_evidence,
)


def test_insecure_linux_host_triggers_all_rules(tmp_path: Path) -> None:
    (tmp_path / "sshd_config").write_text(
        """
PermitRootLogin yes
PasswordAuthentication yes
Ciphers aes128-cbc,3des-cbc
GatewayPorts yes
MaxAuthTries 10
""",
        encoding="utf-8",
    )

    (tmp_path / "sudoers").write_text(
        """
Defaults !authenticate
deploy ALL=(ALL:ALL) NOPASSWD: ALL
ops ALL=(ALL) NOPASSWD: /usr/bin/vim
""",
        encoding="utf-8",
    )

    (tmp_path / "pam_auth").write_text(
        """
auth sufficient pam_unix.so nullok
auth sufficient pam_permit.so
""",
        encoding="utf-8",
    )

    (tmp_path / "sysctl.conf").write_text(
        """
kernel.randomize_va_space = 0
net.ipv4.tcp_syncookies = 0
""",
        encoding="utf-8",
    )

    (tmp_path / "web.service").write_text(
        """
[Service]
ExecStart=/usr/bin/python3 /opt/app/main.py
AmbientCapabilities=CAP_SYS_ADMIN
NoNewPrivileges=no
""",
        encoding="utf-8",
    )

    (tmp_path / "fstab").write_text(
        """
tmpfs /tmp tmpfs defaults 0 0
""",
        encoding="utf-8",
    )

    report = audit_linux_host_hardening(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"LNX-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids)
    assert report.scanned_files == 6
    assert report.risk_score == 100
    assert report.grade == "F"

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
    assert "LNX-001" in report.to_markdown()


def test_hardened_linux_host_scores_grade_a(tmp_path: Path) -> None:
    (tmp_path / "sshd_config").write_text(
        """
PermitRootLogin no
PermitEmptyPasswords no
PasswordAuthentication no
KbdInteractiveAuthentication no
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com
GatewayPorts no
PermitTunnel no
X11Forwarding no
MaxAuthTries 3
LoginGraceTime 30
LogLevel VERBOSE
""",
        encoding="utf-8",
    )

    (tmp_path / "sysctl.conf").write_text(
        """
kernel.randomize_va_space = 2
kernel.kptr_restrict = 2
kernel.dmesg_restrict = 1
kernel.yama.ptrace_scope = 1
fs.suid_dumpable = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.all.accept_source_route = 0
net.ipv4.tcp_syncookies = 1
net.ipv4.conf.all.rp_filter = 1
""",
        encoding="utf-8",
    )

    (tmp_path / "web.service").write_text(
        """
[Service]
User=appuser
NoNewPrivileges=yes
ProtectSystem=strict
PrivateTmp=yes
""",
        encoding="utf-8",
    )

    (tmp_path / "fstab").write_text(
        """
tmpfs /tmp tmpfs defaults,noexec,nosuid,nodev 0 0
tmpfs /dev/shm tmpfs defaults,noexec,nosuid,nodev 0 0
""",
        encoding="utf-8",
    )

    report = audit_linux_host_hardening(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No Linux host hardening issues detected." in report.to_markdown()


def test_redaction_and_rule_catalog_integrity() -> None:
    assert len(LINUX_RULES) == 12
    redacted = redact_evidence("password=MyHostSecret99")
    assert "MyHostSecret99" not in redacted
    assert "***REDACTED***" in redacted

    auditor = LinuxHostHardeningAuditor()
    findings = auditor.audit_content("ufw default allow incoming\n", "ufw_setup.sh")
    assert len(findings) == 1
    assert findings[0].rule_id == "LNX-010"
