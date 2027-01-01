"""Offline pytest suite for RT-93 EbpfXdpKernelEscapeAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.ebpf_xdp_kernel_escape_auditor import EbpfXdpKernelEscapeAuditor


def test_detects_all_twelve_ebpf_kernel_rules(tmp_path: Path) -> None:
    """Verify all 12 rules (EBPF-001..EBPF-012) trigger accurately."""
    # EBPF-001, EBPF-002, EBPF-008, EBPF-009
    (tmp_path / "99-sysctl.conf").write_text(
        "kernel.unprivileged_bpf_disabled = 0\n"
        "net.core.bpf_jit_harden = 0\n"
        "kernel.kptr_restrict = 0\n"
        "kernel.yama.ptrace_scope = 0\n",
        encoding="utf-8",
    )

    # EBPF-003, EBPF-007, EBPF-010
    (tmp_path / "daemonset.yaml").write_text(
        "spec:\n"
        "  hostPID: true\n"
        "  capabilities:\n"
        "    add: [CAP_BPF, CAP_SYS_MODULE]\n"
        "  volumeMounts:\n"
        "    - mountPath: /sys/kernel/debug\n",
        encoding="utf-8",
    )

    # EBPF-004, EBPF-005
    (tmp_path / "probe.c").write_text(
        "int hook(void *ctx) {\n"
        "    return bpf_probe_write_user(dst, buf, len);\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "setup.sh").write_text(
        "chmod 0777 /sys/fs/bpf\n",
        encoding="utf-8",
    )

    # EBPF-006, EBPF-011, EBPF-012
    (tmp_path / "telemetry.yaml").write_text(
        "bpf_verify_signature: false\n"
        "hubble_tls_enabled: false\n"
        "falco_drop_events_log: false\n",
        encoding="utf-8",
    )

    auditor = EbpfXdpKernelEscapeAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"EBPF-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 5


def test_hardened_ebpf_kernel_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a properly hardened kernel & eBPF configuration passes cleanly."""
    (tmp_path / "99-sysctl.conf").write_text(
        "kernel.unprivileged_bpf_disabled = 1\n"
        "net.core.bpf_jit_harden = 2\n"
        "kernel.kptr_restrict = 2\n"
        "kernel.perf_event_paranoid = 2\n"
        "kernel.yama.ptrace_scope = 1\n",
        encoding="utf-8",
    )
    (tmp_path / "telemetry.yaml").write_text(
        "bpf_verify_signature: true\n"
        "hubble_tls_enabled: true\n"
        "falco_drop_events_log: true\n"
        "drop: [CAP_BPF, CAP_SYS_MODULE]\n",
        encoding="utf-8",
    )

    auditor = EbpfXdpKernelEscapeAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No eBPF, XDP, or kernel escape security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "hubble.yaml"
    target_file.write_text(
        "hubble_tls_enabled: false\n"
        "ebpf_audit_log: false\n",
        encoding="utf-8",
    )

    auditor = EbpfXdpKernelEscapeAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"EBPF-011", "EBPF-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "EBPF-011" in md
    assert "EBPF-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/EbpfXdpKernelEscapeAuditor"
