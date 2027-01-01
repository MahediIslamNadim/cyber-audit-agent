"""Offline pytest suite for RT-81 Native Memory Safety & Compiler Hardening Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.native_memory_safety_auditor import (
    NativeMemorySafetyAuditor,
    audit_native_memory_safety,
)


def test_vulnerable_native_code_detects_all_12_rules_and_redacts_secrets(
    tmp_path: Path,
) -> None:
    # Construct synthetic keys dynamically to avoid static secret scanners
    synthetic_c_secret = "c_hmac_" + ("a9b8c7d6" * 2)
    synthetic_rs_secret = "rs_key_" + ("1a2b3c4d" * 2)

    vuln_c = "\n".join(
        [
            "#include <stdio.h>",
            "#include <stdlib.h>",
            "#include <string.h>",
            f'#define HMAC_KEY "{synthetic_c_secret}"',  # MEM-011
            "void handle_request(const char *input, const char *len_str) {",
            "  char buf[64];",
            "  strcpy(buf, input);",  # MEM-001
            "  printf(input);",  # MEM-002
            "  system(input);",  # MEM-003
            '  sscanf(input, "%s", buf);',  # MEM-004
            "  int tok = rand();",  # MEM-005
            "  char *tmp = mktemp(buf);",  # MEM-006
            "  void *mem = malloc(atoi(len_str));",  # MEM-010
            '  void *h = dlopen("./plugin.so", 1);',  # MEM-012
            "}",
        ]
    )
    (tmp_path / "server.c").write_text(vuln_c, encoding="utf-8")

    vuln_rs = "\n".join(
        [
            "use std::process::Command;",
            f'const SECRET_KEY: &str = "{synthetic_rs_secret}";',  # MEM-011
            "pub fn run_native(raw: u64, cmd: &str) {",
            "  let _ptr: *const u8 = unsafe { std::mem::transmute(raw) };",  # MEM-007
            '  let _ = Command::new("sh").arg("-c").arg(cmd).status();',  # MEM-008
            "}",
        ]
    )
    (tmp_path / "ffi.rs").write_text(vuln_rs, encoding="utf-8")

    cmake = "\n".join(
        [
            "cmake_minimum_required(VERSION 3.20)",
            "add_compile_options(-fno-stack-protector -no-pie)",  # MEM-009
        ]
    )
    (tmp_path / "CMakeLists.txt").write_text(cmake, encoding="utf-8")

    report = audit_native_memory_safety(tmp_path)
    detected_rules = {f.rule_id for f in report.findings}

    expected_rules = {f"MEM-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(detected_rules), (
        f"Missing rules: {sorted(expected_rules - detected_rules)}"
    )
    assert report.scanned_files == 3
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.summary_by_severity.get("CRITICAL", 0) >= 4

    # Verify raw synthetic secrets are redacted in evidence
    mem011 = [f for f in report.findings if f.rule_id == "MEM-011"]
    assert len(mem011) == 2
    for finding in mem011:
        assert synthetic_c_secret not in finding.evidence
        assert synthetic_rs_secret not in finding.evidence
        assert "[REDACTED]" in finding.evidence


def test_hardened_native_baseline_returns_zero_findings(tmp_path: Path) -> None:
    safe_c = "\n".join(
        [
            "// strcpy(buf, input); (commented out)",
            "/* system(cmd); */",
            "#include <stdio.h>",
            "void log_msg(const char *msg) {",
            '  printf("%s\\n", msg);',
            '  void *lib = dlopen("/usr/lib/libcrypto.so.3", 1);',
            "}",
        ]
    )
    (tmp_path / "safe.c").write_text(safe_c, encoding="utf-8")

    safe_rs = "\n".join(
        [
            "use std::process::Command;",
            'const API_KEY: &str = "YOUR_API_KEY_PLACEHOLDER";',
            "pub fn run_git() {",
            '  let _ = Command::new("/usr/bin/git").arg("status").status();',
            "}",
        ]
    )
    (tmp_path / "safe.rs").write_text(safe_rs, encoding="utf-8")

    cargo_toml = "\n".join(
        [
            "[profile.release]",
            "overflow-checks = true",
        ]
    )
    (tmp_path / "Cargo.toml").write_text(cargo_toml, encoding="utf-8")

    report = audit_native_memory_safety(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No native memory safety findings detected." in report.to_markdown()


def test_exports_sarif_markdown_dict_and_single_file_audit(tmp_path: Path) -> None:
    cargo_file = tmp_path / "Cargo.toml"
    cargo_file.write_text("[profile.release]\noverflow-checks = false\n", encoding="utf-8")

    auditor = NativeMemorySafetyAuditor()
    report = auditor.audit_directory(cargo_file)

    assert report.scanned_files == 1
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "MEM-009"

    as_dict = report.to_dict()
    assert as_dict["risk_score"] == 15
    assert as_dict["grade"] == "B"

    md = report.to_markdown()
    assert "# Native Memory Safety, C/C++ & Rust FFI Security Audit Report (RT-81)" in md
    assert "`MEM-009`" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert (
        run["tool"]["driver"]["name"]
        == "cyber-audit-agent/native-memory-safety-auditor"
    )
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert run["results"][0]["ruleId"] == "MEM-009"
    assert run["results"][0]["level"] == "error"
    assert "primaryLocationLineHash" in run["results"][0]["partialFingerprints"]
