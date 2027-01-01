"""Offline pytest suite for RT-91 WasmEdgeRuntimeAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.wasm_edge_runtime_auditor import WasmEdgeRuntimeAuditor


def test_detects_all_twelve_wasm_edge_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (WASM-001..WASM-012) trigger accurately with secret redaction."""
    synthetic_token = "cf_live_" + "9876543210abcdef1234"
    synthetic_db_pass = "SuperSecret" + "EdgePass99"

    # WASM-001 & WASM-002 & WASM-007 (Rust/WASI host & Deno launcher)
    (tmp_path / "run_edge.sh").write_text(
        "#!/usr/bin/env bash\n"
        "deno run --allow-all server.ts\n"
        "wasmtime --dir=/etc plugin.wasm\n",
        encoding="utf-8",
    )
    (tmp_path / "host_runtime.rs").write_text(
        "fn setup() {\n"
        "    config.consume_fuel(false);\n"
        "    wasi_builder.inherit_env();\n"
        "}\n",
        encoding="utf-8",
    )

    # WASM-003 & WASM-008 (CSP & COOP/COEP headers)
    (tmp_path / "headers.conf").write_text(
        "Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval' 'unsafe-eval'\n"
        "Cross-Origin-Opener-Policy: unsafe-none\n",
        encoding="utf-8",
    )

    # WASM-004, WASM-010, WASM-011, WASM-012 (wrangler.toml / fastly.toml)
    (tmp_path / "wrangler.toml").write_text(
        'name = "edge-gateway"\n'
        "workers_dev = true\n"
        "observability = { enabled = false }\n"
        "ssl_check_cert = false\n"
        "[vars]\n"
        f'CLOUDFLARE_API_TOKEN = "{synthetic_token}"\n'
        f'DATABASE_URL = "postgresql://edgeadmin:{synthetic_db_pass}@db.internal:5432/app"\n',
        encoding="utf-8",
    )

    # WASM-005, WASM-006, WASM-009 (Edge Worker JS/TS)
    (tmp_path / "worker.ts").write_text(
        "export default {\n"
        "  async fetch(request: Request) {\n"
        "    const url = new URL(request.url);\n"
        "    const resp = await fetch(url.searchParams.get('next')!);\n"
        "    await WebAssembly.instantiateStreaming(fetch('http://cdn.example.com/mod.wasm'));\n"
        "    const lib = Deno.dlopen('/usr/lib/libnative.so', {});\n"
        "    return resp;\n"
        "  }\n"
        "};\n",
        encoding="utf-8",
    )

    auditor = WasmEdgeRuntimeAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"WASM-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 5

    # Ensure raw secrets are redacted in evidence
    for finding in report.findings:
        assert synthetic_token not in finding.evidence
        assert synthetic_db_pass not in finding.evidence
        if finding.rule_id == "WASM-004":
            assert "[REDACTED]" in finding.evidence


def test_hardened_wasm_edge_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a properly hardened WASM/WASI & Edge Worker project passes cleanly."""
    (tmp_path / "wrangler.toml").write_text(
        'name = "edge-gateway-prod"\n'
        "workers_dev = false\n"
        "observability = { enabled = true }\n"
        "ssl_check_cert = true\n"
        "[vars]\n"
        'CLOUDFLARE_API_TOKEN = "${secrets.CLOUDFLARE_API_TOKEN}"\n',
        encoding="utf-8",
    )
    (tmp_path / "host_runtime.rs").write_text(
        "fn setup() {\n"
        "    config.consume_fuel(true);\n"
        "    config.epoch_interruption(true);\n"
        "    wasi_builder.preopen_dir(\"/sandbox/tmp\");\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "headers.conf").write_text(
        "Content-Security-Policy: script-src 'self' 'wasm-unsafe-eval'\n"
        "Cross-Origin-Opener-Policy: same-origin\n"
        "Cross-Origin-Embedder-Policy: require-corp\n",
        encoding="utf-8",
    )
    (tmp_path / "worker.ts").write_text(
        "const ALLOWED_ORIGIN = 'https://api.example.com';\n"
        "export async function load() {\n"
        "  await WebAssembly.instantiateStreaming(fetch('https://static.example.com/app.wasm'));\n"
        "  return fetch(ALLOWED_ORIGIN + '/v1/status');\n"
        "}\n",
        encoding="utf-8",
    )

    auditor = WasmEdgeRuntimeAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No WASM, WASI, or Edge Worker security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "fastly.toml"
    target_file.write_text(
        "ssl_check_cert = false\n"
        "wasi_audit_log = false\n",
        encoding="utf-8",
    )

    auditor = WasmEdgeRuntimeAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"WASM-011", "WASM-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"
    assert len(data["findings"]) == 2

    md = report.to_markdown()
    assert "WASM-011" in md
    assert "WASM-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/WasmEdgeRuntimeAuditor"
