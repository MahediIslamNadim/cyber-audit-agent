"""Offline pytest suite for RT-101 McpAgenticToolSandboxAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.mcp_agentic_tool_sandbox_auditor import McpAgenticToolSandboxAuditor


def test_detects_all_twelve_mcp_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (MCP-001..MCP-012) trigger accurately with secret redaction."""
    synthetic_token = "mcp_live_" + "TokenSecret778899"

    # MCP-001..MCP-012
    (tmp_path / "mcp_server.yaml").write_text(
        "allow_shell_tool: true\n"
        "mcp_auth_enabled: false\n"
        "require_human_approval: false\n"
        "verify_tool_schema_hash: false\n"
        f'mcp_bearer_token: "{synthetic_token}"\n'
        "prompt_injection_filter: false\n"
        'allowed_roots: ["/"]\n'
        "allow_private_ip_fetch: true\n"
        "memory_tenant_isolation: false\n"
        'mcp_server_url: "http://mcp.internal.example.com/sse"\n'
        "max_agent_steps: 0\n"
        "mcp_audit_log_enabled: false\n",
        encoding="utf-8",
    )

    auditor = McpAgenticToolSandboxAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"MCP-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 1

    # Verify secret is redacted in evidence
    for finding in report.findings:
        assert synthetic_token not in finding.evidence
        if finding.rule_id == "MCP-005":
            assert "[REDACTED]" in finding.evidence


def test_hardened_mcp_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened MCP server & agentic tool sandbox baseline passes cleanly."""
    (tmp_path / "mcp_server.yaml").write_text(
        "allow_shell_tool: false\n"
        "shell_execution_sandbox: true\n"
        "mcp_auth_enabled: true\n"
        'mcp_bind_host: "127.0.0.1"\n'
        "require_human_approval: true\n"
        "verify_tool_schema_hash: true\n"
        'mcp_bearer_token: "${secrets.MCP_TOKEN}"\n'
        "prompt_injection_filter: true\n"
        'allowed_roots: ["/srv/workspace"]\n'
        "allow_private_ip_fetch: false\n"
        "memory_tenant_isolation: true\n"
        'mcp_server_url: "https://mcp.example.com/sse"\n'
        "max_agent_steps: 20\n"
        "mcp_audit_log_enabled: true\n",
        encoding="utf-8",
    )

    auditor = McpAgenticToolSandboxAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No MCP, tool-sandbox, or agentic memory security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "mcp.json"
    target_file.write_text(
        '{\n'
        '  "mcp_tls_verify": false,\n'
        '  "agent_trace_logging": false\n'
        '}\n',
        encoding="utf-8",
    )

    auditor = McpAgenticToolSandboxAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"MCP-010", "MCP-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "MCP-010" in md
    assert "MCP-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/McpAgenticToolSandboxAuditor"
