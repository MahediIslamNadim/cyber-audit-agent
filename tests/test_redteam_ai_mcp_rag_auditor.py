"""Unit tests for RT-39: AI Agent, MCP Tool-Use & RAG Pipeline Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_ai_mcp_rag_auditor import AIAgentMCPRAGAuditor, run_ai_mcp_rag_audit


def test_detects_all_six_agent_mcp_rag_rules() -> None:
    """Ensure AGT-001 through AGT-006 trigger accurately on vulnerable agent/RAG code."""
    sample = """
    # Vulnerable AI Agent / MCP / RAG setup
    exec(llm_response)
    AGENT_CFG = {
        "allow_dangerous_tools": True,
        "mcp_require_auth": False,
        "max_iterations": None,
    }
    system_prompt = f"You are a helper. Context: {retrieved_docs}"
    db = FAISS.load_local("index_dir", embeddings, allow_dangerous_deserialization=True)
    """
    auditor = AIAgentMCPRAGAuditor()
    findings = auditor.scan_text(sample, source_name="agent_runner.py")
    rule_ids = {f.rule_id for f in findings}

    assert rule_ids == {"AGT-001", "AGT-002", "AGT-003", "AGT-004", "AGT-005", "AGT-006"}
    rce = next(f for f in findings if f.rule_id == "AGT-001")
    assert rce.severity == "critical"
    assert rce.owasp_llm == "LLM05"


def test_detects_ts_mcp_config_torch_load_and_redacts_api_keys() -> None:
    """Check TypeScript template system prompt, torch.load weights_only=False, and key redaction."""
    ts_and_py = """
    const agentOpts = { dangerouslySkipPermissions: true, recursion_limit: 0 };
    const system_prompt = `System rules with ${ragContext} and api_key="sk-proj-VerySecretKey98765"`;
    model = torch.load("weights.pt", weights_only=False)
    """
    auditor = AIAgentMCPRAGAuditor()
    findings = auditor.scan_text(ts_and_py, source_name="pipeline.ts")
    rule_ids = {f.rule_id for f in findings}

    assert {"AGT-002", "AGT-004", "AGT-005", "AGT-006"}.issubset(rule_ids)
    prompt_finding = next(f for f in findings if f.rule_id == "AGT-004")
    assert "sk-proj-VerySecretKey98765" not in prompt_finding.snippet
    assert "[REDACTED]" in prompt_finding.snippet


def test_hardened_agent_and_mcp_config_produces_zero_findings() -> None:
    """Hardened AI agent, authenticated MCP server, and safe model loading score Grade A."""
    secure_code = """
    SYSTEM_PROMPT = "You are a defensive security assistant."
    AGENT_CFG = {
        "human_in_the_loop": True,
        "require_confirmation": True,
        "mcp_require_auth": True,
        "mcp_allowed_origins": ["https://console.example.com"],
        "max_iterations": 12,
        "max_tokens": 4096,
    }
    weights = torch.load("model.pt", weights_only=True)
    tokenizer = AutoTokenizer.from_pretrained("org/model", trust_remote_code=False)
    """
    auditor = AIAgentMCPRAGAuditor()
    findings = auditor.scan_text(secure_code, source_name="secure_agent.py")
    assert findings == []


def test_directory_scan_report_serialization_and_size_limit(tmp_path: Path) -> None:
    """Verify directory scanning, skipping venv/node_modules & oversized files, JSON & Markdown."""
    (tmp_path / "mcp.yaml").write_text(
        'skip_mcp_auth: true\nmcp_allowed_origins: "*"\n',
        encoding="utf-8",
    )
    (tmp_path / "loader.py").write_text(
        'm = AutoModel.from_pretrained("acme/llm", trust_remote_code=True)\n',
        encoding="utf-8",
    )
    ignored = tmp_path / "venv"
    ignored.mkdir()
    (ignored / "bad.py").write_text("exec(llm_output)\n", encoding="utf-8")

    oversized = tmp_path / "huge.json"
    oversized.write_text("k" * 2048, encoding="utf-8")

    auditor = AIAgentMCPRAGAuditor(max_file_bytes=1024)
    report = auditor.scan_directory(tmp_path)

    assert report.files_scanned == 2
    assert report.files_skipped == 1
    assert report.severity_counts["high"] == 3
    assert report.risk_score == 45
    assert report.grade == "D"

    parsed = json.loads(report.to_json())
    assert parsed["total_findings"] == 3
    assert parsed["grade"] == "D"

    md = report.to_markdown()
    assert "# AI Agent, MCP Tool-Use & RAG Pipeline Security Audit Report" in md
    assert "AGT-005" in md


def test_run_ai_mcp_rag_audit_single_file(tmp_path: Path) -> None:
    """Convenience entrypoint should support auditing a single file directly."""
    target = tmp_path / "clean_agent.py"
    target.write_text("max_iterations = 10\n", encoding="utf-8")

    report = run_ai_mcp_rag_audit(target)
    assert report.files_scanned == 1
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No AI Agent, MCP, or RAG security misconfigurations detected." in report.to_markdown()
