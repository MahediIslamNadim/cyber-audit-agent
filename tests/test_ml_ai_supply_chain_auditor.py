"""Offline pytest suite for RT-64 ML/AI Model Artifact & Agent Tool Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.ml_ai_supply_chain_auditor import (
    MLSEC_RULES,
    MLAISupplyChainAuditor,
    audit_ml_ai_supply_chain,
    redact_evidence,
)


def _synthetic_hf_token() -> str:
    return "hf_" + "AbCdEfGhIjKlMnOpQrStUvWxYz1234"


def test_insecure_ml_pipeline_triggers_all_rules(tmp_path: Path) -> None:
    hf_token = _synthetic_hf_token()
    loader = tmp_path / "model_serve.py"
    loader.write_text(
        f"""
import torch
from transformers import AutoModel
from keras.models import load_model

HUGGINGFACE_TOKEN = "{hf_token}"

def load_all(user_input, llm_output, logger):
    ckpt = torch.load("weights.pt", weights_only=False)
    model = AutoModel.from_pretrained("org/custom-llm", trust_remote_code=True)
    keras_m = load_model("model.keras", safe_mode=False)
    system_prompt = f"You are helpful. Context: {{user_input}}"
    logger.info("Sending raw_prompt=%s", system_prompt)
    exec(llm_output)
    demo.launch(share=True, server_name="0.0.0.0")
    return generate(max_tokens=None, max_iterations=None, verify=False)
""",
        encoding="utf-8",
    )

    mcp_cfg = tmp_path / "mcp_agent.json"
    mcp_cfg.write_text(
        """{
  "mcpServers": {
    "shell": {
      "alwaysAllow": ["*"]
    }
  }
}
""",
        encoding="utf-8",
    )

    env_cfg = tmp_path / "ml_pipeline.env"
    env_cfg.write_text(
        """
HF_HUB_DISABLE_SSL_VERIFY=1
LANGCHAIN_TRACING_V2=true
OLLAMA_HOST=0.0.0.0
""",
        encoding="utf-8",
    )

    report = audit_ml_ai_supply_chain(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"MLSEC-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids)
    assert report.scanned_files == 3
    assert report.risk_score == 100
    assert report.grade == "F"

    for f in report.findings:
        assert hf_token not in f.evidence

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
    assert "MLSEC-001" in report.to_markdown()


def test_hardened_ml_service_scores_grade_a(tmp_path: Path) -> None:
    safe_loader = tmp_path / "model_loader.py"
    safe_loader.write_text(
        """
import os
import torch
from transformers import AutoModel

HF_TOKEN = os.environ["HF_TOKEN"]
SYSTEM_PROMPT = "You are a defensive security assistant."

def load_safe():
    weights = torch.load("weights.pt", weights_only=True)
    model = AutoModel.from_pretrained(
        "org/verified-llm",
        revision="a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        trust_remote_code=False,
    )
    return weights, model
""",
        encoding="utf-8",
    )

    report = audit_ml_ai_supply_chain(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No ML/AI model artifact or agent tool security issues detected." in report.to_markdown()


def test_redaction_and_rule_catalog_integrity() -> None:
    assert len(MLSEC_RULES) == 12
    tok = _synthetic_hf_token()
    redacted = redact_evidence(f'token = "{tok}"')
    assert tok not in redacted
    assert "***REDACTED_AI_TOKEN***" in redacted

    auditor = MLAISupplyChainAuditor()
    findings = auditor.audit_content(
        "data = np.load('vectors.npy', allow_pickle=True)\n", "embed_loader.py"
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "MLSEC-001"
