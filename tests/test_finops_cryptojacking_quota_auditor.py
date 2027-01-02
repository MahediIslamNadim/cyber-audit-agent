"""Offline pytest suite for RT-98 FinOpsCryptojackingQuotaAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.finops_cryptojacking_quota_auditor import FinOpsCryptojackingQuotaAuditor


def test_detects_all_twelve_finops_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (FIN-001..FIN-012) trigger accurately with secret redaction."""
    synthetic_billing_key = "BILL_" + "LiveSecret99887766"

    # FIN-001
    (tmp_path / "entry.sh").write_text(
        "#!/usr/bin/env bash\n"
        "./xmrig -o stratum+tcp://pool.example.com:3333\n",
        encoding="utf-8",
    )

    # FIN-002..FIN-012
    (tmp_path / "finops_policy.yaml").write_text(
        "max_tokens: unlimited\n"
        "maxReplicas: 1500\n"
        "gpu_quota_enforced: false\n"
        "api_usage_plan_enabled: false\n"
        "maximum_bytes_billed: 0\n"
        "allow_anonymous_llm_calls: true\n"
        f'cloud_billing_api_key: "{synthetic_billing_key}"\n'
        "budget_alerts_enabled: false\n"
        "enforce_resource_quotas: false\n"
        "agent_max_steps: unlimited\n"
        "token_usage_audit_log: false\n",
        encoding="utf-8",
    )

    auditor = FinOpsCryptojackingQuotaAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"FIN-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 2

    # Verify secret is redacted in evidence
    for finding in report.findings:
        assert synthetic_billing_key not in finding.evidence
        if finding.rule_id == "FIN-008":
            assert "[REDACTED]" in finding.evidence


def test_hardened_finops_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened cloud FinOps & quota policy passes with zero findings."""
    (tmp_path / "finops_policy.yaml").write_text(
        "max_tokens: 4096\n"
        "token_budget_enforced: true\n"
        "maxReplicas: 20\n"
        "gpu_quota_enforced: true\n"
        "api_usage_plan_enabled: true\n"
        "maximum_bytes_billed: 10737418240\n"
        "public_inference_auth: true\n"
        'cloud_billing_api_key: "${secrets.CLOUD_BILLING_API_KEY}"\n'
        "budget_alerts_enabled: true\n"
        "enforce_resource_quotas: true\n"
        "agent_max_steps: 25\n"
        "token_usage_audit_log: true\n",
        encoding="utf-8",
    )

    auditor = FinOpsCryptojackingQuotaAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No FinOps, compute quota, or cryptojacking security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "guardrails.yaml"
    target_file.write_text(
        "billing_kill_switch: false\n"
        "billing_audit_trail: false\n",
        encoding="utf-8",
    )

    auditor = FinOpsCryptojackingQuotaAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"FIN-009", "FIN-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "FIN-009" in md
    assert "FIN-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/FinOpsCryptojackingQuotaAuditor"
