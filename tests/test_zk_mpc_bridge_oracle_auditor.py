"""Offline unit tests for ZK, MPC, Cross-Chain Bridge & DeFi Oracle Auditor (RT-114)."""

from __future__ import annotations

import json
from pathlib import Path

from agents.zk_mpc_bridge_oracle_auditor import (
    ZKMPCBridgeOracleAuditor,
    audit_zk_mpc_bridge_oracle,
)


def test_detects_all_twelve_zk_mpc_bridge_rules_and_redacts_secrets(tmp_path: Path) -> None:
    vuln_cfg = tmp_path / "bridge_mpc_insecure.yaml"
    synthetic_secret = "MpcShareTestSecret556677"
    vuln_cfg.write_text(
        "\n".join(
            [
                "zk_verify_proof: false",
                "bridge_verify_merkle_proof: false",
                "mpc_threshold_min_signers: 1",
                f"mpc_key_share_secret: {synthetic_secret}",
                "oracle_staleness_check: false",
                "reentrancy_guard_enabled: false",
                "proxy_upgrade_timelock_enabled: false",
                "mpc_p2p_mtls_enabled: false",
                "mpc_signing_audit_log: false",
                "fiat_shamir_domain_sep: false",
                "zk_prover_memory_limit: false",
                "zk_debug_dump_witness: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_zk_mpc_bridge_oracle(tmp_path)
    found_ids = {f.rule_id for f in report.findings}
    expected_ids = {f"ZKMPC-{i:03d}" for i in range(1, 13)}

    assert report.files_scanned == 1
    assert found_ids == expected_ids
    assert report.risk_score == 100
    assert report.grade == "F"

    # Verify hardcoded MPC key share is automatically redacted
    secret_finding = next(f for f in report.findings if f.rule_id == "ZKMPC-004")
    assert synthetic_secret not in secret_finding.evidence
    assert "[REDACTED]" in secret_finding.evidence
    assert synthetic_secret not in report.to_markdown()
    assert synthetic_secret not in json.dumps(report.to_sarif())


def test_hardened_zk_mpc_bridge_baseline_scores_grade_a(tmp_path: Path) -> None:
    hardened = tmp_path / "bridge_mpc_hardened.yaml"
    hardened.write_text(
        "\n".join(
            [
                "zk_verify_proof: true",
                "groth16_check_public_inputs: true",
                "bridge_verify_merkle_proof: true",
                "bridge_quorum_threshold_check: true",
                "mpc_threshold_min_signers: 3",
                "mpc_allow_nonce_reuse: false",
                "mpc_key_share_secret: ${ENCLAVE_MPC_KEY_SHARE}",
                "oracle_staleness_check: true",
                "oracle_twap_enabled: true",
                "reentrancy_guard_enabled: true",
                "proxy_upgrade_timelock_enabled: true",
                "governance_multisig_required: true",
                "mpc_p2p_mtls_enabled: true",
                "oracle_feed_url: https://oracle.internal/v2/feed",
                "mpc_signing_audit_log: true",
                "fiat_shamir_domain_sep: true",
                "zk_prover_memory_limit: true",
                "zk_debug_dump_witness: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = ZKMPCBridgeOracleAuditor().audit_path(tmp_path)
    assert report.files_scanned == 1
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No ZK, MPC, cross-chain bridge, or DeFi oracle security findings detected." in report.to_markdown()


def test_single_json_file_audit_and_export_formats(tmp_path: Path) -> None:
    json_cfg = tmp_path / "oracle_bridge.json"
    json_cfg.write_text(
        json.dumps(
            {
                "bridge_single_signer_override": True,
                "allow_single_eoa_mint": True,
                "mpc_log_partial_signatures": True,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    report = audit_zk_mpc_bridge_oracle(json_cfg)
    found_ids = {f.rule_id for f in report.findings}
    assert found_ids == {"ZKMPC-002", "ZKMPC-007", "ZKMPC-012"}
    assert report.risk_score == 43
    assert report.grade == "D"

    as_dict = report.to_dict()
    assert as_dict["auditor"] == "zk_mpc_bridge_oracle_auditor"
    assert as_dict["total_findings"] == 3
    assert as_dict["severity_counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1}

    markdown = report.to_markdown()
    assert "ZKMPC-002" in markdown
    assert "ZKMPC-007" in markdown
    assert "ZKMPC-012" in markdown

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 3
