"""Offline unit tests for SLSA, Sigstore/Cosign & SBOM Supply Chain Auditor (RT-111)."""

from __future__ import annotations

import json
from pathlib import Path

from agents.slsa_sigstore_sbom_supply_chain_auditor import (
    SLSASigstoreSBOMSupplyChainAuditor,
    audit_slsa_sigstore_sbom_supply_chain,
)


def test_detects_all_twelve_slsa_supply_chain_rules_and_redacts_secrets(tmp_path: Path) -> None:
    vuln_cfg = tmp_path / "release_pipeline_insecure.yaml"
    synthetic_secret = "CosignTestPrivKey991122"
    vuln_cfg.write_text(
        "\n".join(
            [
                "cosign_verify_enabled: false",
                "uses: actions/checkout@main",
                "allow_public_registry_fallback: true",
                f"cosign_private_key: {synthetic_secret}",
                "rekor_tlog_verify: false",
                "hermetic_build_enabled: false",
                "sbom_generation_enabled: false",
                "oci_registry_anonymous_push: true",
                "build_audit_log_enabled: false",
                "registry_tls_verify: false",
                "ci_build_timeout_enforced: false",
                "ci_dump_env_vars: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_slsa_sigstore_sbom_supply_chain(tmp_path)
    found_ids = {f.rule_id for f in report.findings}
    expected_ids = {f"SLSA-{i:03d}" for i in range(1, 13)}

    assert report.files_scanned == 1
    assert found_ids == expected_ids
    assert report.risk_score == 100
    assert report.grade == "F"

    # Verify hardcoded signing key is automatically redacted
    secret_finding = next(f for f in report.findings if f.rule_id == "SLSA-004")
    assert synthetic_secret not in secret_finding.evidence
    assert "[REDACTED]" in secret_finding.evidence
    assert synthetic_secret not in report.to_markdown()
    assert synthetic_secret not in json.dumps(report.to_sarif())


def test_hardened_slsa_supply_chain_baseline_scores_grade_a(tmp_path: Path) -> None:
    hardened = tmp_path / "release_pipeline_hardened.yaml"
    hardened.write_text(
        "\n".join(
            [
                "cosign_verify_enabled: true",
                "slsa_provenance_verify: true",
                "uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11",
                "allow_floating_image_tags: false",
                "allow_public_registry_fallback: false",
                "lockfile_integrity_verify: true",
                "cosign_private_key: ${KMS_COSIGN_KEY_URI}",
                "rekor_tlog_verify: true",
                "fulcio_identity_pinning: true",
                "hermetic_build_enabled: true",
                "ephemeral_runner_required: true",
                "sbom_generation_enabled: true",
                "sbom_attestation_required: true",
                "oci_registry_anonymous_push: false",
                "kyverno_verify_images: true",
                "build_audit_log_enabled: true",
                "registry_tls_verify: true",
                "ci_build_timeout_enforced: true",
                "ci_dump_env_vars: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = SLSASigstoreSBOMSupplyChainAuditor().audit_path(tmp_path)
    assert report.files_scanned == 1
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No SLSA, Sigstore, SBOM, or supply-chain security findings detected." in report.to_markdown()


def test_single_json_file_audit_and_export_formats(tmp_path: Path) -> None:
    json_cfg = tmp_path / "admission_policy.json"
    json_cfg.write_text(
        json.dumps(
            {
                "pip_require_hashes": False,
                "helm_verify_provenance": False,
                "publish_source_maps_public": True,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    report = audit_slsa_sigstore_sbom_supply_chain(json_cfg)
    found_ids = {f.rule_id for f in report.findings}
    assert found_ids == {"SLSA-003", "SLSA-008", "SLSA-012"}
    assert report.risk_score == 43
    assert report.grade == "D"

    as_dict = report.to_dict()
    assert as_dict["auditor"] == "slsa_sigstore_sbom_supply_chain_auditor"
    assert as_dict["total_findings"] == 3
    assert as_dict["severity_counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1}

    markdown = report.to_markdown()
    assert "SLSA-003" in markdown
    assert "SLSA-008" in markdown
    assert "SLSA-012" in markdown

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 3
