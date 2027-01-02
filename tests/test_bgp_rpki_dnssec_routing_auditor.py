"""Offline unit tests for BGP, RPKI, DNSSEC & Authoritative DNS Security Auditor (RT-113)."""

from __future__ import annotations

import json
from pathlib import Path

from agents.bgp_rpki_dnssec_routing_auditor import (
    BGPRPKIDNSSECRoutingAuditor,
    audit_bgp_rpki_dnssec_routing,
)


def test_detects_all_twelve_bgp_dnssec_rules_and_redacts_secrets(tmp_path: Path) -> None:
    vuln_cfg = tmp_path / "edge_router_dns_insecure.yaml"
    synthetic_secret = "TsigTestSecretKey889900"
    vuln_cfg.write_text(
        "\n".join(
            [
                "rpki_rov_enabled: false",
                "dns_open_recursion: true",
                "dnssec_validation: false",
                f"dns_tsig_secret: {synthetic_secret}",
                "bgp_tcp_ao_enabled: false",
                "bgp_max_prefix_limit_enabled: false",
                "rpki_rtr_tls_ssh_enabled: false",
                "rndc_listen_all: true",
                "bmp_telemetry_enabled: false",
                "dns_source_port_randomization: false",
                "dns_rrl_enabled: false",
                "dns_expose_version_bind: true",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = audit_bgp_rpki_dnssec_routing(tmp_path)
    found_ids = {f.rule_id for f in report.findings}
    expected_ids = {f"BGPDNS-{i:03d}" for i in range(1, 13)}

    assert report.files_scanned == 1
    assert found_ids == expected_ids
    assert report.risk_score == 100
    assert report.grade == "F"

    # Verify hardcoded TSIG secret is automatically redacted
    secret_finding = next(f for f in report.findings if f.rule_id == "BGPDNS-004")
    assert synthetic_secret not in secret_finding.evidence
    assert "[REDACTED]" in secret_finding.evidence
    assert synthetic_secret not in report.to_markdown()
    assert synthetic_secret not in json.dumps(report.to_sarif())


def test_hardened_bgp_dnssec_baseline_scores_grade_a(tmp_path: Path) -> None:
    hardened = tmp_path / "edge_router_dns_hardened.yaml"
    hardened.write_text(
        "\n".join(
            [
                "rpki_rov_enabled: true",
                "bgp_accept_rpki_invalid: false",
                "dns_open_recursion: false",
                "allow_transfer_any: false",
                "dnssec_validation: true",
                "dnssec_algo: ecdsap256sha256",
                "dns_tsig_secret: ${VAULT_DNS_TSIG_KEY}",
                "bgp_tcp_ao_enabled: true",
                "bgp_gtsm_ttl_security: true",
                "bgp_max_prefix_limit_enabled: true",
                "bgp_otc_route_leak_guard: true",
                "rpki_rtr_tls_ssh_enabled: true",
                "rndc_listen_all: false",
                "bmp_telemetry_enabled: true",
                "dns_source_port_randomization: true",
                "dns_qname_minimization: true",
                "dns_rrl_enabled: true",
                "dns_expose_version_bind: false",
            ]
        )
        + "\n",
        encoding="utf-8",
    )

    report = BGPRPKIDNSSECRoutingAuditor().audit_path(tmp_path)
    assert report.files_scanned == 1
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No BGP, RPKI, DNSSEC, or authoritative DNS security findings detected." in report.to_markdown()


def test_single_json_file_audit_and_export_formats(tmp_path: Path) -> None:
    json_cfg = tmp_path / "authoritative_dns.json"
    json_cfg.write_text(
        json.dumps(
            {
                "allow_transfer_any": True,
                "rndc_bind": "0.0.0.0:953",
                "bgp_debug_dump_packets": True,
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    report = audit_bgp_rpki_dnssec_routing(json_cfg)
    found_ids = {f.rule_id for f in report.findings}
    assert found_ids == {"BGPDNS-002", "BGPDNS-008", "BGPDNS-012"}
    assert report.risk_score == 43
    assert report.grade == "D"

    as_dict = report.to_dict()
    assert as_dict["auditor"] == "bgp_rpki_dnssec_routing_auditor"
    assert as_dict["total_findings"] == 3
    assert as_dict["severity_counts"] == {"CRITICAL": 1, "HIGH": 1, "MEDIUM": 0, "LOW": 1}

    markdown = report.to_markdown()
    assert "BGPDNS-002" in markdown
    assert "BGPDNS-008" in markdown
    assert "BGPDNS-012" in markdown

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3
    assert len(sarif["runs"][0]["tool"]["driver"]["rules"]) == 3
