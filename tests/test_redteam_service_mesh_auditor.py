"""Unit tests for RT-55 Service Mesh (Istio, Envoy, Linkerd, Consul) & mTLS Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_service_mesh_auditor import (
    ServiceMeshAuditor,
    run_service_mesh_audit,
)


def test_detects_permissive_and_disabled_mtls() -> None:
    auditor = ServiceMeshAuditor()
    istio = "spec:\n  mtls:\n    mode: PERMISSIVE\n  tls:\n    mode: DISABLE\n"
    consul = "verify_incoming = false\nverify_outgoing = false\n"
    f1 = auditor.scan_text(istio, "peer-auth.yaml")
    f2 = auditor.scan_text(consul, "consul.hcl")
    assert [f.rule_id for f in f1] == ["MESH-001", "MESH-001"]
    assert [f.rule_id for f in f2] == ["MESH-001", "MESH-001"]
    assert all(f.severity == "critical" for f in f1 + f2)


def test_detects_wildcard_authorization_policy() -> None:
    auditor = ServiceMeshAuditor()
    policy = (
        "apiVersion: security.istio.io/v1beta1\n"
        "kind: AuthorizationPolicy\n"
        "spec:\n"
        '  rules: [{}]\n'
        '  principals: ["*"]\n'
        '  namespaces: ["*"]\n'
    )
    findings = auditor.scan_text(policy, "authz.yaml")
    assert [f.rule_id for f in findings] == ["MESH-002", "MESH-002", "MESH-002"]


def test_detects_exposed_envoy_admin_interface() -> None:
    auditor = ServiceMeshAuditor()
    envoy = (
        "admin:\n"
        "  address:\n"
        "    socket_address:\n"
        "      address: 0.0.0.0 # admin\n"
        "      port_value: 9901\n"
    )
    findings = auditor.scan_text(envoy, "envoy.yaml")
    assert [f.rule_id for f in findings] == ["MESH-003", "MESH-003"]


def test_detects_unrestricted_outbound_egress_allow_any() -> None:
    auditor = ServiceMeshAuditor()
    mesh_cfg = "meshConfig:\n  outboundTrafficPolicy:\n    mode: ALLOW_ANY\n"
    findings = auditor.scan_text(mesh_cfg, "istio-operator.yaml")
    assert [f.rule_id for f in findings] == ["MESH-004"]
    assert findings[0].severity == "high"


def test_detects_disabled_sidecar_tls_verify_and_weak_tls_version() -> None:
    auditor = ServiceMeshAuditor()
    cfg = (
        "insecureSkipVerify: true\n"
        "allow_expired_certificate: true\n"
        "tls_minimum_protocol_version: TLSv1_0\n"
        "minProtocolVersion: TLSV1_1\n"
    )
    findings = auditor.scan_text(cfg, "destination-rule.yaml")
    assert len(findings) == 4
    assert all(f.rule_id == "MESH-005" for f in findings)


def test_detects_sidecar_injection_bypass_and_disabled_access_logs() -> None:
    auditor = ServiceMeshAuditor()
    manifest = (
        "annotations:\n"
        '  sidecar.istio.io/inject: "false"\n'
        '  linkerd.io/inject: disabled\n'
        'accessLogFile: ""\n'
    )
    findings = auditor.scan_text(manifest, "deployment.yaml")
    assert [f.rule_id for f in findings] == ["MESH-006", "MESH-006", "MESH-006"]
    assert all(f.severity == "medium" for f in findings)


def test_clean_strict_zero_trust_mesh_produces_grade_a(tmp_path: Path) -> None:
    (tmp_path / "peer-auth.yaml").write_text(
        "apiVersion: security.istio.io/v1beta1\n"
        "kind: PeerAuthentication\n"
        "spec:\n"
        "  mtls:\n"
        "    mode: STRICT\n",
        encoding="utf-8",
    )
    (tmp_path / "mesh.yaml").write_text(
        "outboundTrafficPolicy:\n"
        "  mode: REGISTRY_ONLY\n"
        "accessLogFile: /dev/stdout\n"
        "tls_minimum_protocol_version: TLSv1_3\n",
        encoding="utf-8",
    )
    (tmp_path / "consul.hcl").write_text(
        "verify_incoming = true\n"
        "verify_outgoing = true\n"
        "verify_server_hostname = true\n",
        encoding="utf-8",
    )
    report = run_service_mesh_audit(tmp_path)
    assert report.files_scanned == 3
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No service mesh or east-west mTLS security issues detected." in report.to_markdown()


def test_skips_oversized_files_and_ignored_directories(tmp_path: Path) -> None:
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "mesh.yaml").write_text("mode: PERMISSIVE\n", encoding="utf-8")

    big_file = tmp_path / "huge.yaml"
    big_file.write_text("mode: PERMISSIVE\n" + ("x" * 2048), encoding="utf-8")

    auditor = ServiceMeshAuditor(max_file_bytes=512)
    report = auditor.scan_directory(tmp_path)
    assert report.files_scanned == 0
    assert len(report.skipped_files) == 1
    assert report.findings == []


def test_ignores_comment_lines() -> None:
    auditor = ServiceMeshAuditor()
    cfg = "# mode: PERMISSIVE\n// insecureSkipVerify: true\n"
    assert auditor.scan_text(cfg, "mesh.yaml") == []


def test_report_serialization_json_dict_and_markdown(tmp_path: Path) -> None:
    (tmp_path / "mesh.yaml").write_text(
        'mode: DISABLE\naccessLogFile: ""\n',
        encoding="utf-8",
    )
    report = run_service_mesh_audit(tmp_path)
    data = report.to_dict()
    parsed = json.loads(report.to_json())
    md = report.to_markdown()

    assert data == parsed
    assert data["total_findings"] == 2
    assert data["risk_score"] == 33
    assert data["grade"] == "C"
    assert "MESH-001" in md
    assert "MESH-006" in md
    assert "## Remediation Summary" in md


def test_single_file_audit_entrypoint(tmp_path: Path) -> None:
    target = tmp_path / "istio.yaml"
    target.write_text("mode: ALLOW_ANY\n", encoding="utf-8")
    report = run_service_mesh_audit(target)
    assert report.files_scanned == 1
    assert len(report.findings) == 1
    assert report.grade == "B"


def test_redacts_consul_acl_token_if_on_same_line() -> None:
    auditor = ServiceMeshAuditor()
    tok = "consul_" + "secret_" + "123456"
    line = f'verify_incoming = false # acl_token = "{tok}"\n'
    findings = auditor.scan_text(line, "consul.hcl")
    assert len(findings) == 1
    assert tok not in findings[0].snippet
    assert "[REDACTED]" in findings[0].snippet
