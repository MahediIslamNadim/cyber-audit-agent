"""Offline unit tests for RT-69 Zero-Trust Service Mesh, mTLS & East-West Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.service_mesh_mtls_auditor import (
    ServiceMeshMTLSAuditor,
    audit_service_mesh,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_detects_all_12_service_mesh_rules(tmp_path: Path) -> None:
    _write(
        tmp_path / "istio-security.yaml",
        (
            "apiVersion: security.istio.io/v1beta1\n"
            "kind: PeerAuthentication\n"
            "spec:\n"
            "  mtls:\n"
            "    mode: PERMISSIVE\n"
            "---\n"
            "apiVersion: security.istio.io/v1beta1\n"
            "kind: AuthorizationPolicy\n"
            "spec:\n"
            "  action: ALLOW\n"
            "  rules:\n"
            "    - from:\n"
            "        - source:\n"
            '            principals: ["*"]\n'
            "---\n"
            "apiVersion: security.istio.io/v1beta1\n"
            "kind: RequestAuthentication\n"
            "spec:\n"
            "  jwtRules:\n"
            "    - issuer: https://auth.example.com\n"
            "      jwksUri: http://auth.example.com/.well-known/jwks.json\n"
        ),
    )

    _write(
        tmp_path / "istio-networking.yaml",
        (
            "apiVersion: networking.istio.io/v1beta1\n"
            "kind: Gateway\n"
            "spec:\n"
            "  servers:\n"
            "    - port:\n"
            "        number: 80\n"
            "        protocol: HTTP\n"
            "      tls:\n"
            "        httpsRedirect: false\n"
            "        minProtocolVersion: TLSV1_0\n"
            "---\n"
            "apiVersion: networking.istio.io/v1beta1\n"
            "kind: VirtualService\n"
            "spec:\n"
            "  http:\n"
            "    - timeout: 0s\n"
            "      corsPolicy:\n"
            "        allowOrigins:\n"
            '          - exact: "*"\n'
            "---\n"
            "apiVersion: networking.istio.io/v1beta1\n"
            "kind: DestinationRule\n"
            "spec:\n"
            "  trafficPolicy:\n"
            "    tls:\n"
            "      insecureSkipVerify: true\n"
            "    connectionPool:\n"
            "      tcp:\n"
            "        maxConnections: 0\n"
        ),
    )

    _write(
        tmp_path / "istio-envoyfilter.yaml",
        (
            "apiVersion: networking.istio.io/v1alpha3\n"
            "kind: EnvoyFilter\n"
            "spec:\n"
            "  configPatches:\n"
            "    - patch:\n"
            "        value:\n"
            "          inlineCode: |\n"
            '            os.execute("id")\n'
        ),
    )

    _write(
        tmp_path / "envoy.yaml",
        (
            "admin:\n"
            "  address:\n"
            "    socket_address:\n"
            "      address: 0.0.0.0\n"
            "      port_value: 9901\n"
        ),
    )

    _write(
        tmp_path / "istio-meshconfig.yaml",
        (
            "meshConfig:\n"
            '  accessLogFile: ""\n'
            "  outboundTrafficPolicy:\n"
            "    mode: ALLOW_ANY\n"
        ),
    )

    report = audit_service_mesh(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"MESH-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}"
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.scanned_files == 5


def test_hardened_service_mesh_produces_zero_findings(tmp_path: Path) -> None:
    _write(
        tmp_path / "istio-hardened.yaml",
        (
            "apiVersion: security.istio.io/v1beta1\n"
            "kind: PeerAuthentication\n"
            "spec:\n"
            "  mtls:\n"
            "    mode: STRICT\n"
            "---\n"
            "apiVersion: security.istio.io/v1beta1\n"
            "kind: AuthorizationPolicy\n"
            "spec:\n"
            "  action: ALLOW\n"
            "  rules:\n"
            "    - from:\n"
            "        - source:\n"
            '            principals: ["cluster.local/ns/prod/sa/api-gateway"]\n'
            "---\n"
            "apiVersion: security.istio.io/v1beta1\n"
            "kind: RequestAuthentication\n"
            "spec:\n"
            "  jwtRules:\n"
            "    - issuer: https://auth.example.com\n"
            "      jwksUri: https://auth.example.com/.well-known/jwks.json\n"
            "---\n"
            "apiVersion: networking.istio.io/v1beta1\n"
            "kind: Gateway\n"
            "spec:\n"
            "  servers:\n"
            "    - port:\n"
            "        number: 443\n"
            "        protocol: HTTPS\n"
            "      tls:\n"
            "        httpsRedirect: true\n"
            "        minProtocolVersion: TLSV1_3\n"
            "---\n"
            "apiVersion: networking.istio.io/v1beta1\n"
            "kind: VirtualService\n"
            "spec:\n"
            "  http:\n"
            "    - timeout: 15s\n"
            "      corsPolicy:\n"
            "        allowOrigins:\n"
            '          - exact: "https://app.example.com"\n'
            "---\n"
            "meshConfig:\n"
            "  accessLogFile: /dev/stdout\n"
            "  outboundTrafficPolicy:\n"
            "    mode: REGISTRY_ONLY\n"
        ),
    )

    _write(
        tmp_path / "envoy.yaml",
        (
            "admin:\n"
            "  address:\n"
            "    socket_address:\n"
            "      address: 127.0.0.1\n"
            "      port_value: 9901\n"
        ),
    )

    report = ServiceMeshMTLSAuditor().audit_directory(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"


def test_sarif_and_markdown_export_structure(tmp_path: Path) -> None:
    _write(
        tmp_path / "istio-peerauth.yaml",
        (
            "apiVersion: security.istio.io/v1beta1\n"
            "kind: PeerAuthentication\n"
            "spec:\n"
            "  mtls:\n"
            "    mode: DISABLE\n"
        ),
    )

    report = audit_service_mesh(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "MESH-001"

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cyber-audit-agent/service-mesh-mtls-auditor"
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "MESH-001"

    md = report.to_markdown()
    assert "# Zero-Trust Service Mesh, mTLS & East-West Security Audit Report" in md
    assert "MESH-001" in md
    as_dict = report.to_dict()
    assert as_dict["risk_score"] == 25
    assert as_dict["grade"] == "C"
