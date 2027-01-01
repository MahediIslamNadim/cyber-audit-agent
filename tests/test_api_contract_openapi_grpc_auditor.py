"""Offline pytest suite for RT-78 OpenAPI, Swagger & gRPC API Contract Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.api_contract_openapi_grpc_auditor import (
    ApiContractOpenApiGrpcAuditor,
    audit_api_contracts,
)


def test_vulnerable_openapi_and_proto_detect_all_12_rules_and_redact_secrets(
    tmp_path: Path,
) -> None:
    # Construct synthetic token dynamically to avoid static secret scanners
    synthetic_token = "api_live_" + ("a1b2c3d4" * 3)

    openapi_yaml = "\n".join(
        [
            "openapi: 3.0.3",
            "info:",
            "  title: Vulnerable Demo API",
            "  version: 1.0.0",
            "servers:",
            "  - url: http://api.vulnerable.example.com/v1",  # API-001
            "paths:",
            "  /debug/pprof:",  # API-009
            "    get:",
            "      security: []",  # API-002
            "      parameters:",
            "        - name: api_key",
            "          in: query",  # API-003
            "          schema:",
            "            type: string",
            f'            example: "{synthetic_token}"',  # API-007
            "      requestBody:",
            "        content:",
            '          "*/*":',  # API-010
            "            schema:",
            "              type: object",
            "              additionalProperties: true",  # API-006
            "      responses:",
            "        '200':",
            "          description: OK",
            "          headers:",
            "            Access-Control-Allow-Origin:",  # API-011
            "              schema:",
            "                type: string",
            '                example: "*"',
            "components:",
            "  securitySchemes:",
            "    BasicAuth:",
            "      type: http",
            "      scheme: basic",  # API-005
            "    LegacyOAuth:",
            "      type: oauth2",
            "      flows:",
            "        implicit:",  # API-004
            "          authorizationUrl: https://auth.example.com/authorize",
            "          scopes: {}",
            "  schemas:",
            "    UserResponse:",
            "      type: object",
            "      properties:",
            "        password_hash:",  # API-008
            "          type: string",
        ]
    )
    (tmp_path / "openapi.yaml").write_text(openapi_yaml, encoding="utf-8")

    proto_file = "\n".join(
        [
            'syntax = "proto2";',  # API-012
            "package admin.v1;",
            "service AdminService {",
            "  rpc RunCommand(CmdRequest) returns (CmdResponse);",  # API-012
            "}",
            "message CmdResponse {",
            "  optional string private_key = 1;",  # API-008
            "}",
        ]
    )
    (tmp_path / "admin.proto").write_text(proto_file, encoding="utf-8")

    report = audit_api_contracts(tmp_path)
    detected_rules = {f.rule_id for f in report.findings}

    expected_rules = {f"API-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(detected_rules), (
        f"Missing rules: {sorted(expected_rules - detected_rules)}"
    )
    assert report.scanned_files == 2
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.summary_by_severity.get("CRITICAL", 0) >= 2

    # Verify raw synthetic token is redacted in evidence
    api007 = [f for f in report.findings if f.rule_id == "API-007"]
    assert api007
    for finding in api007:
        assert synthetic_token not in finding.evidence
        assert "[REDACTED]" in finding.evidence


def test_hardened_openapi_and_proto_return_zero_findings(tmp_path: Path) -> None:
    hardened_openapi = "\n".join(
        [
            "openapi: 3.1.0",
            "info:",
            "  title: Hardened Payment API",
            "  version: 2.0.0",
            "servers:",
            "  - url: https://api.secure.example.com/v2",
            "  - url: http://localhost:8080/v2",
            "security:",
            "  - OAuth2PKCE: [orders:read]",
            "paths:",
            "  /v2/orders:",
            "    post:",
            "      requestBody:",
            "        content:",
            "          application/json:",
            "            schema:",
            "              type: object",
            "              additionalProperties: false",
            "      responses:",
            "        '200':",
            "          description: Order created",
            "          headers:",
            "            Access-Control-Allow-Origin:",
            "              schema:",
            "                type: string",
            '                example: "https://app.secure.example.com"',
            "components:",
            "  securitySchemes:",
            "    OAuth2PKCE:",
            "      type: oauth2",
            "      flows:",
            "        authorizationCode:",
            "          authorizationUrl: https://auth.secure.example.com/authorize",
            "          tokenUrl: https://auth.secure.example.com/token",
            "          scopes:",
            "            orders:read: Read orders",
        ]
    )
    (tmp_path / "openapi.yaml").write_text(hardened_openapi, encoding="utf-8")

    hardened_proto = "\n".join(
        [
            'syntax = "proto3";',
            "// rpc Exec(Req) returns (Res); (commented out)",
            "package orders.v2;",
            "service OrderService {",
            "  rpc GetOrder(GetOrderRequest) returns (GetOrderResponse);",
            "}",
            "message GetOrderResponse {",
            "  string order_id = 1;",
            "}",
        ]
    )
    (tmp_path / "orders.proto").write_text(hardened_proto, encoding="utf-8")

    # Non-API YAML file should be skipped cleanly
    (tmp_path / "config.yaml").write_text("service:\n  port: 8080\n", encoding="utf-8")

    report = audit_api_contracts(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No API contract security findings detected." in report.to_markdown()


def test_exports_sarif_markdown_dict_and_single_file_audit(tmp_path: Path) -> None:
    proto_file = tmp_path / "legacy.proto"
    proto_file.write_text(
        'syntax = "proto2";\npackage legacy;\n',
        encoding="utf-8",
    )

    auditor = ApiContractOpenApiGrpcAuditor()
    report = auditor.audit_directory(proto_file)

    assert report.scanned_files == 1
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "API-012"

    as_dict = report.to_dict()
    assert as_dict["risk_score"] == 15
    assert as_dict["grade"] == "B"

    md = report.to_markdown()
    assert "# OpenAPI, Swagger & gRPC API Contract Security Audit Report (RT-78)" in md
    assert "`API-012`" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert (
        run["tool"]["driver"]["name"]
        == "cyber-audit-agent/api-contract-openapi-grpc-auditor"
    )
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert run["results"][0]["ruleId"] == "API-012"
    assert run["results"][0]["level"] == "error"
    assert "primaryLocationLineHash" in run["results"][0]["partialFingerprints"]
