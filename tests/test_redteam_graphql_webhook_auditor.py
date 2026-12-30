"""Unit tests for RT-27 GraphQL, gRPC & Webhook Security Auditor."""

from pathlib import Path

from redteam_graphql_webhook_auditor import (
    audit_graphql_webhook_directory,
    scan_graphql_webhook_source,
)


def test_detects_graphql_introspection_missing_limits_and_insecure_grpc():
    vulnerable_py = """
    import grpc
    from strawberry.fastapi import GraphQLRouter

    graphql_app = GraphQLRouter(schema, graphiql=True)
    channel = grpc.insecure_channel("internal-svc:50051")
    """
    findings = scan_graphql_webhook_source(vulnerable_py, file_path="api.py")
    rule_ids = {f.rule_id for f in findings}

    assert "GQL-001" in rule_ids
    assert "GQL-002" in rule_ids
    assert "WHK-003" in rule_ids


def test_detects_unverified_webhook_and_timing_unsafe_signature():
    unverified_webhook = """
    @app.post("/api/github/webhook")
    async def handle_webhook(payload: dict):
        return {"received": True}
    """
    findings_unverified = scan_graphql_webhook_source(
        unverified_webhook, file_path="webhooks.py"
    )
    assert [f.rule_id for f in findings_unverified] == ["WHK-001"]

    timing_unsafe = """
    def verify_signature(expected_sig: str, header_sig: str) -> bool:
        if expected_sig == header_sig:
            return True
        return False
    """
    findings_timing = scan_graphql_webhook_source(
        timing_unsafe, file_path="verify.py"
    )
    assert [f.rule_id for f in findings_timing] == ["WHK-002"]


def test_detects_unauthenticated_graphql_schema_mutations():
    schema_bad = """
    type Query {
        health: String
    }

    type Mutation {
        deleteUser(id: ID!): Boolean
    }
    """
    findings_bad = scan_graphql_webhook_source(schema_bad, file_path="schema.graphql")
    assert [f.rule_id for f in findings_bad] == ["GQL-003"]

    schema_safe = """
    type Mutation {
        deleteUser(id: ID!): Boolean @auth(requires: ADMIN)
    }
    """
    findings_safe = scan_graphql_webhook_source(schema_safe, file_path="schema.graphql")
    assert findings_safe == []


def test_hardened_code_produces_zero_findings():
    hardened_py = """
    import hmac
    import grpc
    from strawberry.fastapi import GraphQLRouter

    # graphiql=True (comment ignored)
    graphql_app = GraphQLRouter(schema, graphiql=False, validation_rules=[DepthLimit(5)])
    channel = grpc.secure_channel("internal-svc:50051", grpc.ssl_channel_credentials())

    @app.post("/api/webhook")
    async def webhook_receiver(body: bytes, sig: str):
        expected = compute_hmac(body)
        if not hmac.compare_digest(expected, sig):
            raise ValueError("Invalid signature")
        return {"ok": True}
    """
    assert scan_graphql_webhook_source(hardened_py, file_path="secure.py") == []


def test_directory_audit_scoring_ignored_dirs_and_missing_path(tmp_path: Path):
    (tmp_path / "schema.gql").write_text(
        "type Mutation { promoteAdmin(id: ID!): Boolean }\n", encoding="utf-8"
    )
    (tmp_path / "server.js").write_text(
        "const s = new ApolloServer({ schema, introspection: true });\n",
        encoding="utf-8",
    )
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dep.js").write_text(
        "credentials.createInsecure();\n", encoding="utf-8"
    )
    (tmp_path / "big.py").write_text("x" * 2048, encoding="utf-8")

    report = audit_graphql_webhook_directory(tmp_path, max_file_bytes=1024)
    assert report.scanned_files == 2
    assert len(report.errors) == 1
    assert "Skipped oversized file" in report.errors[0]
    assert report.severity_counts()["HIGH"] == 3
    assert report.posture_score == 58
    assert report.risk_grade == "D"
    assert "GQL-003" in report.to_markdown()
    assert report.to_dict()["risk_grade"] == "D"

    missing_report = audit_graphql_webhook_directory(tmp_path / "nope")
    assert missing_report.scanned_files == 0
    assert missing_report.posture_score == 100
    assert len(missing_report.errors) == 1
