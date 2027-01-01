"""Offline unit tests for RT-73 Serverless, FaaS & Edge Worker Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.serverless_faas_auditor import (
    ServerlessFaaSAuditor,
    audit_serverless_stack,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_detects_all_12_serverless_rules_and_redacts_secrets(tmp_path: Path) -> None:
    fake_jwt_secret = "SlsJwt_" + "77665544332211Qq!"

    _write(
        tmp_path / "serverless.yml",
        (
            "service: billing-api\n"
            "provider:\n"
            "  name: aws\n"
            "  runtime: python3.8\n"
            "  timeout: 900\n"
            "  logRetentionInDays: 0\n"
            "  kmsKeyArn: null\n"
            "  environment:\n"
            f"    JWT_SECRET: {fake_jwt_secret}\n"
            "  iamRoleStatements:\n"
            "    - Effect: Allow\n"
            '      Action: "*"\n'
            '      Resource: "*"\n'
            "functions:\n"
            "  webhook:\n"
            "    handler: handler.lambda_handler\n"
            "    reservedConcurrency: 0\n"
            "    deadLetterConfig: null\n"
            "    url:\n"
            "      AuthType: NONE\n"
            "      cors:\n"
            '        AllowOrigins: ["*"]\n'
        ),
    )

    _write(
        tmp_path / "handler.py",
        (
            "import subprocess\n"
            "import requests\n"
            "def lambda_handler(event, context):\n"
            '    subprocess.run(event["cmd"], shell=True)\n'
            '    resp = requests.get(event["callback_url"])\n'
            '    with open("/tmp/session_token.txt", "w") as fh:\n'
            '        fh.write(event["token"])\n'
            "    return resp.status_code\n"
        ),
    )

    report = audit_serverless_stack(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"SLS-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}"
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.scanned_files == 2

    all_evidence = "\n".join(f.evidence for f in report.findings)
    assert fake_jwt_secret not in all_evidence
    assert "[REDACTED]" in all_evidence


def test_hardened_serverless_stack_produces_zero_findings(tmp_path: Path) -> None:
    _write(
        tmp_path / "serverless.yml",
        (
            "service: billing-api\n"
            "provider:\n"
            "  name: aws\n"
            "  runtime: python3.12\n"
            "  timeout: 15\n"
            "  logRetentionInDays: 90\n"
            "  Tracing: Active\n"
            "  kmsKeyArn: arn:aws:kms:us-east-1:123456789012:key/example\n"
            "  environment:\n"
            "    JWT_SECRET: ${ssm:/prod/billing/jwt_secret}\n"
            "  iamRoleStatements:\n"
            "    - Effect: Allow\n"
            '      Action: ["dynamodb:GetItem"]\n'
            "      Resource: arn:aws:dynamodb:us-east-1:123456789012:table/invoices\n"
            "functions:\n"
            "  webhook:\n"
            "    handler: handler.lambda_handler\n"
            "    reservedConcurrency: 25\n"
            "    dlq_enabled: true\n"
            "    url:\n"
            "      AuthType: AWS_IAM\n"
            "      cors:\n"
            '        AllowOrigins: ["https://app.example.com"]\n'
        ),
    )

    _write(
        tmp_path / "handler.py",
        (
            "def lambda_handler(event, context):\n"
            '    return {"statusCode": 200, "body": "ok"}\n'
        ),
    )

    report = ServerlessFaaSAuditor().audit_directory(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"


def test_sarif_and_markdown_export_structure(tmp_path: Path) -> None:
    _write(
        tmp_path / "function.json",
        (
            "{\n"
            '  "bindings": [\n'
            '    { "authLevel": "anonymous", "type": "httpTrigger" }\n'
            "  ]\n"
            "}\n"
        ),
    )

    report = audit_serverless_stack(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "SLS-002"

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cyber-audit-agent/serverless-faas-auditor"
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "SLS-002"

    md = report.to_markdown()
    assert "# Serverless, FaaS & Edge Worker Security Audit Report" in md
    assert "SLS-002" in md
    as_dict = report.to_dict()
    assert as_dict["risk_score"] == 25
    assert as_dict["grade"] == "C"
