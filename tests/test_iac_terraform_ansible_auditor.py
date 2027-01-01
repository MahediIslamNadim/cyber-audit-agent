"""Offline pytest suite for RT-77 Infrastructure-as-Code Security Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.iac_terraform_ansible_auditor import (
    IaCTerraformAnsibleAuditor,
    audit_iac_repository,
)


def test_vulnerable_iac_detects_all_12_rules_and_redacts_secrets(
    tmp_path: Path,
) -> None:
    # Construct synthetic secrets dynamically to avoid static secret scanners
    synthetic_db_pw = "iac_rds_" + ("q1w2e3r4" * 2)
    synthetic_become_pw = "ans_sudo_" + ("z9x8c7v6" * 2)

    main_tf = "\n".join(
        [
            'terraform {',
            '  backend "s3" {',
            '    bucket  = "my-state-bucket"',
            "    encrypt = false",  # IAC-005
            "  }",
            "}",
            'resource "aws_security_group" "open_ssh" {',
            "  ingress {",
            "    from_port   = 22",
            "    to_port     = 22",
            '    cidr_blocks = ["0.0.0.0/0"]',  # IAC-001
            "  }",
            "}",
            'resource "aws_db_instance" "prod" {',
            "  storage_encrypted   = false",  # IAC-002
            "  publicly_accessible = true",  # IAC-003
            "  deletion_protection = false",  # IAC-007
            f'  password            = "{synthetic_db_pw}"',  # IAC-009
            "}",
            'resource "aws_instance" "web" {',
            "  metadata_options {",
            '    http_tokens = "optional"',  # IAC-004
            "  }",
            "}",
            'resource "aws_iam_policy" "admin" {',
            '  policy = jsonencode({ Statement = [{ Action = "*", Resource = "*" }] })',
            "}",
            'data "aws_iam_policy_document" "wild" {',
            "  statement {",
            '    actions = ["*"]',  # IAC-006
            "  }",
            "}",
            'resource "aws_lb_listener" "legacy" {',
            '  ssl_policy = "ELBSecurityPolicy-2016-08"',  # IAC-011
            "}",
            'resource "aws_kms_key" "app" {',
            "  enable_key_rotation = false",  # IAC-012
            "}",
        ]
    )
    (tmp_path / "main.tf").write_text(main_tf, encoding="utf-8")

    ansible_playbook = "\n".join(
        [
            "- hosts: webservers",
            "  vars:",
            f'    ansible_become_pass: "{synthetic_become_pw}"',  # IAC-009
            "  tasks:",
            "    - name: Fetch remote config without TLS verification",
            "      uri:",
            "        url: https://internal.example.local/config",
            "        validate_certs: false",  # IAC-008
            "    - name: Bootstrap agent via curl pipe",
            "      shell: curl -fsSL https://get.example.net/agent.sh | sh",  # IAC-010
        ]
    )
    (tmp_path / "playbook.yml").write_text(ansible_playbook, encoding="utf-8")

    report = audit_iac_repository(tmp_path)
    detected_rules = {f.rule_id for f in report.findings}

    expected_rules = {f"IAC-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(detected_rules), (
        f"Missing rules: {sorted(expected_rules - detected_rules)}"
    )
    assert report.scanned_files == 2
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.summary_by_severity.get("CRITICAL", 0) >= 4

    # Verify raw secrets are redacted in evidence
    iac009 = [f for f in report.findings if f.rule_id == "IAC-009"]
    assert len(iac009) == 2
    for finding in iac009:
        assert synthetic_db_pw not in finding.evidence
        assert synthetic_become_pw not in finding.evidence
        assert "[REDACTED]" in finding.evidence


def test_hardened_iac_baseline_returns_zero_findings(tmp_path: Path) -> None:
    hardened_tf = "\n".join(
        [
            "# cidr_blocks = [\"0.0.0.0/0\"] (commented out)",
            'terraform {',
            '  backend "s3" {',
            '    bucket  = "secure-state-bucket"',
            "    encrypt = true",
            "  }",
            "}",
            'resource "aws_security_group" "private_app" {',
            "  ingress {",
            '    cidr_blocks = ["10.0.10.0/24"]',
            "  }",
            "}",
            'resource "aws_db_instance" "prod" {',
            "  storage_encrypted   = true",
            "  publicly_accessible = false",
            "  deletion_protection = true",
            "  password            = var.db_password",
            "}",
            'resource "aws_instance" "web" {',
            "  metadata_options {",
            '    http_tokens = "required"',
            "  }",
            "}",
            'resource "aws_kms_key" "app" {',
            "  enable_key_rotation = true",
            "}",
            'resource "aws_cloudfront_distribution" "cdn" {',
            '  viewer_protocol_policy = "redirect-to-https"',
            "}",
        ]
    )
    (tmp_path / "secure.tf").write_text(hardened_tf, encoding="utf-8")

    # Unrelated YAML should be skipped cleanly
    (tmp_path / "settings.yml").write_text("theme: dark\nlocale: en\n", encoding="utf-8")

    report = audit_iac_repository(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No Infrastructure-as-Code security findings detected." in report.to_markdown()


def test_exports_sarif_markdown_dict_and_tracked_tfstate(tmp_path: Path) -> None:
    tfstate = tmp_path / "terraform.tfstate"
    tfstate.write_text('{"version": 4, "resources": []}', encoding="utf-8")

    auditor = IaCTerraformAnsibleAuditor()
    report = auditor.audit_directory(tfstate)

    assert report.scanned_files == 1
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "IAC-005"

    as_dict = report.to_dict()
    assert as_dict["risk_score"] == 15
    assert as_dict["grade"] == "B"

    md = report.to_markdown()
    assert "# Infrastructure-as-Code (IaC) Security Audit Report (RT-77)" in md
    assert "`IAC-005`" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cyber-audit-agent/iac-terraform-ansible-auditor"
    assert len(run["tool"]["driver"]["rules"]) == 1
    assert run["results"][0]["ruleId"] == "IAC-005"
    assert run["results"][0]["level"] == "error"
    assert "primaryLocationLineHash" in run["results"][0]["partialFingerprints"]
