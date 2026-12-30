"""Unit tests for RT-43: Serverless, Edge Function & Cloud Storage Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_serverless_storage_auditor import (
    ServerlessStorageAuditor,
    run_serverless_storage_audit,
)


def test_detects_all_six_serverless_storage_rules_and_redacts_secrets() -> None:
    """Ensure SRV-001 through SRV-006 trigger accurately and secrets are redacted."""
    sample = """
    # Vulnerable S3 + Serverless config
    s3.put_object(Bucket="assets", Key="doc.pdf", ACL="public-read", ServerSideEncryption=None)
    url = s3.generate_presigned_url("get_object", Params={"Bucket": "b"}, ExpiresIn=604800)
    AuthType: NONE
    JWT_SECRET = "SuperSecretWranglerVar999"
    versioning_enabled = false
    """
    auditor = ServerlessStorageAuditor()
    findings = auditor.scan_text(sample, source_name="worker_upload.py")
    rule_ids = {f.rule_id for f in findings}

    assert rule_ids == {"SRV-001", "SRV-002", "SRV-003", "SRV-004", "SRV-005", "SRV-006"}
    sec_finding = next(f for f in findings if f.rule_id == "SRV-005")
    assert "SuperSecretWranglerVar999" not in sec_finding.snippet
    assert "[REDACTED]" in sec_finding.snippet


def test_detects_gcs_signed_url_and_terraform_bucket_flags() -> None:
    """Check GCS multi-day signed URLs, allUsers, and Azure/Terraform flags."""
    tf_and_py = """
    block_public_acls = false
    supports_https_traffic_only = false
    soft_delete_retention_days = 0
    signed = blob.generate_signed_url(expiration=timedelta(days=7))
    """
    auditor = ServerlessStorageAuditor()
    findings = auditor.scan_text(tf_and_py, source_name="storage.tf")
    rule_ids = {f.rule_id for f in findings}

    assert {"SRV-001", "SRV-002", "SRV-004", "SRV-006"}.issubset(rule_ids)


def test_hardened_serverless_and_s3_config_produces_zero_findings() -> None:
    """Hardened S3 private ACL, KMS encryption, short presigned URL, and IAM auth score Grade A."""
    hardened = """
    s3.put_object(Bucket="assets", Key="doc.pdf", ACL="private", ServerSideEncryption="aws:kms")
    url = s3.generate_presigned_url("get_object", Params={"Bucket": "b"}, ExpiresIn=300)
    AuthType: AWS_IAM
    JWT_SECRET = "${ssm:/prod/jwt_secret}"
    block_public_acls = true
    versioning_enabled = true
    supports_https_traffic_only = true
    soft_delete_retention_days = 30
    """
    auditor = ServerlessStorageAuditor()
    findings = auditor.scan_text(hardened, source_name="hardened_s3.py")
    assert findings == []


def test_directory_scan_report_serialization_and_size_limit(tmp_path: Path) -> None:
    """Verify directory scanning, skipping .serverless & oversized files, JSON & Markdown."""
    (tmp_path / "wrangler.toml").write_text(
        'API_SECRET = "HardcodedEdgeSecret12345"\n',
        encoding="utf-8",
    )
    (tmp_path / "serverless.yml").write_text(
        "authorizer: none\nmember: allUsers\n",
        encoding="utf-8",
    )
    ignored = tmp_path / ".serverless"
    ignored.mkdir()
    (ignored / "state.json").write_text('{"AuthType": "NONE"}\n', encoding="utf-8")

    oversized = tmp_path / "huge.json"
    oversized.write_text("s" * 2048, encoding="utf-8")

    auditor = ServerlessStorageAuditor(max_file_bytes=1024)
    report = auditor.scan_directory(tmp_path)

    assert report.files_scanned == 2
    assert report.files_skipped == 1
    assert report.severity_counts["critical"] == 1
    assert report.severity_counts["high"] == 2
    assert report.risk_score == 55
    assert report.grade == "D"

    parsed = json.loads(report.to_json())
    assert parsed["total_findings"] == 3
    assert parsed["grade"] == "D"

    md = report.to_markdown()
    assert "# Serverless, Edge Function & Cloud Storage Security Audit Report" in md
    assert "SRV-001" in md


def test_run_serverless_storage_audit_single_file(tmp_path: Path) -> None:
    """Convenience entrypoint should support auditing a single file directly."""
    target = tmp_path / "clean.toml"
    target.write_text('name = "edge-worker"\n', encoding="utf-8")

    report = run_serverless_storage_audit(target)
    assert report.files_scanned == 1
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No serverless, edge function, or cloud storage vulnerabilities detected." in report.to_markdown()
