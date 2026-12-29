import json
from pathlib import Path

from redteam_cloud_iam import (
    audit_aws_iam_policy,
    audit_azure_rbac_role,
    audit_gcp_iam_policy,
    audit_iam_path,
    audit_k8s_rbac,
)


def test_aws_wildcard_and_privesc_detection():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AdminAll",
                "Effect": "Allow",
                "Action": "*",
                "Resource": "*",
            },
            {
                "Sid": "PassRoleLambda",
                "Effect": "Allow",
                "Action": ["iam:PassRole", "lambda:CreateFunction", "iam:AttachUserPolicy"],
                "Resource": "*",
            },
        ],
    }
    findings = audit_aws_iam_policy(policy, source="aws.json")
    rule_ids = {f.rule_id for f in findings}
    assert "IAM-AWS-001" in rule_ids
    assert "IAM-AWS-007" in rule_ids
    assert "IAM-AWS-009" in rule_ids
    assert any(f.severity == "CRITICAL" for f in findings)


def test_aws_public_principal_and_missing_mfa():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PublicAssume",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole",
                "Resource": "*",
            }
        ],
    }
    findings = audit_aws_iam_policy(policy, source="trust.json")
    rule_ids = {f.rule_id for f in findings}
    assert "IAM-AWS-004" in rule_ids
    assert "IAM-AWS-006" in rule_ids
    assert "IAM-AWS-008" in rule_ids


def test_aws_least_privilege_policy_is_clean():
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ReadSingleBucket",
                "Effect": "Allow",
                "Action": ["s3:GetObject"],
                "Resource": ["arn:aws:s3:::my-audit-bucket/reports/*"],
            }
        ],
    }
    findings = audit_aws_iam_policy(policy, source="good.json")
    assert findings == []


def test_gcp_public_and_primitive_roles():
    policy = {
        "bindings": [
            {"role": "roles/owner", "members": ["user:admin@example.com"]},
            {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
        ]
    }
    findings = audit_gcp_iam_policy(policy, source="gcp.json")
    rule_ids = {f.rule_id for f in findings}
    assert "IAM-GCP-001" in rule_ids
    assert "IAM-GCP-002" in rule_ids


def test_azure_wildcard_and_root_scope():
    role_def = {
        "properties": {
            "roleName": "OverBroadCustom",
            "permissions": [{"actions": ["*"], "dataActions": []}],
            "assignableScopes": ["/"],
        }
    }
    findings = audit_azure_rbac_role(role_def, source="azure.json")
    rule_ids = {f.rule_id for f in findings}
    assert "IAM-AZ-001" in rule_ids
    assert "IAM-AZ-002" in rule_ids


def test_k8s_cluster_role_and_anonymous_binding():
    cluster_role = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRole",
        "metadata": {"name": "dev-admin"},
        "rules": [
            {"apiGroups": ["*"], "resources": ["*"], "verbs": ["*"]},
            {"apiGroups": [""], "resources": ["secrets", "pods/exec"], "verbs": ["get", "impersonate"]},
        ],
    }
    binding = {
        "apiVersion": "rbac.authorization.k8s.io/v1",
        "kind": "ClusterRoleBinding",
        "metadata": {"name": "anon-admin"},
        "roleRef": {"kind": "ClusterRole", "name": "cluster-admin"},
        "subjects": [{"kind": "Group", "name": "system:unauthenticated"}],
    }
    f_role = audit_k8s_rbac(cluster_role, source="role.yaml")
    f_bind = audit_k8s_rbac(binding, source="binding.yaml")
    assert {"IAM-K8S-001", "IAM-K8S-002", "IAM-K8S-003"}.issubset({f.rule_id for f in f_role})
    assert {"IAM-K8S-004", "IAM-K8S-005"}.issubset({f.rule_id for f in f_bind})


def test_audit_iam_path_directory_scan(tmp_path: Path):
    (tmp_path / "aws.json").write_text(
        json.dumps(
            {
                "Statement": [
                    {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}
                ]
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "non_iam.json").write_text(json.dumps({"hello": "world"}), encoding="utf-8")
    (tmp_path / "gcp.json").write_text(
        json.dumps({"bindings": [{"role": "roles/editor", "members": ["allAuthenticatedUsers"]}]}),
        encoding="utf-8",
    )
    report = audit_iam_path(tmp_path)
    assert report.files_scanned == 2
    assert report.provider_counts == {"aws": 1, "gcp": 1}
    assert report.zero_trust_score < 100
    assert report.risk_grade in ("C", "D", "F")
    data = report.to_dict()
    assert data["severity_counts"]["CRITICAL"] >= 1


def test_audit_iam_path_missing_target():
    report = audit_iam_path("/nonexistent/path/for_iam_audit")
    assert report.files_scanned == 0
    assert len(report.errors) == 1
