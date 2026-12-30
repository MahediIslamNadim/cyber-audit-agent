"""Unit tests for RT-47 Multi-Tenant Isolation, RLS & BOLA/IDOR Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_multitenant_idor_auditor import (
    MultiTenantIDORAuditReport,
    MultiTenantIDORSecurityAuditor,
    redact_secrets,
    run_multitenant_idor_audit,
)


class TestRuleMT001DirectObjectLookup:
    def test_detects_unscoped_direct_object_lookups(self) -> None:
        code = (
            "invoice = Invoice.objects.get(id=invoice_id)\n"
            "const doc = await Document.findById(req.params.id);\n"
            "const item = await prisma.order.findUnique({ where: { id: req.params.orderId } });\n"
        )
        auditor = MultiTenantIDORSecurityAuditor()
        findings = auditor.scan_text(code, "views.py")
        mt001 = [f for f in findings if f.rule_id == "MT-001"]
        assert len(mt001) == 3
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-639" for f in mt001)

    def test_allows_tenant_scoped_lookup(self) -> None:
        code = (
            "invoice = Invoice.objects.get(id=invoice_id, tenant_id=current_user.tenant_id)\n"
        )
        auditor = MultiTenantIDORSecurityAuditor()
        findings = auditor.scan_text(code, "safe_views.py")
        assert [f for f in findings if f.rule_id == "MT-001"] == []


class TestRuleMT002PostgresRLS:
    def test_detects_disabled_rls_and_permissive_policies(self) -> None:
        sql = (
            "ALTER TABLE invoices DISABLE ROW LEVEL SECURITY;\n"
            "ALTER ROLE app_user BYPASSRLS;\n"
            "SET row_security = off;\n"
            "CREATE POLICY allow_all ON invoices USING (true);\n"
        )
        auditor = MultiTenantIDORSecurityAuditor()
        findings = auditor.scan_text(sql, "schema.sql")
        mt002 = [f for f in findings if f.rule_id == "MT-002"]
        assert len(mt002) == 4
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-284" for f in mt002)

    def test_allows_enforced_tenant_rls_policy(self) -> None:
        sql = (
            "ALTER TABLE invoices ENABLE ROW LEVEL SECURITY;\n"
            "ALTER TABLE invoices FORCE ROW LEVEL SECURITY;\n"
            "CREATE POLICY tenant_iso ON invoices USING (tenant_id = current_setting('app.tenant_id')::uuid);\n"
        )
        auditor = MultiTenantIDORSecurityAuditor()
        findings = auditor.scan_text(sql, "safe_schema.sql")
        assert [f for f in findings if f.rule_id == "MT-002"] == []


class TestRuleMT003ClientTenantTrust:
    def test_detects_client_supplied_tenant_headers_and_params(self) -> None:
        code = (
            'tid = request.headers.get("X-Tenant-ID")\n'
            'const org = req.headers["x-org-id"];\n'
            'tenant = request.args.get("tenant_id")\n'
            "const t = req.body.tenantId;\n"
        )
        auditor = MultiTenantIDORSecurityAuditor()
        findings = auditor.scan_text(code, "middleware.py")
        mt003 = [f for f in findings if f.rule_id == "MT-003"]
        assert len(mt003) == 4
        assert all(f.severity == "CRITICAL" and f.cwe == "CWE-284" for f in mt003)


class TestRuleMT004MassAssignment:
    def test_detects_unfiltered_mass_assignment(self) -> None:
        code = (
            "user = User(**request.json)\n"
            "await User.findByIdAndUpdate(id, req.body);\n"
            'fields = "__all__"\n'
            "exclude = []\n"
        )
        auditor = MultiTenantIDORSecurityAuditor()
        findings = auditor.scan_text(code, "serializers.py")
        mt004 = [f for f in findings if f.rule_id == "MT-004"]
        assert len(mt004) == 4
        assert all(f.severity == "HIGH" and f.cwe == "CWE-915" for f in mt004)


class TestRuleMT005TenantBypass:
    def test_detects_tenant_isolation_bypass_flags(self) -> None:
        cfg = (
            "DISABLE_TENANT_ISOLATION=true\n"
            "SKIP_TENANT_CHECK=1\n"
            'config = {"tenant_isolation": false}\n'
        )
        auditor = MultiTenantIDORSecurityAuditor()
        findings = auditor.scan_text(cfg, ".env")
        mt005 = [f for f in findings if f.rule_id == "MT-005"]
        assert len(mt005) == 3
        assert all(f.severity == "HIGH" and f.cwe == "CWE-668" for f in mt005)


class TestRuleMT006RBACFailOpen:
    def test_detects_fail_open_rbac_and_admin_default_role(self) -> None:
        code = (
            "rbac_enabled = False\n"
            'default_role = "admin"\n'
            "permission_classes = [AllowAny]\n"
            "if not role: return True\n"
        )
        auditor = MultiTenantIDORSecurityAuditor()
        findings = auditor.scan_text(code, "authz.py")
        mt006 = [f for f in findings if f.rule_id == "MT-006"]
        assert len(mt006) == 4
        assert all(f.severity == "HIGH" and f.cwe == "CWE-862" for f in mt006)

    def test_allows_least_privilege_rbac(self) -> None:
        code = (
            "rbac_enabled = True\n"
            'default_role = "viewer"\n'
            "permission_classes = [IsAuthenticated]\n"
            "if not role: return False\n"
        )
        auditor = MultiTenantIDORSecurityAuditor()
        findings = auditor.scan_text(code, "safe_authz.py")
        assert [f for f in findings if f.rule_id == "MT-006"] == []


class TestRedactionDirectoryAndReporting:
    def test_secret_redaction_in_evidence(self) -> None:
        synth_key = "sk_" + "live_5566778899aabbcc"
        line = f'tid = request.headers.get("X-Tenant-ID")  # api_key={synth_key}'
        masked = redact_secrets(line)
        assert synth_key not in masked
        assert "[REDACTED]" in masked

        auditor = MultiTenantIDORSecurityAuditor()
        findings = auditor.scan_text(line, "api.py")
        assert len(findings) == 1
        assert synth_key not in findings[0].evidence

    def test_directory_scan_and_reporting(self, tmp_path: Path) -> None:
        (tmp_path / "schema.sql").write_text(
            "ALTER TABLE orders DISABLE ROW LEVEL SECURITY;\n",
            encoding="utf-8",
        )
        (tmp_path / "authz.py").write_text('default_role = "admin"\n', encoding="utf-8")
        ignored = tmp_path / "node_modules"
        ignored.mkdir()
        (ignored / "bad.js").write_text("const t = req.body.tenantId;\n", encoding="utf-8")

        report = run_multitenant_idor_audit(tmp_path)
        assert isinstance(report, MultiTenantIDORAuditReport)
        assert report.files_scanned == 2
        assert report.risk_score == 40
        assert report.grade == "D"

        parsed = json.loads(report.to_json())
        assert parsed["total_findings"] == 2
        assert parsed["severity_counts"]["CRITICAL"] == 1
        assert parsed["severity_counts"]["HIGH"] == 1

        md = report.to_markdown()
        assert "RT-47 Multi-Tenant Isolation, RLS & BOLA/IDOR Security Audit" in md
        assert "MT-002" in md
        assert "MT-006" in md

    def test_clean_directory_gets_grade_a(self, tmp_path: Path) -> None:
        (tmp_path / "clean.py").write_text('default_role = "viewer"\n', encoding="utf-8")
        report = run_multitenant_idor_audit(tmp_path)
        assert report.risk_score == 0
        assert report.grade == "A"
        assert "No multi-tenant isolation, RLS, or BOLA/IDOR vulnerabilities detected." in report.to_markdown()
