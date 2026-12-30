"""Unit tests for RT-40: Payment, Checkout & Financial Business-Logic Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_payment_business_logic_auditor import (
    PaymentBusinessLogicAuditor,
    run_payment_business_logic_audit,
)


def test_detects_all_six_payment_rules_and_redacts_live_keys() -> None:
    """Ensure PAY-001 through PAY-006 trigger accurately and live keys are redacted."""
    fake_live_key = "sk_" + "live_FakeTestKeyValue987654321"
    sample = f"""
    # Vulnerable checkout & payment handler
    order_total = request.json["total"]
    event = stripe.Event.construct_from(payload, stripe.api_key)
    balance = float(user_balance_str)
    charge = stripe.Charge.create(amount=500, idempotency_key=None)
    STRIPE_KEY = "{fake_live_key}"
    allow_negative_quantity = True
    """
    auditor = PaymentBusinessLogicAuditor()
    findings = auditor.scan_text(sample, source_name="checkout.py")
    rule_ids = {f.rule_id for f in findings}

    assert rule_ids == {"PAY-001", "PAY-002", "PAY-003", "PAY-004", "PAY-005", "PAY-006"}
    key_finding = next(f for f in findings if f.rule_id == "PAY-005")
    assert "FakeTestKeyValue987654321" not in key_finding.snippet
    assert "sk_" + "live_[REDACTED]" in key_finding.snippet


def test_detects_js_checkout_tampering_and_parsefloat() -> None:
    """Check Express/TS req.body price tampering, parseFloat, and bypass flags."""
    ts_code = """
    const amount = req.body.price;
    const totalAmount = parseFloat(rawTotal);
    const cfg = { bypass_payment: true, check_idempotency: false, validate_amount: false };
    """
    auditor = PaymentBusinessLogicAuditor()
    findings = auditor.scan_text(ts_code, source_name="billing.ts")
    rule_ids = {f.rule_id for f in findings}

    assert {"PAY-001", "PAY-003", "PAY-004", "PAY-005", "PAY-006"}.issubset(rule_ids)


def test_hardened_payment_and_decimal_ledger_produces_zero_findings() -> None:
    """Server-side Decimal pricing, verified Stripe webhook, and idempotency key score Grade A."""
    secure_code = """
    from decimal import Decimal
    order_total = Decimal(sku.price_cents) / Decimal(100)
    event = stripe.Webhook.construct_event(payload, sig_header, endpoint_secret)
    charge = stripe.Charge.create(amount=sku.price_cents, idempotency_key=order.uuid)
    PAYMENT_CONFIG = {
        "verify_webhook_signature": True,
        "check_idempotency": True,
        "bypass_payment": False,
        "allow_negative_quantity": False,
        "validate_amount": True,
    }
    """
    auditor = PaymentBusinessLogicAuditor()
    findings = auditor.scan_text(secure_code, source_name="secure_checkout.py")
    assert findings == []


def test_directory_scan_report_serialization_and_size_limit(tmp_path: Path) -> None:
    """Verify directory scanning, skipping node_modules & oversized files, JSON & Markdown."""
    (tmp_path / "billing.yaml").write_text(
        "verify_payment_signature: false\nskip_idempotency: true\n",
        encoding="utf-8",
    )
    (tmp_path / "checkout.py").write_text(
        'price = request.form["price"]\n',
        encoding="utf-8",
    )
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "bad.js").write_text("const cfg = { bypass_payment: true };\n", encoding="utf-8")

    oversized = tmp_path / "huge.json"
    oversized.write_text("p" * 2048, encoding="utf-8")

    auditor = PaymentBusinessLogicAuditor(max_file_bytes=1024)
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
    assert "# Payment, Checkout & Financial Business-Logic Security Audit Report" in md
    assert "PAY-001" in md


def test_run_payment_business_logic_audit_single_file(tmp_path: Path) -> None:
    """Convenience entrypoint should support auditing a single file directly."""
    target = tmp_path / "clean_billing.py"
    target.write_text("amount_cents = 1999\n", encoding="utf-8")

    report = run_payment_business_logic_audit(target)
    assert report.files_scanned == 1
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No payment or financial business-logic vulnerabilities detected." in report.to_markdown()
