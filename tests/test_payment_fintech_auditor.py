"""Offline pytest suite for RT-63 Payment Gateway, FinTech & Checkout Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.payment_fintech_auditor import (
    PAYMENT_RULES,
    PaymentFinTechAuditor,
    audit_payment_fintech,
    redact_evidence,
)


def _synthetic_stripe_key() -> str:
    return "sk_" + "live_" + "FAKE1234567890abcdef123456"


def _synthetic_webhook_secret() -> str:
    return "wh" + "sec_" + "FAKE1234567890abcdef123456"


def test_insecure_checkout_triggers_all_payment_rules(tmp_path: Path) -> None:
    stripe_key = _synthetic_stripe_key()
    webhook_secret = _synthetic_webhook_secret()
    checkout = tmp_path / "checkout_payment.py"
    checkout.write_text(
        f"""
import stripe
import requests

STRIPE_KEY = "{stripe_key}"
WEBHOOK_SECRET = "{webhook_secret}"
verify_signature = False
allow_negative_amount = True

def handle_checkout(request, wallet, logger):
    amount = request.json["amount"]
    parsed_total = float(amount)
    success_url = request.args["next"]
    logger.info("Processing card_number=%s cvv=%s", card_number, cvv)

    if wallet.balance >= amount:
        wallet.balance -= amount

    stripe.PaymentIntent.create(amount=parsed_total, currency="usd")
    requests.post("http://api.stripe.com/v1/charges", verify=False)
    if signature == expected_sig:
        return success_url
""",
        encoding="utf-8",
    )

    cfg = tmp_path / "payment.env"
    cfg.write_text(
        """
PAYPAL_MODE=sandbox
SSLCOMMERZ_SANDBOX=true
BKASH_APP_SECRET="MyLiveBkashSecret999"
""",
        encoding="utf-8",
    )

    report = audit_payment_fintech(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"PAY-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids)
    assert report.scanned_files == 2
    assert report.risk_score == 100
    assert report.grade == "F"

    for f in report.findings:
        assert stripe_key not in f.evidence
        assert "MyLiveBkashSecret999" not in f.evidence

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(report.findings)
    assert "PAY-001" in report.to_markdown()


def test_hardened_payment_service_scores_grade_a(tmp_path: Path) -> None:
    service = tmp_path / "billing_service.py"
    service.write_text(
        """
from decimal import Decimal
import hmac
import os
import stripe

STRIPE_KEY = os.environ["STRIPE_SECRET_KEY"]

def create_charge(order, wallet, db, sig, expected_sig):
    if not hmac.compare_digest(sig, expected_sig):
        raise ValueError("Invalid signature")
    total_cents = int(Decimal(order.server_price) * 100)
    with db.transaction():
        locked = db.query_wallet(wallet.id, for_update=True)
        if locked.balance >= total_cents:
            locked.balance -= total_cents
    return stripe.PaymentIntent.create(
        amount=total_cents,
        currency="usd",
        idempotency_key=f"order-{order.id}",
    )
""",
        encoding="utf-8",
    )

    report = audit_payment_fintech(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No payment gateway, FinTech, or checkout security issues detected." in report.to_markdown()


def test_redaction_and_rule_catalog_integrity() -> None:
    assert len(PAYMENT_RULES) == 12
    sample_key = "sk_" + "live_" + "9876543210abcdefABCDEF"
    redacted_stripe = redact_evidence(f'key = "{sample_key}"')
    assert sample_key not in redacted_stripe
    assert "***REDACTED_PAYMENT_KEY***" in redacted_stripe

    redacted_bkash = redact_evidence('BKASH_APP_SECRET="SuperSecretBkashKey"')
    assert "SuperSecretBkashKey" not in redacted_bkash
    assert "***REDACTED***" in redacted_bkash

    auditor = PaymentFinTechAuditor()
    findings = auditor.audit_content(
        "stripe.Refund.create(charge=ch_id)\n", "refund_handler.py"
    )
    assert len(findings) == 1
    assert findings[0].rule_id == "PAY-005"
