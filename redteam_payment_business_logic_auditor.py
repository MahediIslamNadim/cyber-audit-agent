"""RT-40: Payment, Checkout & Financial Business-Logic Security Auditor.

Offline, pure-stdlib static security auditor for payment integrations (Stripe,
PayPal, Razorpay, bKash, SSLCommerz), checkout flows, wallet/credit ledgers,
and financial business logic.

Rules:
    PAY-001 (Critical): Client-supplied price, amount, or discount trusted from HTTP request (CWE-472)
    PAY-002 (High):     Payment webhook processed without cryptographic signature verification (CWE-347)
    PAY-003 (Medium):   Binary floating-point float() used for monetary/currency amounts (CWE-681)
    PAY-004 (High):     Missing idempotency key or race-prone payment/wallet state handling (CWE-362)
    PAY-005 (Critical): Payment verification bypass flag or live secret payment key in code (CWE-489)
    PAY-006 (Medium):   Negative/unbounded quantity, refund, or transaction amount allowed (CWE-20)
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MAX_FILE_BYTES = 1_000_000  # 1 MB bounded read

SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".jsx",
    ".tsx",
    ".mjs",
    ".cjs",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".env",
    ".php",
    ".rb",
    ".go",
    ".java",
    ".cs",
}

SKIP_DIRS = {
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    ".mypy_cache",
    ".ruff_cache",
}

SEVERITY_WEIGHTS: Dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

# Redact live Stripe/payment secret keys or bearer secrets before storing snippets
_SECRET_REDACT_RE = re.compile(
    r"""(?i)\b((?:sk|rk)_live_)[A-Za-z0-9]{8,}|((?:webhook_secret|payment_secret|api_secret)\s*[:=]\s*["']?)([A-Za-z0-9._\-/+]{8,})(["']?)"""
)


def _redact_snippet(line: str, max_len: int = 180) -> str:
    """Trim and redact literal payment secrets/keys in code snippets."""

    def _repl(match: re.Match[str]) -> str:
        if match.group(1):
            return f"{match.group(1)}[REDACTED]"
        return f"{match.group(2)}[REDACTED]{match.group(4)}"

    cleaned = _SECRET_REDACT_RE.sub(_repl, line.strip())
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


@dataclass
class PaymentFinding:
    """Represents a single Payment or Financial Business-Logic security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    owasp_category: str
    file_path: str
    line_number: int
    snippet: str
    remediation: str
    category: str

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass
class PaymentAuditReport:
    """Aggregated Payment & Financial Business-Logic security audit report."""

    target: str
    files_scanned: int = 0
    files_skipped: int = 0
    findings: List[PaymentFinding] = field(default_factory=list)

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            sev = finding.severity.lower()
            if sev in counts:
                counts[sev] += 1
        return counts

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHTS.get(f.severity.lower(), 0) for f in self.findings)
        return min(100, total)

    @property
    def grade(self) -> str:
        score = self.risk_score
        if score == 0:
            return "A"
        if score <= 15:
            return "B"
        if score <= 35:
            return "C"
        if score <= 60:
            return "D"
        return "F"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "severity_counts": self.severity_counts,
            "total_findings": len(self.findings),
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# Payment, Checkout & Financial Business-Logic Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned} (Skipped: {self.files_skipped})",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Findings:** {len(self.findings)} "
                f"(Critical: {counts['critical']}, High: {counts['high']}, "
                f"Medium: {counts['medium']}, Low: {counts['low']})"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No payment or financial business-logic vulnerabilities detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | Location | Title |",
                "|------|----------|-----|----------|-------|",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | {f.severity.upper()} | {f.cwe} | {loc} | {f.title} |"
            )
        return "\n".join(lines)


# Compiled rule definitions:
# (rule_id, title, severity, cwe, owasp_category, category, remediation, patterns)
_RULE_DEFINITIONS: List[Tuple[str, str, str, str, str, str, str, List[re.Pattern[str]]]] = [
    (
        "PAY-001",
        "Client-Controlled Price, Total, or Discount Trusted From HTTP Request",
        "critical",
        "CWE-472",
        "API6:2023-Business-Flow",
        "client-price-tampering",
        (
            "Always compute item prices, taxes, discounts, and order totals "
            "server-side from authoritative catalog/SKU records; never trust "
            "client-supplied price or amount fields."
        ),
        [
            re.compile(
                r"""(?i)\b(?:price|unit_price|total_price|order_total|amount|charge_amount|discount|discount_amount)\b\s*=\s*(?:request\.(?:json|form|args|GET|POST|data)|req\.(?:body|query|params))(?:\.get\s*\(|\[|\.)"""
            ),
        ],
    ),
    (
        "PAY-002",
        "Payment Webhook Signature Verification Bypassed or Disabled",
        "high",
        "CWE-347",
        "API2:2023-Broken-Auth",
        "payment-webhook-auth",
        (
            "Verify payment gateway webhook signatures using raw request bytes "
            "(e.g., stripe.Webhook.construct_event with endpoint secret) before "
            "fulfilling orders or crediting wallets."
        ),
        [
            re.compile(
                r"""(?i)\bstripe\.Event\.construct_from\s*\("""
            ),
            re.compile(
                r"""(?i)["']?(?:verify_payment_signature|verify_webhook_signature|stripe_verify_signature)["']?\s*[:=]\s*(?:false|0|no|off|"false"|'false')\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:skip_payment_signature|skip_webhook_verify|ignore_payment_signature)["']?\s*[:=]\s*(?:true|1|yes|on|"true"|'true')\b"""
            ),
        ],
    ),
    (
        "PAY-003",
        "Binary Floating-Point float() Used for Monetary Calculation",
        "medium",
        "CWE-681",
        "A04:2021-Insecure-Design",
        "currency-precision",
        (
            "Represent money as integer minor units (e.g., cents/paisa) or "
            "fixed-point decimal.Decimal to prevent rounding drift and penny-shaving bugs."
        ),
        [
            re.compile(
                r"""(?i)\b(?:price|unit_price|total_price|order_total|amount|balance|wallet_balance|refund_amount|invoice_total|subtotal)\b\s*=\s*float\s*\("""
            ),
            re.compile(
                r"""(?i)\b(?:price|amount|balance|totalAmount)\b\s*=\s*parseFloat\s*\("""
            ),
        ],
    ),
    (
        "PAY-004",
        "Missing Payment Idempotency Guard or Disabled Replay Protection",
        "high",
        "CWE-362",
        "API6:2023-Business-Flow",
        "payment-idempotency-race",
        (
            "Enforce unique idempotency keys on all charge/refund/transfer operations "
            "and use atomic database transactions with row locking (SELECT ... FOR UPDATE) "
            "to prevent double-spend race conditions."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:idempotency_key|idempotencyKey)["']?\s*[:=]\s*(?:None|null|""|'')"""
            ),
            re.compile(
                r"""(?i)["']?(?:check_idempotency|enforce_idempotency|require_idempotency_key|enable_tx_lock)["']?\s*[:=]\s*(?:false|0|"false"|'false')\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:skip_idempotency|disable_idempotency|allow_duplicate_charge)["']?\s*[:=]\s*(?:true|1|"true"|'true')\b"""
            ),
        ],
    ),
    (
        "PAY-005",
        "Payment Verification Bypass Flag or Live Payment Secret Key in Source",
        "critical",
        "CWE-489",
        "A05:2021-Security-Misconfiguration",
        "payment-bypass-or-key",
        (
            "Remove payment bypass/free-checkout flags from production code and "
            "rotate any exposed live payment secret keys (sk_live_/rk_live_) into "
            "environment secrets immediately."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:bypass_payment|skip_payment_check|skip_payment_verification|free_checkout|disable_payment_check)["']?\s*[:=]\s*(?:true|1|"true"|'true')\b"""
            ),
            re.compile(
                r"""\b(?:sk|rk)_live_[A-Za-z0-9]{8,}\b"""
            ),
        ],
    ),
    (
        "PAY-006",
        "Negative or Unvalidated Quantity / Transaction Amount Permitted",
        "medium",
        "CWE-20",
        "API6:2023-Business-Flow",
        "payment-input-bounds",
        (
            "Strictly validate that quantities, transfer amounts, and refund values "
            "are positive integers within server-enforced upper and lower bounds."
        ),
        [
            re.compile(
                r"""(?i)["']?(?:allow_negative_quantity|allow_negative_amount|allow_zero_price|allow_negative_balance)["']?\s*[:=]\s*(?:true|1|"true"|'true')\b"""
            ),
            re.compile(
                r"""(?i)["']?(?:validate_amount|validate_quantity|enforce_positive_amount)["']?\s*[:=]\s*(?:false|0|"false"|'false')\b"""
            ),
        ],
    ),
]


class PaymentBusinessLogicAuditor:
    """Static auditor for payment integrations and financial business logic."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def scan_text(self, content: str, source_name: str = "<memory>") -> List[PaymentFinding]:
        """Scan raw text content for payment and business-logic vulnerabilities."""
        findings: List[PaymentFinding] = []
        lines = content.splitlines()

        for line_no, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*", "<!--")):
                continue

            for (
                rule_id,
                title,
                severity,
                cwe,
                owasp_category,
                category,
                remediation,
                patterns,
            ) in _RULE_DEFINITIONS:
                for pat in patterns:
                    if pat.search(raw_line):
                        findings.append(
                            PaymentFinding(
                                rule_id=rule_id,
                                title=title,
                                severity=severity,
                                cwe=cwe,
                                owasp_category=owasp_category,
                                file_path=source_name,
                                line_number=line_no,
                                snippet=_redact_snippet(raw_line),
                                remediation=remediation,
                                category=category,
                            )
                        )
                        break
        return findings

    def scan_file(self, file_path: str | Path) -> PaymentAuditReport:
        """Scan a single file and return a PaymentAuditReport."""
        path = Path(file_path)
        report = PaymentAuditReport(target=str(path))
        if not path.is_file():
            report.files_skipped += 1
            return report

        try:
            if path.stat().st_size > self.max_file_bytes:
                report.files_skipped += 1
                return report
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            report.files_skipped += 1
            return report

        report.files_scanned += 1
        report.findings.extend(self.scan_text(content, source_name=str(path)))
        return report

    def scan_directory(
        self,
        root_dir: str | Path,
        extensions: Optional[Sequence[str]] = None,
    ) -> PaymentAuditReport:
        """Recursively scan a directory for payment and business-logic vulnerabilities."""
        root = Path(root_dir)
        report = PaymentAuditReport(target=str(root))
        allowed_exts = (
            {e.lower() for e in extensions} if extensions is not None else SUPPORTED_EXTENSIONS
        )

        if not root.is_dir():
            return report

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                ext = fpath.suffix.lower()
                if ext not in allowed_exts and fname.lower() not in {".env", ".env.example"}:
                    continue
                try:
                    if fpath.stat().st_size > self.max_file_bytes:
                        report.files_skipped += 1
                        continue
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    report.files_skipped += 1
                    continue

                report.files_scanned += 1
                rel = str(fpath.relative_to(root))
                report.findings.extend(self.scan_text(content, source_name=rel))

        return report


def run_payment_business_logic_audit(target: str | Path) -> PaymentAuditReport:
    """Convenience entrypoint to audit a file or directory."""
    path = Path(target)
    auditor = PaymentBusinessLogicAuditor()
    if path.is_file():
        return auditor.scan_file(path)
    return auditor.scan_directory(path)
