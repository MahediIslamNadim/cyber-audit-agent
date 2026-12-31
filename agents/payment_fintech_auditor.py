"""RT-63: Payment Gateway, FinTech & E-Commerce Checkout Security Auditor.

Deterministic static Red Team auditor aligned with PCI-DSS v4.0 & OWASP
Business Logic / Payment Security for Stripe, PayPal, Razorpay, Square,
SSLCommerz, bKash, and custom wallet/checkout implementations. Detects
bypassed webhook signature verification, raw PAN/CVV logging or storage,
hardcoded live gateway/webhook secrets, client-trusted price/amount tampering,
missing idempotency keys, wallet/coupon TOCTOU race conditions, floating-point
currency math, unvalidated redirect URLs, insecure gateway TLS, sandbox mode
in production configs, and non-constant-time HMAC comparisons.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Dict, List, Tuple


SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
    "INFO": 1,
}

SARIF_LEVELS: Dict[str, str] = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
    "INFO": "note",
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
    ".tox",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:PAYPAL_CLIENT_SECRET|SSLCOMMERZ_STORE_PASSWD|BKASH_APP_SECRET|STRIPE_SECRET_KEY|STRIPE_WEBHOOK_SECRET|RAZORPAY_KEY_SECRET)\s*[:=]\s*["\']?)([^\s"\';,#]{4,})(["\']?)'
    r'|(sk_live_[0-9A-Za-z]{12,}|rk_live_[0-9A-Za-z]{12,}|whsec_[0-9A-Za-z]{12,}|rzp_live_[0-9A-Za-z]{10,}|sq0csp-[0-9A-Za-z\-_]{12,})',
    re.IGNORECASE,
)


@dataclass
class PaymentRule:
    """Metadata for a single payment / FinTech security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class PaymentFinding:
    """A single deduplicated payment / FinTech security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    file_path: str
    line_number: int
    evidence: str
    remediation: str
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file_path}|{self.line_number}|{self.evidence}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


@dataclass
class PaymentAuditReport:
    """Aggregated payment gateway, FinTech & checkout security audit report."""

    target: str
    scanned_files: int
    findings: List[PaymentFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"
    summary_by_severity: Dict[str, int] = field(default_factory=dict)
    summary_by_category: Dict[str, int] = field(default_factory=dict)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "target": self.target,
            "scanned_files": self.scanned_files,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "summary_by_severity": dict(self.summary_by_severity),
            "summary_by_category": dict(self.summary_by_category),
            "generated_at": self.generated_at,
            "findings": [asdict(f) for f in self.findings],
        }

    def to_markdown(self) -> str:
        lines: List[str] = [
            "# Payment Gateway, FinTech & Checkout Security Audit Report (RT-63)",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No payment gateway, FinTech, or checkout security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "## Findings",
                "",
                "| Rule | Severity | CWE | MITRE | Location | Evidence |",
                "|------|----------|-----|-------|----------|----------|",
            ]
        )
        for f in self.findings:
            ev = f.evidence.replace("|", "\\|").replace("\n", " ")
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | {f.mitre_attack} | "
                f"`{f.file_path}:{f.line_number}` | `{ev}` |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rule_map: Dict[str, PaymentRule] = {r.rule_id: r for r in PAYMENT_RULES}
        sarif_rules = []
        seen_rules = set()
        for f in self.findings:
            if f.rule_id in seen_rules:
                continue
            seen_rules.add(f.rule_id)
            meta = rule_map.get(f.rule_id)
            sarif_rules.append(
                {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {
                        "text": meta.description if meta else f.title
                    },
                    "help": {"text": f.remediation},
                    "properties": {
                        "security-severity": _sarif_score(f.severity),
                        "tags": [f.cwe, f.mitre_attack, f.category],
                    },
                }
            )

        results = [
            {
                "ruleId": f.rule_id,
                "level": SARIF_LEVELS.get(f.severity, "warning"),
                "message": {"text": f"{f.title}: {f.evidence}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file_path},
                            "region": {"startLine": max(1, f.line_number)},
                        }
                    }
                ],
                "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
            }
            for f in self.findings
        ]

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent-payment-auditor",
                            "version": "1.0.0",
                            "rules": sarif_rules,
                        }
                    },
                    "results": results,
                }
            ],
        }


def _sarif_score(severity: str) -> str:
    return {
        "CRITICAL": "9.5",
        "HIGH": "8.0",
        "MEDIUM": "5.5",
        "LOW": "3.0",
        "INFO": "1.0",
    }.get(severity, "5.0")


PAYMENT_RULES: Tuple[PaymentRule, ...] = (
    PaymentRule(
        rule_id="PAY-001",
        title="Payment Webhook Signature Verification Disabled or Bypassed",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre_attack="T1190",
        category="Webhook Integrity",
        description=(
            "Disabling or bypassing payment webhook signature verification "
            "(verify_signature=False, skip_webhook_verification=True, or trusting "
            "unverified payment webhook payloads) allows attackers to forge paid "
            "order confirmations."
        ),
        remediation=(
            "Always verify cryptographic webhook signatures (e.g., "
            "stripe.Webhook.construct_event or HMAC-SHA256 with compare_digest) "
            "against the raw request body before fulfilling orders."
        ),
    ),
    PaymentRule(
        rule_id="PAY-002",
        title="PCI-DSS Violation: Raw Cardholder Data (PAN / CVV) Logged or Stored",
        severity="CRITICAL",
        cwe="CWE-312",
        mitre_attack="T1552.001",
        category="PCI-DSS Compliance",
        description=(
            "Logging or persisting primary account numbers (PAN / card_number) or "
            "CVV/CVC security codes violates PCI-DSS and exposes cardholder data "
            "in application logs or databases."
        ),
        remediation=(
            "Never log or store CVV/CVC or raw PANs; tokenize cards client-side "
            "via PCI-compliant gateway SDKs (Stripe Elements, Adyen, etc.)."
        ),
    ),
    PaymentRule(
        rule_id="PAY-003",
        title="Hardcoded Live Payment Gateway Key or Webhook Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Secrets Management",
        description=(
            "Hardcoding live payment API keys (sk_live_, rk_live_, whsec_, "
            "rzp_live_, sq0csp-) or gateway secrets in source/config files allows "
            "unauthorized charges, refunds, and webhook forgery."
        ),
        remediation=(
            "Rotate compromised gateway keys immediately and load credentials from "
            "environment variables or a managed secrets vault."
        ),
    ),
    PaymentRule(
        rule_id="PAY-004",
        title="Client-Trusted Payment Amount, Price, or Discount Tampering",
        severity="CRITICAL",
        cwe="CWE-472",
        mitre_attack="T1565",
        category="Business Logic",
        description=(
            "Reading charge amount, total_price, or discount directly from client "
            "request parameters allows attackers to purchase items for arbitrary "
            "or minimal amounts."
        ),
        remediation=(
            "Compute all totals, taxes, and discounts exclusively server-side from "
            "authoritative catalog records and validated coupon codes."
        ),
    ),
    PaymentRule(
        rule_id="PAY-005",
        title="Missing Idempotency Key on Payment Charge / Refund / Payout",
        severity="HIGH",
        cwe="CWE-840",
        mitre_attack="T1565",
        category="Transaction Safety",
        description=(
            "Creating charges, PaymentIntents, refunds, or payouts without an "
            "idempotency_key risks duplicate charges on retries or double-refund "
            "exploitation."
        ),
        remediation=(
            "Attach a deterministic per-order idempotency_key (e.g., "
            "idempotency_key=f'order-{order_id}') on every mutating gateway call."
        ),
    ),
    PaymentRule(
        rule_id="PAY-006",
        title="Wallet / Balance Check-Then-Act Race Condition (TOCTOU)",
        severity="HIGH",
        cwe="CWE-362",
        mitre_attack="T1499",
        category="Concurrency / Race Condition",
        description=(
            "Checking wallet balance or coupon redemption status and updating it "
            "in non-atomic steps without row locking (SELECT FOR UPDATE) enables "
            "concurrent double-spend attacks."
        ),
        remediation=(
            "Wrap balance/coupon mutations in a serializable DB transaction with "
            "row-level locking (SELECT ... FOR UPDATE) or atomic conditional UPDATE."
        ),
    ),
    PaymentRule(
        rule_id="PAY-007",
        title="Floating-Point Arithmetic Used for Monetary Amounts",
        severity="HIGH",
        cwe="CWE-682",
        mitre_attack="T1565",
        category="Financial Precision",
        description=(
            "Converting prices, balances, or transaction amounts with float() / "
            "parseFloat() introduces binary rounding drift exploitable in ledger "
            "and settlement flows."
        ),
        remediation=(
            "Represent money as integer minor units (e.g., cents/paisa) or "
            "exact fixed-point Decimal with explicit rounding rules."
        ),
    ),
    PaymentRule(
        rule_id="PAY-008",
        title="Unchecked Negative / Zero Transfer or Refund Amount",
        severity="HIGH",
        cwe="CWE-20",
        mitre_attack="T1565",
        category="Input Validation",
        description=(
            "Allowing negative or zero quantities/amounts in checkout or transfer "
            "logic (e.g., allow_negative_amount=True) can invert debits into credits."
        ),
        remediation=(
            "Strictly enforce positive integer bounds (amount > 0, quantity >= 1) "
            "and reject negative or NaN values at API boundaries."
        ),
    ),
    PaymentRule(
        rule_id="PAY-009",
        title="Insecure HTTP or Disabled TLS Verification on Payment Gateway Call",
        severity="HIGH",
        cwe="CWE-319",
        mitre_attack="T1040",
        category="Transport Security",
        description=(
            "Communicating with payment gateways over plaintext http:// or setting "
            "verify=False / rejectUnauthorized: false exposes API keys and "
            "transaction payloads to MITM interception."
        ),
        remediation=(
            "Enforce HTTPS with full TLS certificate verification on all outbound "
            "payment gateway and IPN/callback requests."
        ),
    ),
    PaymentRule(
        rule_id="PAY-010",
        title="Unvalidated Post-Checkout Redirect URL (Open Redirect / Phishing)",
        severity="HIGH",
        cwe="CWE-601",
        mitre_attack="T1190",
        category="Redirect Safety",
        description=(
            "Passing untrusted request parameters directly into success_url, "
            "cancel_url, or return_url enables post-payment phishing and session "
            "token leakage."
        ),
        remediation=(
            "Restrict checkout success_url/cancel_url to server-configured origins "
            "or a strict allowlist of relative paths."
        ),
    ),
    PaymentRule(
        rule_id="PAY-011",
        title="Payment Gateway Sandbox / Test Mode Enabled in Config",
        severity="MEDIUM",
        cwe="CWE-489",
        mitre_attack="T1190",
        category="Configuration Hygiene",
        description=(
            "Leaving sandbox/test mode enabled (PAYPAL_MODE=sandbox, "
            "SSLCOMMERZ_SANDBOX=true, BKASH_SANDBOX=true, STRIPE_TEST_MODE=true) "
            "in production configs allows attackers to fulfill orders with fake cards."
        ),
        remediation=(
            "Ensure production deployments enforce live gateway mode and block "
            "sandbox flags via startup configuration assertions."
        ),
    ),
    PaymentRule(
        rule_id="PAY-012",
        title="Non-Constant-Time Payment Signature / HMAC Comparison",
        severity="MEDIUM",
        cwe="CWE-208",
        mitre_attack="T1557",
        category="Cryptographic Integrity",
        description=(
            "Comparing webhook HMAC signatures using == or != instead of "
            "hmac.compare_digest / crypto.timingSafeEqual leaks signature bytes "
            "via timing side channels."
        ),
        remediation=(
            "Always compare payment/webhook MACs using constant-time functions "
            "(hmac.compare_digest in Python, crypto.timingSafeEqual in Node.js)."
        ),
    ),
)

_RULE_BY_ID: Dict[str, PaymentRule] = {r.rule_id: r for r in PAYMENT_RULES}

_PAYMENT_FILENAME_HINTS = (
    "payment",
    "checkout",
    "billing",
    "stripe",
    "paypal",
    "razorpay",
    "sslcommerz",
    "bkash",
    "wallet",
    "ledger",
    "invoice",
    "refund",
    "payout",
    "webhook",
    "order",
    "cart",
    "fintech",
    "gateway",
)

_CODE_AND_CONFIG_EXTS = {
    ".py",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".php",
    ".rb",
    ".go",
    ".java",
    ".env",
    ".yml",
    ".yaml",
    ".json",
    ".toml",
    ".ini",
    ".cfg",
}

_RE_WEBHOOK_BYPASS = re.compile(
    r"(?:\bverify_signature\s*=\s*False\b|\bskip_webhook_verification\s*=\s*True\b|"
    r"\bdisable_webhook_verify\s*=\s*True\b|\bverifyWebhookSignature\s*:\s*false\b)",
    re.IGNORECASE,
)

_RE_PCI_LOG_OR_STORE = re.compile(
    r"(?:\b(?:logger\.(?:info|debug|warning|error)|logging\.(?:info|debug|error)|print|console\.log)\s*\([^\n]*"
    r"\b(?:card_number|cardNumber|cvv|cvc|pan|security_code)\b|"
    r"\bINSERT\s+INTO\b[^\n]*\b(?:cvv|cvc|card_number|raw_pan)\b)",
    re.IGNORECASE,
)

_RE_LIVE_SECRET = re.compile(
    r"(?:sk_live_[0-9A-Za-z]{16,}|rk_live_[0-9A-Za-z]{16,}|whsec_[0-9A-Za-z]{16,}|"
    r"rzp_live_[0-9A-Za-z]{12,}|sq0csp-[0-9A-Za-z\-_]{16,}|"
    r"(?:PAYPAL_CLIENT_SECRET|SSLCOMMERZ_STORE_PASSWD|BKASH_APP_SECRET)\s*[:=]\s*[\"'][^\"'\s]{6,}[\"'])",
)

_RE_CLIENT_PRICE = re.compile(
    r"\b(?:amount|total_price|unit_price|charge_amount|discount)\s*=\s*"
    r"(?:request\.(?:json|form|POST|GET|args|data)|req\.(?:body|query|params))[\[\.]",
    re.IGNORECASE,
)

_RE_GATEWAY_MUTATION = re.compile(
    r"\b(?:stripe\.(?:PaymentIntent|Charge|Refund|Payout|Transfer)\.create|"
    r"paymentIntents\.create|charges\.create|refunds\.create)\s*\(([^)]*)\)",
    re.IGNORECASE,
)

_RE_FLOAT_MONEY = re.compile(
    r"(?:\bfloat\s*\(\s*[a-zA-Z0-9_.]*(?:price|amount|total|balance|fee|tax|subtotal|refund)\b|"
    r"\bparseFloat\s*\(\s*[a-zA-Z0-9_.]*(?:price|amount|total|balance|fee|tax|subtotal|refund)\b)",
    re.IGNORECASE,
)

_RE_NEGATIVE_AMOUNT = re.compile(
    r"(?:\ballow_negative_(?:amount|quantity|balance)\s*[:=]\s*true\b|"
    r"\bskip_amount_validation\s*[:=]\s*true\b)",
    re.IGNORECASE,
)

_RE_INSECURE_GATEWAY_TLS = re.compile(
    r"(?:http://[^\s\"']*(?:stripe|paypal|razorpay|sslcommerz|bkash|adyen|square|checkout|payment)[^\s\"']*|"
    r"\b(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false)\b)",
    re.IGNORECASE,
)

_RE_UNVALIDATED_REDIRECT = re.compile(
    r"\b(?:success_url|cancel_url|return_url|callback_url)\s*=\s*"
    r"(?:request\.(?:args|form|json|GET|POST)|req\.(?:query|body|params))[\[\.]",
    re.IGNORECASE,
)

_RE_SANDBOX_MODE = re.compile(
    r"(?:\b(?:PAYPAL_MODE|PAYMENT_MODE)\s*[:=]\s*[\"']?sandbox[\"']?\b|"
    r"\b(?:STRIPE_TEST_MODE|SSLCOMMERZ_SANDBOX|BKASH_SANDBOX|PAYMENT_SANDBOX)\s*[:=]\s*[\"']?true[\"']?\b)",
    re.IGNORECASE,
)

_RE_TIMING_COMPARE = re.compile(
    r"\b(?:signature|webhook_sig|expected_sig|computed_hmac|hmac_digest|x_signature)\s*(?:==|!=)\s*",
    re.IGNORECASE,
)


def redact_evidence(text: str, max_len: int = 160) -> str:
    """Redact live gateway keys and secrets from evidence lines."""
    def _repl(match: re.Match[str]) -> str:
        if match.group(1):
            return f"{match.group(1)}***REDACTED***{match.group(3)}"
        return "***REDACTED_PAYMENT_KEY***"

    redacted = SECRET_REDACT_REGEX.sub(_repl, text.strip())
    if len(redacted) > max_len:
        return redacted[: max_len - 3] + "..."
    return redacted


def _is_comment_line(line: str) -> bool:
    stripped = line.strip()
    return (
        not stripped
        or stripped.startswith("#")
        or stripped.startswith("//")
        or stripped.startswith("/*")
        or stripped.startswith("*")
    )


def _is_payment_candidate(path: Path) -> bool:
    name_lower = path.name.lower()
    if any(hint in name_lower for hint in _PAYMENT_FILENAME_HINTS):
        return path.suffix.lower() in _CODE_AND_CONFIG_EXTS or name_lower.startswith(".env")
    full_lower = str(path).lower()
    if any(seg in full_lower for seg in ("payment", "billing", "checkout", "wallet", "fintech")):
        return path.suffix.lower() in _CODE_AND_CONFIG_EXTS
    return False


def _compute_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 20:
        return "B"
    if score <= 45:
        return "C"
    if score <= 70:
        return "D"
    return "F"


class PaymentFinTechAuditor:
    """Static Red Team auditor for payment gateways, FinTech ledgers, and checkout flows."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _make_finding(
        self, rule_id: str, file_path: str, line_number: int, evidence: str
    ) -> PaymentFinding:
        rule = _RULE_BY_ID[rule_id]
        return PaymentFinding(
            rule_id=rule.rule_id,
            title=rule.title,
            severity=rule.severity,
            cwe=rule.cwe,
            mitre_attack=rule.mitre_attack,
            category=rule.category,
            file_path=file_path,
            line_number=line_number,
            evidence=redact_evidence(evidence),
            remediation=rule.remediation,
        )

    def audit_content(
        self, content: str, file_path: str = "payments.py"
    ) -> List[PaymentFinding]:
        """Audit a single payment/FinTech source or config file."""
        findings: List[PaymentFinding] = []
        lines = content.splitlines()

        for idx, line in enumerate(lines, start=1):
            if _is_comment_line(line):
                continue

            if _RE_WEBHOOK_BYPASS.search(line):
                findings.append(self._make_finding("PAY-001", file_path, idx, line))

            if _RE_PCI_LOG_OR_STORE.search(line):
                findings.append(self._make_finding("PAY-002", file_path, idx, line))

            if _RE_LIVE_SECRET.search(line):
                findings.append(self._make_finding("PAY-003", file_path, idx, line))

            if _RE_CLIENT_PRICE.search(line):
                findings.append(self._make_finding("PAY-004", file_path, idx, line))

            if _RE_FLOAT_MONEY.search(line):
                findings.append(self._make_finding("PAY-007", file_path, idx, line))

            if _RE_NEGATIVE_AMOUNT.search(line):
                findings.append(self._make_finding("PAY-008", file_path, idx, line))

            if _RE_INSECURE_GATEWAY_TLS.search(line):
                findings.append(self._make_finding("PAY-009", file_path, idx, line))

            if _RE_UNVALIDATED_REDIRECT.search(line):
                findings.append(self._make_finding("PAY-010", file_path, idx, line))

            if _RE_SANDBOX_MODE.search(line):
                findings.append(self._make_finding("PAY-011", file_path, idx, line))

            if _RE_TIMING_COMPARE.search(line):
                findings.append(self._make_finding("PAY-012", file_path, idx, line))

        # Multi-line checks: missing idempotency key & wallet TOCTOU race
        findings.extend(self._check_missing_idempotency(content, file_path))
        findings.extend(self._check_wallet_race_condition(content, file_path))

        return self._deduplicate(findings)

    def _check_missing_idempotency(
        self, content: str, file_path: str
    ) -> List[PaymentFinding]:
        """Detect Stripe/gateway charge/refund/payout creation without idempotency_key."""
        findings: List[PaymentFinding] = []
        for match in _RE_GATEWAY_MUTATION.finditer(content):
            args = match.group(1)
            if not re.search(r"idempotency[_-]?key|idempotencyKey", args, re.IGNORECASE):
                line_num = content.count("\n", 0, match.start()) + 1
                snippet = " ".join(match.group(0).split())[:120]
                findings.append(self._make_finding("PAY-005", file_path, line_num, snippet))
        return findings

    def _check_wallet_race_condition(
        self, content: str, file_path: str
    ) -> List[PaymentFinding]:
        """Detect non-atomic balance check-then-debit without FOR UPDATE / lock."""
        findings: List[PaymentFinding] = []
        if re.search(r"\bfor_update\b|\bFOR\s+UPDATE\b|\bwith_for_update\b|\batomic\b", content, re.IGNORECASE):
            return findings
        balance_check = re.search(
            r"\bif\s+[a-zA-Z0-9_.]*balance\s*>=\s*[a-zA-Z0-9_.]*amount\b",
            content,
            re.IGNORECASE,
        )
        balance_debit = re.search(
            r"[a-zA-Z0-9_.]*balance\s*-=\s*[a-zA-Z0-9_.]*amount\b",
            content,
            re.IGNORECASE,
        )
        if balance_check and balance_debit:
            line_num = content.count("\n", 0, balance_check.start()) + 1
            findings.append(
                self._make_finding(
                    "PAY-006",
                    file_path,
                    line_num,
                    f"{balance_check.group(0)} ... {balance_debit.group(0)} (missing FOR UPDATE lock)",
                )
            )
        return findings

    def _deduplicate(self, findings: List[PaymentFinding]) -> List[PaymentFinding]:
        seen = set()
        unique: List[PaymentFinding] = []
        for f in findings:
            if f.fingerprint not in seen:
                seen.add(f.fingerprint)
                unique.append(f)
        return unique

    def audit_directory(self, target_dir: str | os.PathLike[str]) -> PaymentAuditReport:
        """Recursively scan a directory for payment, checkout, and FinTech files."""
        root = Path(target_dir)
        all_findings: List[PaymentFinding] = []
        scanned = 0

        if root.is_file():
            try:
                if root.stat().st_size <= self.max_file_bytes:
                    text = root.read_text(encoding="utf-8", errors="ignore")
                    all_findings.extend(self.audit_content(text, str(root)))
                    scanned = 1
            except OSError:
                pass
        elif root.is_dir():
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if not _is_payment_candidate(fpath):
                        continue
                    try:
                        if fpath.stat().st_size > self.max_file_bytes:
                            continue
                        text = fpath.read_text(encoding="utf-8", errors="ignore")
                    except OSError:
                        continue
                    scanned += 1
                    rel = str(fpath.relative_to(root))
                    all_findings.extend(self.audit_content(text, rel))

        return self._build_report(str(target_dir), scanned, all_findings)

    def _build_report(
        self, target: str, scanned_files: int, findings: List[PaymentFinding]
    ) -> PaymentAuditReport:
        unique = self._deduplicate(findings)
        raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in unique)
        risk_score = min(100, raw_score)
        grade = _compute_grade(risk_score)

        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in unique:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return PaymentAuditReport(
            target=target,
            scanned_files=scanned_files,
            findings=unique,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_payment_fintech(target: str | os.PathLike[str]) -> PaymentAuditReport:
    """Convenience entrypoint to audit a payment/FinTech file or directory."""
    return PaymentFinTechAuditor().audit_directory(target)
