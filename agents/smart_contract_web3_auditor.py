"""RT-74: Web3, Smart Contract (Solidity/EVM) & DeFi Protocol Security Auditor.

Deterministic static Red Team auditor for Solidity smart contracts (`*.sol`),
Foundry (`foundry.toml`), Hardhat (`hardhat.config.js`/`.ts`), Truffle, and
Web3 deployment scripts. Detects external-call reentrancy (SWC-107), arbitrary
`delegatecall` (SWC-112), unprotected `selfdestruct` (SWC-106), hardcoded
wallet private keys / mnemonics, `tx.origin` authentication bypass (SWC-115),
weak on-chain randomness (SWC-120), unchecked low-level call/send returns
(SWC-104), outdated/floating Solidity pragmas (SWC-101/103), unprotected proxy
`initialize()` functions, AMM spot-price `getReserves()` oracle manipulation,
raw `ecrecover` signature malleability/replay (SWC-117), and unbounded loops
over dynamic arrays (SWC-128).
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
    "out",
    "cache",
    "artifacts",
    "lib",
}

MAX_FILE_BYTES = 512 * 1024  # 512 KB cap

SECRET_REDACT_REGEX = re.compile(
    r'((?:PRIVATE_KEY|DEPLOYER_KEY|WALLET_KEY|MNEMONIC|SEED_PHRASE)\s*[:=]\s*["\']?)([^"\'\s,;]{8,})(["\']?)'
    r'|(0x[0-9a-fA-F]{64})',
    re.IGNORECASE,
)


@dataclass
class Web3Rule:
    """Metadata for a single Web3 / Smart Contract security rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    category: str
    description: str
    remediation: str


@dataclass
class Web3Finding:
    """A single deduplicated Web3 / Smart Contract security finding."""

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
class Web3AuditReport:
    """Aggregated Web3, Smart Contract & DeFi security audit report."""

    target: str
    scanned_files: int
    findings: List[Web3Finding] = field(default_factory=list)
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
        lines = [
            "# Web3, Smart Contract (Solidity/EVM) & DeFi Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Scanned Files:** {self.scanned_files}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            f"- **Total Findings:** {len(self.findings)}",
            "",
        ]
        if not self.findings:
            lines.append("No smart contract or Web3 security issues detected.")
            return "\n".join(lines)

        lines.append("## Findings by Severity")
        for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            count = self.summary_by_severity.get(sev, 0)
            if count:
                lines.append(f"- **{sev}:** {count}")
        lines.append("")
        lines.append("## Detailed Findings")
        for finding in self.findings:
            lines.extend(
                [
                    f"### [{finding.severity}] {finding.rule_id}: {finding.title}",
                    f"- **Location:** `{finding.file_path}:{finding.line_number}`",
                    f"- **CWE / MITRE ATT&CK:** {finding.cwe} / {finding.mitre_attack}",
                    f"- **Category:** {finding.category}",
                    f"- **Evidence:** `{finding.evidence}`",
                    f"- **Remediation:** {finding.remediation}",
                    "",
                ]
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        rules_meta: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for finding in self.findings:
            if finding.rule_id not in rules_meta:
                rule_obj = RULES.get(finding.rule_id)
                rules_meta[finding.rule_id] = {
                    "id": finding.rule_id,
                    "name": finding.title,
                    "shortDescription": {"text": finding.title},
                    "fullDescription": {
                        "text": rule_obj.description if rule_obj else finding.title
                    },
                    "help": {"text": finding.remediation},
                    "properties": {
                        "cwe": finding.cwe,
                        "mitre_attack": finding.mitre_attack,
                        "category": finding.category,
                        "severity": finding.severity,
                    },
                }

            results.append(
                {
                    "ruleId": finding.rule_id,
                    "level": SARIF_LEVELS.get(finding.severity, "warning"),
                    "message": {
                        "text": f"{finding.title}: {finding.evidence} — {finding.remediation}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": finding.file_path},
                                "region": {"startLine": max(1, finding.line_number)},
                            }
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": finding.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/smart-contract-web3-auditor",
                            "version": "1.0.0",
                            "informationUri": "https://github.com/MahediIslamNadim/cyber-audit-agent",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Dict[str, Web3Rule] = {
    "WEB3-001": Web3Rule(
        rule_id="WEB3-001",
        title="Potential Reentrancy via External Value Call (SWC-107)",
        severity="CRITICAL",
        cwe="CWE-841",
        mitre_attack="T1190",
        category="Reentrancy & State Safety",
        description=(
            "Performing an external `.call{value: ...}` without a `nonReentrant` "
            "guard or checks-effects-interactions ordering enables malicious fallback "
            "contracts to drain protocol funds recursively."
        ),
        remediation=(
            "Follow Checks-Effects-Interactions (update balances before external calls) "
            "and guard state-changing functions with OpenZeppelin `ReentrancyGuard`."
        ),
    ),
    "WEB3-002": Web3Rule(
        rule_id="WEB3-002",
        title="Arbitrary `delegatecall` Execution Risk (SWC-112)",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre_attack="T1059",
        category="Proxy & Execution Safety",
        description=(
            "Calling `delegatecall` on an untrusted or mutable address executes "
            "external bytecode in the caller's storage context, enabling storage "
            "overwrite and complete contract takeover."
        ),
        remediation=(
            "Restrict `delegatecall` strictly to audited immutable library/implementation "
            "addresses governed by timelocked multisig upgrades."
        ),
    ),
    "WEB3-003": Web3Rule(
        rule_id="WEB3-003",
        title="Deprecated / Dangerous `selfdestruct` Usage (SWC-106)",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre_attack="T1485",
        category="Contract Lifecycle & Destructibility",
        description=(
            "Using `selfdestruct` (or legacy `suicide`) risks permanent contract "
            "destruction, forced Ether drainage, and incompatibility with EIP-6780."
        ),
        remediation=(
            "Remove `selfdestruct` and implement pausable/upgradeable emergency "
            "circuit-breaker patterns instead."
        ),
    ),
    "WEB3-004": Web3Rule(
        rule_id="WEB3-004",
        title="Hardcoded Deployer Private Key or Wallet Mnemonic",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        category="Key & Wallet Management",
        description=(
            "Hardcoding a 64-hex EVM private key or BIP-39 mnemonic in Hardhat, "
            "Foundry, or deployment scripts leads to immediate automated sweeper-bot "
            "wallet drainage."
        ),
        remediation=(
            "Use hardware wallets, Foundry encrypted keystores (`cast wallet import`), "
            "or KMS/HSM signers; never commit raw private keys."
        ),
    ),
    "WEB3-005": Web3Rule(
        rule_id="WEB3-005",
        title="Authorization Bypass via `tx.origin` (SWC-115)",
        severity="CRITICAL",
        cwe="CWE-287",
        mitre_attack="T1078",
        category="Access Control",
        description=(
            "Checking `tx.origin` for authentication allows a malicious intermediary "
            "contract to trick an owner into triggering privileged actions on their behalf."
        ),
        remediation=(
            "Always authenticate callers using `msg.sender` (and OpenZeppelin `Ownable` "
            "or `AccessControl`)."
        ),
    ),
    "WEB3-006": Web3Rule(
        rule_id="WEB3-006",
        title="Weak On-Chain Randomness Derived from Block Attributes (SWC-120)",
        severity="HIGH",
        cwe="CWE-330",
        mitre_attack="T1190",
        category="Cryptography & Randomness",
        description=(
            "Deriving randomness from `block.timestamp`, `block.difficulty`, "
            "`block.prevrandao`, or `blockhash` inside `keccak256` lets validators "
            "or MEV searchers predict and bias outcomes."
        ),
        remediation=(
            "Use verifiable off-chain randomness such as Chainlink VRF v2.5 or "
            "commit-reveal schemes with slashing."
        ),
    ),
    "WEB3-007": Web3Rule(
        rule_id="WEB3-007",
        title="Unchecked Low-Level `.send()` / `.call()` Return Value (SWC-104)",
        severity="HIGH",
        cwe="CWE-252",
        mitre_attack="T1499",
        category="Error Handling",
        description=(
            "Ignoring the boolean return value of `.send()` or `.call()` causes "
            "silent transfer failures while contract accounting proceeds as if paid."
        ),
        remediation=(
            "Capture `(bool ok, ) = target.call{...}(\"\"); require(ok, \"Transfer failed\");` "
            "or use OpenZeppelin `Address.sendValue`."
        ),
    ),
    "WEB3-008": Web3Rule(
        rule_id="WEB3-008",
        title="Outdated (<0.8.0) or Floating Solidity Compiler Pragma (SWC-101/103)",
        severity="HIGH",
        cwe="CWE-190",
        mitre_attack="T1190",
        category="Compiler & Arithmetic Safety",
        description=(
            "Solidity `<0.8.0` lacks built-in arithmetic overflow/underflow checks, "
            "and floating pragmas (`^`, `>=`) risk non-deterministic builds with "
            "buggy compiler versions."
        ),
        remediation=(
            "Pin an exact modern compiler version (e.g., `pragma solidity 0.8.28;`)."
        ),
    ),
    "WEB3-009": Web3Rule(
        rule_id="WEB3-009",
        title="Unprotected Upgradeable Proxy `initialize()` Function",
        severity="HIGH",
        cwe="CWE-284",
        mitre_attack="T1078",
        category="Proxy & Execution Safety",
        description=(
            "Exposing an `external`/`public` `initialize()` function without the "
            "`initializer` modifier allows an attacker to re-initialize the contract "
            "and hijack ownership."
        ),
        remediation=(
            "Protect `initialize()` with OpenZeppelin's `initializer` modifier and "
            "call `_disableInitializers()` in the implementation constructor."
        ),
    ),
    "WEB3-010": Web3Rule(
        rule_id="WEB3-010",
        title="Flash-Loan Manipulable AMM Spot-Price Oracle (`getReserves()`)",
        severity="HIGH",
        cwe="CWE-20",
        mitre_attack="T1190",
        category="DeFi Oracle Security",
        description=(
            "Reading AMM pool spot reserves via `getReserves()` for collateral or "
            "swap pricing is trivially manipulable within a single flash-loan transaction."
        ),
        remediation=(
            "Use decentralized Chainlink price feeds (with staleness & sequencer checks) "
            "or manipulation-resistant Uniswap v3 TWAP oracles."
        ),
    ),
    "WEB3-011": Web3Rule(
        rule_id="WEB3-011",
        title="Raw `ecrecover` Signature Malleability / Zero-Address Risk (SWC-117)",
        severity="MEDIUM",
        cwe="CWE-347",
        mitre_attack="T1078",
        category="Cryptography & Signatures",
        description=(
            "Using raw `ecrecover(...)` directly without zero-address checks, EIP-712 "
            "domain separation, and lower-s malleability checks risks signature replay "
            "or invalid-signature bypass."
        ),
        remediation=(
            "Use OpenZeppelin `ECDSA.recover` with EIP-712 typed structured data, "
            "`block.chainid`, and per-user nonces."
        ),
    ),
    "WEB3-012": Web3Rule(
        rule_id="WEB3-012",
        title="Unbounded Loop Over Dynamic Storage Array (Gas Griefing, SWC-128)",
        severity="MEDIUM",
        cwe="CWE-400",
        mitre_attack="T1499",
        category="Gas & DoS Resilience",
        description=(
            "Iterating over an unbounded dynamic array (`for (...; i < arr.length; i++)`) "
            "can exceed the block gas limit and permanently brick withdrawals or payouts."
        ),
        remediation=(
            "Replace push-payout loops with pull-over-push withdrawal patterns or "
            "bounded pagination."
        ),
    ),
}


WEB3_FILE_KEYWORDS = (
    "hardhat",
    "foundry",
    "truffle",
    "deploy",
    "vault",
    "token",
    "erc20",
    "erc721",
    "proxy",
    "staking",
    "swap",
    "oracle",
    "contract",
)

WEB3_EXTENSIONS = {".sol", ".toml", ".js", ".ts", ".env"}

CONTENT_MARKERS = re.compile(
    r"(?i)(?:pragma\s+solidity|contract\s+\w+|delegatecall|selfdestruct|tx\.origin|"
    r"ecrecover|getReserves\(|hardhat|foundry|ethers\.Wallet|web3\.eth)"
)

PLACEHOLDER_VALUES = re.compile(
    r"(?i)^(?:\$\{[^}]+\}|\$[A-Z0-9_]+|process\.env\.|os\.environ|<[^>]+>|YOUR_|REPLACE_|EXAMPLE|REDACTED|\*{3,}|0x0{64})$"
)


# Compiled rule regexes
_RE_WEB3_001 = re.compile(r"\.call\s*\{\s*value\s*:")
_RE_WEB3_001_GUARD = re.compile(r"\bnonReentrant\b")

_RE_WEB3_002 = re.compile(r"\.delegatecall\s*\(")

_RE_WEB3_003 = re.compile(r"\b(?:selfdestruct|suicide)\s*\(")

_RE_WEB3_004_NAMED = re.compile(
    r"(?i)(?:PRIVATE_KEY|DEPLOYER_KEY|WALLET_KEY|MNEMONIC|SEED_PHRASE)\s*[:=]\s*[\"']?([^\"'\s,;]+)[\"']?"
)
_RE_WEB3_004_HEX = re.compile(r"[\"'](0x[0-9a-fA-F]{64})[\"']")

_RE_WEB3_005 = re.compile(r"\btx\.origin\b")

_RE_WEB3_006 = re.compile(
    r"keccak256\s*\([^)]*(?:block\.timestamp|block\.difficulty|block\.prevrandao|blockhash\()"
)

_RE_WEB3_007 = re.compile(r"^\s*[A-Za-z0-9_().\[\]]+\.(?:send|call)\s*\(")

_RE_WEB3_008 = re.compile(
    r"^\s*pragma\s+solidity\s+(?:\^|>=|<=|<|>|0\.[4567]\.)"
)

_RE_WEB3_009 = re.compile(r"\bfunction\s+initialize\s*\([^)]*\)\s*(?:external|public)\b")
_RE_WEB3_009_MOD = re.compile(r"\binitializer\b")

_RE_WEB3_010 = re.compile(r"\.getReserves\s*\(\s*\)")

_RE_WEB3_011 = re.compile(r"\becrecover\s*\(")

_RE_WEB3_012 = re.compile(r"\bfor\s*\([^;]*;\s*\w+\s*<\s*\w+\.length\s*;")


def _redact_evidence(snippet: str) -> str:
    cleaned = snippet.strip()
    if len(cleaned) > 180:
        cleaned = cleaned[:177] + "..."

    def _mask(match: re.Match[str]) -> str:
        if match.group(4):
            return "[REDACTED_HEX_KEY]"
        prefix, secret, suffix = match.group(1), match.group(2), match.group(3)
        if PLACEHOLDER_VALUES.match(secret):
            return match.group(0)
        return f"{prefix}[REDACTED]{suffix}"

    return SECRET_REDACT_REGEX.sub(_mask, cleaned)


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("//", "/*", "*", "#"))


def _compute_risk_and_grade(findings: List[Web3Finding]) -> Tuple[int, str]:
    score = min(100, sum(SEVERITY_WEIGHTS.get(f.severity, 1) for f in findings))
    if score == 0:
        grade = "A"
    elif score <= 20:
        grade = "B"
    elif score <= 45:
        grade = "C"
    elif score <= 70:
        grade = "D"
    else:
        grade = "F"
    return score, grade


class SmartContractWeb3Auditor:
    """Static security auditor for Solidity/EVM smart contracts and Web3 configs."""

    def is_candidate_file(self, path: Path) -> bool:
        if path.suffix.lower() == ".sol":
            return True
        name_lower = path.name.lower()
        if any(kw in name_lower for kw in WEB3_FILE_KEYWORDS) and path.suffix.lower() in WEB3_EXTENSIONS:
            return True
        if path.suffix.lower() in WEB3_EXTENSIONS:
            try:
                if path.stat().st_size > MAX_FILE_BYTES:
                    return False
                head = path.read_text(encoding="utf-8", errors="ignore")[:8192]
                return bool(CONTENT_MARKERS.search(head))
            except OSError:
                return False
        return False

    def audit_content(self, content: str, file_path: str) -> List[Web3Finding]:
        findings: List[Web3Finding] = []
        seen: set[str] = set()
        lines = content.splitlines()
        is_sol = Path(file_path).suffix.lower() == ".sol"

        def add_finding(rule_id: str, line_no: int, raw_line: str) -> None:
            rule = RULES[rule_id]
            evidence = _redact_evidence(raw_line)
            finding = Web3Finding(
                rule_id=rule.rule_id,
                title=rule.title,
                severity=rule.severity,
                cwe=rule.cwe,
                mitre_attack=rule.mitre_attack,
                category=rule.category,
                file_path=file_path,
                line_number=line_no,
                evidence=evidence,
                remediation=rule.remediation,
            )
            if finding.fingerprint not in seen:
                seen.add(finding.fingerprint)
                findings.append(finding)

        def recent_context(idx_zero: int, window: int = 8) -> str:
            start = max(0, idx_zero - window)
            return "\n".join(lines[start : idx_zero + 1])

        for idx, line in enumerate(lines, start=1):
            if not line.strip() or _is_comment_line(line):
                continue

            ctx = recent_context(idx - 1)

            # WEB3-004: Hardcoded private key or mnemonic (applies to all Web3 files)
            m_named = _RE_WEB3_004_NAMED.search(line)
            if m_named:
                val = m_named.group(1).strip()
                if len(val) >= 12 and not PLACEHOLDER_VALUES.match(val):
                    add_finding("WEB3-004", idx, line)
            elif not is_sol:
                m_hex = _RE_WEB3_004_HEX.search(line)
                if m_hex and not PLACEHOLDER_VALUES.match(m_hex.group(1)):
                    add_finding("WEB3-004", idx, line)

            if not is_sol:
                continue

            # WEB3-001: External value call without nonReentrant guard in enclosing context
            if _RE_WEB3_001.search(line) and not _RE_WEB3_001_GUARD.search(ctx):
                add_finding("WEB3-001", idx, line)

            # WEB3-002: Arbitrary delegatecall
            if _RE_WEB3_002.search(line):
                add_finding("WEB3-002", idx, line)

            # WEB3-003: selfdestruct / suicide
            if _RE_WEB3_003.search(line):
                add_finding("WEB3-003", idx, line)

            # WEB3-005: tx.origin authentication
            if _RE_WEB3_005.search(line):
                add_finding("WEB3-005", idx, line)

            # WEB3-006: Weak on-chain randomness
            if _RE_WEB3_006.search(line):
                add_finding("WEB3-006", idx, line)

            # WEB3-007: Unchecked low-level send/call return value
            if _RE_WEB3_007.search(line):
                add_finding("WEB3-007", idx, line)

            # WEB3-008: Outdated or floating Solidity pragma
            if _RE_WEB3_008.search(line):
                add_finding("WEB3-008", idx, line)

            # WEB3-009: Unprotected initialize() missing initializer modifier
            if _RE_WEB3_009.search(line) and not _RE_WEB3_009_MOD.search(line):
                add_finding("WEB3-009", idx, line)

            # WEB3-010: AMM spot-price getReserves() oracle manipulation
            if _RE_WEB3_010.search(line):
                add_finding("WEB3-010", idx, line)

            # WEB3-011: Raw ecrecover usage
            if _RE_WEB3_011.search(line):
                add_finding("WEB3-011", idx, line)

            # WEB3-012: Unbounded loop over dynamic array
            if _RE_WEB3_012.search(line):
                add_finding("WEB3-012", idx, line)

        return findings

    def audit_file(self, path: Path, base_dir: Path | None = None) -> List[Web3Finding]:
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        rel = str(path.relative_to(base_dir)) if base_dir else str(path)
        return self.audit_content(content, rel)

    def audit_directory(self, target_dir: str | Path) -> Web3AuditReport:
        root = Path(target_dir).resolve()
        all_findings: List[Web3Finding] = []
        seen_fingerprints: set[str] = set()
        scanned_files = 0

        if root.is_file():
            scanned_files = 1
            for finding in self.audit_file(root, root.parent):
                if finding.fingerprint not in seen_fingerprints:
                    seen_fingerprints.add(finding.fingerprint)
                    all_findings.append(finding)
        else:
            for dirpath, dirnames, filenames in os.walk(root):
                dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                for fname in sorted(filenames):
                    fpath = Path(dirpath) / fname
                    if not self.is_candidate_file(fpath):
                        continue
                    scanned_files += 1
                    for finding in self.audit_file(fpath, root):
                        if finding.fingerprint not in seen_fingerprints:
                            seen_fingerprints.add(finding.fingerprint)
                            all_findings.append(finding)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
        all_findings.sort(
            key=lambda f: (
                severity_order.get(f.severity, 5),
                f.rule_id,
                f.file_path,
                f.line_number,
            )
        )

        risk_score, grade = _compute_risk_and_grade(all_findings)
        by_sev: Dict[str, int] = {}
        by_cat: Dict[str, int] = {}
        for f in all_findings:
            by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
            by_cat[f.category] = by_cat.get(f.category, 0) + 1

        return Web3AuditReport(
            target=str(root),
            scanned_files=scanned_files,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
            summary_by_severity=by_sev,
            summary_by_category=by_cat,
        )


def audit_web3_contracts(target_path: str | Path) -> Web3AuditReport:
    """Convenience entrypoint for auditing Solidity/Web3 contracts and configs."""
    return SmartContractWeb3Auditor().audit_directory(target_path)
