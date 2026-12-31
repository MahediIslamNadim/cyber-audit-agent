"""RT-50: Web3, Smart Contract (Solidity) & Blockchain RPC Security Auditor.

Pure-stdlib static security auditor for Solidity smart contracts, Web3 dApp
backends/frontends, Hardhat/Foundry/Truffle configs, and Ethereum/EVM JSON-RPC
node configurations. Designed for Docker-free Ubuntu VPS deployment.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MAX_FILE_BYTES = 1_048_576  # 1 MB bounded read

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        "venv",
        ".venv",
        "env",
        "dist",
        "build",
        "out",
        "artifacts",
        "cache",
        "typechain",
        "typechain-types",
        "coverage",
    }
)

SCANNABLE_EXTENSIONS = frozenset(
    {
        ".sol",
        ".vy",
        ".py",
        ".js",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".jsx",
        ".json",
        ".yaml",
        ".yml",
        ".toml",
        ".env",
        ".sh",
        ".bash",
        ".conf",
        ".cfg",
        ".ini",
        ".service",
    }
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "critical": 25,
    "high": 15,
    "medium": 8,
    "low": 3,
}

# Patterns for redacting sensitive credentials in evidence snippets
_REDACT_PATTERNS = (
    re.compile(r"\b(?:0x)?[0-9a-fA-F]{64}\b"),
    re.compile(
        r"""(["']?(?:mnemonic|seed_?phrase|private_?key|wallet_?key|deployer_?key|signer_?key)["']?\s*[:=]\s*["']?)([^"'\n\r,}]{8,})(["']?)""",
        re.IGNORECASE,
    ),
)


def _redact_snippet(line: str) -> str:
    """Mask private keys and seed phrases before storing evidence snippets."""
    redacted = _REDACT_PATTERNS[0].sub("[REDACTED]", line)
    redacted = _REDACT_PATTERNS[1].sub(r"\1[REDACTED]\3", redacted)
    return redacted.strip()[:240]


@dataclass(frozen=True)
class AuditRule:
    """Definition of a Web3 / Smart Contract static audit rule."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    description: str
    remediation: str
    pattern: re.Pattern[str]
    file_extensions: frozenset[str] = field(default_factory=frozenset)


@dataclass
class Web3Finding:
    """Single finding produced by the Web3 & Smart Contract auditor."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre_attack: str
    file_path: str
    line_number: int
    snippet: str
    description: str
    remediation: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class Web3AuditReport:
    """Aggregated report for a Web3, Smart Contract & Blockchain RPC audit."""

    target: str
    files_scanned: int
    findings: list[Web3Finding] = field(default_factory=list)
    skipped_files: list[str] = field(default_factory=list)

    @property
    def severity_counts(self) -> dict[str, int]:
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    @property
    def risk_score(self) -> int:
        total = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in self.findings)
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

    def to_dict(self) -> dict[str, Any]:
        return {
            "auditor": "RT-50 Web3, Smart Contract & Blockchain RPC Security Auditor",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "skipped_files": self.skipped_files,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_json(self, indent: int = 2) -> str:
        return json.dumps(self.to_dict(), indent=indent)

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# RT-50 Web3, Smart Contract & Blockchain RPC Security Audit",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Breakdown:** Critical: {counts['critical']} | "
                f"High: {counts['high']} | Medium: {counts['medium']} | Low: {counts['low']}"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No Web3, smart contract, or blockchain RPC security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "## Findings",
                "",
                "| Rule | Severity | CWE | File:Line | Issue |",
                "|------|----------|-----|-----------|-------|",
            ]
        )
        for f in self.findings:
            lines.append(
                f"| `{f.rule_id}` | **{f.severity.upper()}** | {f.cwe} | "
                f"`{f.file_path}:{f.line_number}` | {f.title} |"
            )
        lines.append("")
        lines.append("## Remediation Summary")
        lines.append("")
        seen_rules: set[str] = set()
        for f in self.findings:
            if f.rule_id not in seen_rules:
                seen_rules.add(f.rule_id)
                lines.append(f"- **{f.rule_id} ({f.title}):** {f.remediation}")
        return "\n".join(lines)


RULES: tuple[AuditRule, ...] = (
    AuditRule(
        rule_id="WEB3-001",
        title="Hardcoded Wallet Private Key or BIP-39 Seed Mnemonic",
        severity="critical",
        cwe="CWE-798",
        mitre_attack="T1552.001",
        description=(
            "A wallet private key (64-hex EVM key) or BIP-39 mnemonic seed phrase appears "
            "hardcoded in source or configuration files, risking immediate fund drain."
        ),
        remediation=(
            "Remove hardcoded keys/mnemonics immediately, rotate compromised wallets, and load "
            "signing keys from hardware wallets, KMS/HSM, or encrypted runtime secret managers."
        ),
        pattern=re.compile(
            r"""(?:["']?(?:private_?key|wallet_?(?:private_?)?key|deployer_?key|signer_?key|eth_?private_?key)["']?\s*[:=]\s*["']?(?:0x)?[0-9a-fA-F]{64}["']?"""
            r"""|["']?(?:mnemonic|seed_?phrase|wallet_?seed)["']?\s*[:=]\s*["'][a-z]{3,12}(?:\s+[a-z]{3,12}){11,23}["'])""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="WEB3-002",
        title="Exposed Blockchain JSON-RPC Node or Sensitive Admin/Personal/Debug API",
        severity="critical",
        cwe="CWE-284",
        mitre_attack="T1190",
        description=(
            "Blockchain RPC node binds to all interfaces (0.0.0.0), enables insecure account "
            "unlocking, or exposes privileged RPC namespaces (admin, personal, debug, miner)."
        ),
        remediation=(
            "Bind JSON-RPC strictly to 127.0.0.1 or a private authenticated reverse proxy, "
            "disable --allow-insecure-unlock, and restrict --http.api to minimal read-only namespaces."
        ),
        pattern=re.compile(
            r"""(?:--(?:http|ws|rpc)\.?addr(?:=|\s+)["']?0\.0\.0\.0["']?"""
            r"""|--allow-insecure-unlock"""
            r"""|--(?:http|ws|rpc)\.?api(?:=|\s+)["']?[^\s"']*\b(?:admin|personal|debug|miner)\b"""
            r"""|["']?(?:rpc_?url|http_?addr|rpc_?host)["']?\s*[:=]\s*["']?(?:https?://)?0\.0\.0\.0(?::854[56])?["']?)""",
            re.IGNORECASE,
        ),
    ),
    AuditRule(
        rule_id="WEB3-003",
        title="Unsafe delegatecall or selfdestruct in Smart Contract",
        severity="critical",
        cwe="CWE-829",
        mitre_attack="T1059",
        description=(
            "Solidity contract invokes delegatecall or selfdestruct/suicide, which can lead to "
            "arbitrary storage takeover or permanent contract destruction if not strictly guarded."
        ),
        remediation=(
            "Restrict delegatecall targets to immutable, audited implementation contracts (e.g., "
            "OpenZeppelin UUPS/Transparent proxies) and remove deprecated selfdestruct calls."
        ),
        pattern=re.compile(
            r"""(?:\.\s*delegatecall\s*\(|\b(?:selfdestruct|suicide)\s*\()""",
            re.IGNORECASE,
        ),
        file_extensions=frozenset({".sol"}),
    ),
    AuditRule(
        rule_id="WEB3-004",
        title="Low-Level External Value Call / Reentrancy Risk",
        severity="high",
        cwe="CWE-841",
        mitre_attack="T1190",
        description=(
            "Low-level external call with value transfer (.call{value:...}, .call.value, or .send) "
            "detected. Without Checks-Effects-Interactions and a ReentrancyGuard, contracts are "
            "vulnerable to reentrancy or silent send failures."
        ),
        remediation=(
            "Apply OpenZeppelin ReentrancyGuard (nonReentrant), follow the Checks-Effects-Interactions "
            "pattern before external calls, and always assert the boolean return value."
        ),
        pattern=re.compile(
            r"""(?:\.\s*call\s*\{\s*value\s*:|\.\s*call\s*\.\s*value\s*\(|\.\s*send\s*\()""",
            re.IGNORECASE,
        ),
        file_extensions=frozenset({".sol"}),
    ),
    AuditRule(
        rule_id="WEB3-005",
        title="Insecure tx.origin Authorization Check",
        severity="high",
        cwe="CWE-287",
        mitre_attack="T1078",
        description=(
            "Using tx.origin for authentication allows malicious intermediary contracts to "
            "impersonate the original transaction sender via phishing."
        ),
        remediation="Replace tx.origin with msg.sender for all authorization and ownership checks.",
        pattern=re.compile(
            r"""(?:require\s*\([^;\n]*\btx\.origin\b|\bif\s*\([^;\n]*\btx\.origin\b|\btx\.origin\s*[!=]=)""",
            re.IGNORECASE,
        ),
        file_extensions=frozenset({".sol"}),
    ),
    AuditRule(
        rule_id="WEB3-006",
        title="Weak On-Chain Randomness or Floating Solidity Pragma",
        severity="medium",
        cwe="CWE-330",
        mitre_attack="T1565",
        description=(
            "Contract relies on predictable block variables (block.timestamp, block.prevrandao, "
            "block.difficulty, blockhash) for randomness or uses a floating Solidity compiler pragma."
        ),
        remediation=(
            "Use verifiable off-chain randomness (e.g., Chainlink VRF) instead of block attributes "
            "and pin an exact audited Solidity compiler version (e.g., pragma solidity 0.8.24;)."
        ),
        pattern=re.compile(
            r"""(?:keccak256\s*\([^;\n]*\b(?:block\.timestamp|block\.difficulty|block\.prevrandao|blockhash\s*\()"""
            r"""|\bpragma\s+solidity\s+(?:\^|>=|>)\s*0\.\d+)""",
            re.IGNORECASE,
        ),
        file_extensions=frozenset({".sol"}),
    ),
)


class Web3SmartContractAuditor:
    """Static security auditor for Web3, Solidity smart contracts, and RPC nodes."""

    def __init__(self, max_file_bytes: int = MAX_FILE_BYTES) -> None:
        self.max_file_bytes = max_file_bytes

    def _is_scannable(self, path: Path) -> bool:
        name = path.name.lower()
        if name in {".env", ".env.local", ".env.production", ".env.development"}:
            return True
        if name.startswith(".env."):
            return True
        return path.suffix.lower() in SCANNABLE_EXTENSIONS

    def scan_text(self, text: str, file_path: str = "<memory>") -> list[Web3Finding]:
        """Scan in-memory source or config text against all applicable rules."""
        findings: list[Web3Finding] = []
        ext = Path(file_path).suffix.lower()
        has_reentrancy_guard = bool(re.search(r"\bnonReentrant\b", text))

        for line_number, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("//", "#", "/*", "*")):
                continue
            for rule in RULES:
                if rule.file_extensions and ext and ext not in rule.file_extensions:
                    continue
                if rule.pattern.search(line):
                    # Reduce false positives on WEB3-004 if nonReentrant guard is present
                    if rule.rule_id == "WEB3-004" and has_reentrancy_guard and ".send(" not in line:
                        continue
                    findings.append(
                        Web3Finding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            cwe=rule.cwe,
                            mitre_attack=rule.mitre_attack,
                            file_path=file_path,
                            line_number=line_number,
                            snippet=_redact_snippet(line),
                            description=rule.description,
                            remediation=rule.remediation,
                        )
                    )
        return findings

    def scan_file(self, file_path: str | Path) -> tuple[list[Web3Finding], bool]:
        """Scan a single file safely within the byte limit. Returns (findings, skipped)."""
        path = Path(file_path)
        try:
            size = path.stat().st_size
            if size > self.max_file_bytes:
                return [], True
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return [], True
        return self.scan_text(content, str(path)), False

    def scan_directory(self, directory: str | Path) -> Web3AuditReport:
        """Recursively scan a repository or project directory."""
        root = Path(directory)
        report = Web3AuditReport(target=str(root), files_scanned=0)

        if root.is_file():
            findings, skipped = self.scan_file(root)
            if skipped:
                report.skipped_files.append(str(root))
            else:
                report.files_scanned = 1
                report.findings.extend(findings)
            return report

        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                fpath = Path(dirpath) / fname
                if not self._is_scannable(fpath):
                    continue
                findings, skipped = self.scan_file(fpath)
                if skipped:
                    report.skipped_files.append(str(fpath))
                else:
                    report.files_scanned += 1
                    report.findings.extend(findings)
        return report


def run_web3_smartcontract_audit(target: str | Path) -> Web3AuditReport:
    """Convenience entrypoint to run the RT-50 Web3 & Smart Contract audit."""
    auditor = Web3SmartContractAuditor()
    return auditor.scan_directory(target)
