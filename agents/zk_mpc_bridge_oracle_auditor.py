"""Zero-Knowledge Proof (ZK-SNARK/STARK), MPC Threshold Crypto, Cross-Chain Bridge & DeFi Oracle Auditor (RT-114).

Pure Python 3 stdlib static security auditor detecting disabled ZK proof/circuit
verification, cross-chain bridge quorum/Merkle/replay bypasses, weak MPC threshold
parameters or nonce reuse, hardcoded validator/MPC secrets, single-source spot
oracles, missing reentrancy/timelock guards, plaintext MPC P2P links, weak
Fiat-Shamir domain separation, and ZK witness leakage.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Sequence, Tuple

SEVERITY_WEIGHTS: Dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

SUPPORTED_EXTENSIONS = {
    ".py",
    ".js",
    ".ts",
    ".go",
    ".java",
    ".rs",
    ".sol",
    ".circom",
    ".c",
    ".cpp",
    ".h",
    ".json",
    ".yaml",
    ".yml",
    ".toml",
    ".ini",
    ".cfg",
    ".conf",
    ".env",
    ".xml",
    ".properties",
    ".sh",
    ".tf",
    ".hcl",
}

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
    "dist",
    "build",
}

_CRED_REDACT_RE = re.compile(
    r"""(?i)\b(mpc_key_share_secret|bridge_validator_privkey|zk_prover_trapdoor|oracle_signer_private_key|relayer_wallet_mnemonic|tss_party_hmac_key|sequencer_signing_key)['"]?\s*[:=]\s*['"]?([^\s'",;}{]+)['"]?"""
)


@dataclass(frozen=True)
class AuditRule:
    """Declarative static security rule for ZK, MPC, cross-chain bridges, and DeFi oracles."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    description: str
    remediation: str
    patterns: Tuple[re.Pattern[str], ...]
    safe_patterns: Tuple[re.Pattern[str], ...] = ()


@dataclass
class AuditFinding:
    """Single deduplicated ZK / MPC / bridge / oracle security finding."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    file_path: str
    line_number: int
    evidence: str
    description: str
    remediation: str
    fingerprint: str

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "severity": self.severity,
            "cwe": self.cwe,
            "mitre": self.mitre,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "evidence": self.evidence,
            "description": self.description,
            "remediation": self.remediation,
            "fingerprint": self.fingerprint,
        }


@dataclass
class AuditReport:
    """Aggregated ZK, MPC, cross-chain bridge & DeFi oracle security audit report."""

    target: str
    files_scanned: int
    findings: List[AuditFinding] = field(default_factory=list)
    risk_score: int = 0
    grade: str = "A"

    @property
    def severity_counts(self) -> Dict[str, int]:
        counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        for finding in self.findings:
            if finding.severity in counts:
                counts[finding.severity] += 1
        return counts

    def to_dict(self) -> Dict[str, Any]:
        return {
            "auditor": "zk_mpc_bridge_oracle_auditor",
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "severity_counts": self.severity_counts,
            "risk_score": self.risk_score,
            "grade": self.grade,
            "findings": [f.to_dict() for f in self.findings],
        }

    def to_markdown(self) -> str:
        counts = self.severity_counts
        lines = [
            "# ZK Proof, MPC, Cross-Chain Bridge & DeFi Oracle Security Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.grade}**)",
            (
                f"- **Severity Breakdown:** CRITICAL={counts['CRITICAL']}, "
                f"HIGH={counts['HIGH']}, MEDIUM={counts['MEDIUM']}, LOW={counts['LOW']}"
            ),
            "",
        ]
        if not self.findings:
            lines.append("No ZK, MPC, cross-chain bridge, or DeFi oracle security findings detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Evidence |",
                "| --- | --- | --- | --- | --- | --- |",
            ]
        )
        for f in self.findings:
            safe_ev = f.evidence.replace("|", "\\|")
            lines.append(
                f"| {f.rule_id} | {f.severity} | {f.cwe} | {f.mitre} | "
                f"`{f.file_path}:{f.line_number}` | `{safe_ev}` |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> Dict[str, Any]:
        severity_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        rules_index: Dict[str, Dict[str, Any]] = {}
        results: List[Dict[str, Any]] = []

        for f in self.findings:
            if f.rule_id not in rules_index:
                rules_index[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "severity": f.severity,
                        "cwe": f.cwe,
                        "mitre": f.mitre,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": severity_map.get(f.severity, "warning"),
                    "message": {"text": f"{f.title}: {f.evidence}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "partialFingerprints": {"primaryLocationLineHash": f.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "ZKMPCBridgeOracleAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_index.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


RULES: Tuple[AuditRule, ...] = (
    AuditRule(
        rule_id="ZKMPC-001",
        title="Disabled ZK Proof Verification, Public Input Range Check, or Setup Verification",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1565.002",
        description=(
            "ZK-SNARK/STARK proof verification, Groth16 public-input field checks, or "
            "trusted-setup ceremony transcript verification is disabled, permitting forged proofs."
        ),
        remediation=(
            "Enforce full on-chain/off-chain proof verification, validate all public "
            "inputs against the scalar field modulus, and verify trusted-setup transcripts."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:zk_verify_proof|groth16_check_public_inputs|trusted_setup_verify_transcript)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:zk_skip_snark_verification)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-002",
        title="Cross-Chain Bridge Missing Quorum Threshold, Merkle Proof, or Replay Nonce Guard",
        severity="CRITICAL",
        cwe="CWE-345",
        mitre="T1565.002",
        description=(
            "Cross-chain bridge disables Merkle inclusion proof verification, validator "
            "quorum threshold checks, or replay nonce tracking, risking catastrophic bridge drain."
        ),
        remediation=(
            "Verify Merkle/state-root proofs against light-client headers, enforce >=2/3 "
            "validator quorum thresholds, and persist monotonic domain-separated nonces."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:bridge_verify_merkle_proof|bridge_quorum_threshold_check|bridge_replay_nonce_check)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:bridge_single_signer_override)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-003",
        title="Weak MPC Threshold (t=1), Nonce Reuse, or Unverified DKG Commitments",
        severity="CRITICAL",
        cwe="CWE-327",
        mitre="T1600",
        description=(
            "MPC/TSS configuration sets a single-party threshold (t=1), allows signing "
            "nonce reuse, or disables DKG commitment verification and cheater identification."
        ),
        remediation=(
            "Enforce multi-party threshold t>=2 of n, require verifiable Feldman/Pedersen "
            "DKG commitments with identifiable aborts, and guarantee single-use nonces."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:mpc_threshold_min_signers)['"]?\s*[:=]\s*['"]?1\b"""
            ),
            re.compile(
                r"""(?i)\b(?:mpc_allow_nonce_reuse)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:mpc_dkg_verify_commitments|tss_cheater_identification)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-004",
        title="Hardcoded MPC Key-Share, Bridge Validator Key, ZK Trapdoor, or Oracle Private Key",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Static MPC key shares, bridge validator private keys, ZK toxic-waste trapdoors, "
            "oracle signing keys, or relayer mnemonics are hardcoded in source or config."
        ),
        remediation=(
            "Store MPC shares and validator keys inside hardware enclaves/HSMs referenced "
            "via runtime secrets injection, destroy ZK toxic waste, and rotate exposed keys."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:mpc_key_share_secret|bridge_validator_privkey|zk_prover_trapdoor|oracle_signer_private_key|relayer_wallet_mnemonic|tss_party_hmac_key|sequencer_signing_key)['"]?\s*[:=]\s*['"]?[A-Za-z0-9_\-!@#$%^&*]{6,}['"]?"""
            ),
        ),
        safe_patterns=(
            re.compile(r"""(?i)(?:\$\{|os\.environ|getenv|vault:|secret_ref|hsm:|kms:|enclave:|<redacted>|changeme|placeholder|example)"""),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-005",
        title="Single-Source Spot-Price DeFi Oracle Without TWAP, Staleness, or Deviation Guard",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565.001",
        description=(
            "DeFi pricing relies on manipulable single-source spot prices or disables "
            "TWAP smoothing, heartbeat staleness checks, or deviation circuit breakers."
        ),
        remediation=(
            "Aggregate multi-source decentralized price feeds with TWAP smoothing, "
            "strict max-staleness timestamps, and bounded price-deviation circuit breakers."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:oracle_staleness_check|oracle_twap_enabled|oracle_deviation_circuit_breaker)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:oracle_spot_price_only)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-006",
        title="Missing Reentrancy Guard, Flash-Loan Invariant Check, or Slippage Bounds",
        severity="HIGH",
        cwe="CWE-362",
        mitre="T1565.002",
        description=(
            "Settlement or bridge contract configuration disables reentrancy locks, "
            "flash-loan invariant checks, minimum slippage bounds, or withdrawal rate limits."
        ),
        remediation=(
            "Follow Checks-Effects-Interactions with nonReentrant locks, enforce slippage "
            "floors, validate post-call accounting invariants, and rate-limit bridge outflows."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:reentrancy_guard_enabled|flashloan_invariant_check|min_amount_out_slippage_check|bridge_withdraw_rate_limit)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-007",
        title="Unprotected Upgradeable Proxy Admin, Missing Timelock, or Single-EOA Mint Control",
        severity="HIGH",
        cwe="CWE-284",
        mitre="T1078",
        description=(
            "Protocol upgrade proxies lack timelock delays, governance omits multisig "
            "requirements, or a single EOA can unilaterally mint or bypass bridge timelocks."
        ),
        remediation=(
            "Transfer proxy/mint ownership to a hardware-backed multisig behind a >=24h "
            "timelock contract with emergency pause-only guardian separation."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:proxy_upgrade_timelock_enabled|governance_multisig_required)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:allow_single_eoa_mint|bridge_admin_timelock_bypass)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-008",
        title="Unencrypted MPC P2P Transport or Unauthenticated Relayer/Oracle Endpoint",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "MPC party-to-party signing channels omit mutual-TLS, relayer RPC lacks "
            "authentication, or oracle feeds use plaintext http:// / ws:// transport."
        ),
        remediation=(
            "Require mutual-TLS (mTLS) with pinned party certificates for MPC P2P rounds, "
            "authenticate relayer RPCs, and use HTTPS/WSS for all oracle feeds."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:mpc_p2p_mtls_enabled|relayer_rpc_auth_required)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:mpc_channel_plaintext)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
            re.compile(
                r"""(?i)\b(?:oracle_feed_url)['"]?\s*[:=]\s*['"]?(?:http://|ws://)"""
            ),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-009",
        title="Disabled MPC Signing Audit Trail, Bridge Watchtower, or Oracle Heartbeat Alerting",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.001",
        description=(
            "MPC signing audit trails, independent bridge invariant watchtowers, oracle "
            "heartbeat alerts, or ZK verifier failure logs are disabled."
        ),
        remediation=(
            "Enable tamper-evident MPC signing logs, run independent bridge watchtowers "
            "with auto-pause triggers, and alert on oracle heartbeat/verifier anomalies."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:mpc_signing_audit_log|bridge_watchtower_enabled|oracle_heartbeat_alerting|zk_verifier_event_log)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-010",
        title="Weak Fiat-Shamir Domain Separation, Missing Witness Blinding, or Non-CSPRNG",
        severity="MEDIUM",
        cwe="CWE-330",
        mitre="T1557",
        description=(
            "Fiat-Shamir transcript omits domain separation (frozen-heart risk), ZK "
            "witness blinding or VRF verification is disabled, or MPC avoids a CSPRNG."
        ),
        remediation=(
            "Bind all public inputs and protocol tags into Fiat-Shamir transcripts, "
            "enable ZK blinding factors, verify VRF proofs, and use OS/HSM CSPRNGs."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:fiat_shamir_domain_sep|mpc_use_csprng|zk_witness_blinding_enabled|oracle_vrf_verify)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-011",
        title="Missing ZK Prover Memory Caps, Bridge Daily Outflow Caps, or Relayer Gas Ceilings",
        severity="MEDIUM",
        cwe="CWE-770",
        mitre="T1499",
        description=(
            "ZK prover memory limits, bridge daily outflow circuit breakers, relayer gas "
            "ceilings, or MPC session rate limits are disabled, risking DoS or drain."
        ),
        remediation=(
            "Configure bounded ZK prover memory/CPU quotas, enforce bridge daily outflow "
            "caps, cap relayer gas expenditure per tx, and rate-limit MPC signing sessions."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:zk_prover_memory_limit|bridge_daily_outflow_cap_enabled|relayer_gas_ceiling_enforced|mpc_session_rate_limit)['"]?\s*[:=]\s*['"]?(?:false|0|no|disabled)\b"""
            ),
        ),
    ),
    AuditRule(
        rule_id="ZKMPC-012",
        title="Verbose ZK Witness Dumping, Partial MPC Signature Logging, or Validator IP Leakage",
        severity="LOW",
        cwe="CWE-200",
        mitre="T1082",
        description=(
            "Production prover dumps private ZK witnesses, MPC logs partial signature "
            "shares, relayers emit verbose key traces, or validator IPs are publicly exposed."
        ),
        remediation=(
            "Disable witness and partial-signature debug logging in production and shield "
            "validator/MPC nodes behind sentry nodes or private VPN overlays."
        ),
        patterns=(
            re.compile(
                r"""(?i)\b(?:zk_debug_dump_witness|mpc_log_partial_signatures|relayer_verbose_key_trace|bridge_expose_validator_ips)['"]?\s*[:=]\s*['"]?(?:true|1|yes|enabled)\b"""
            ),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Redact secret values in matched evidence lines before reporting."""
    redacted = _CRED_REDACT_RE.sub(r"\1=[REDACTED]", line.strip())
    if len(redacted) > 180:
        return redacted[:177] + "..."
    return redacted


def _compute_fingerprint(rule_id: str, file_path: str, line_number: int, evidence: str) -> str:
    raw = f"{rule_id}|{file_path}|{line_number}|{evidence}".encode("utf-8", errors="ignore")
    return hashlib.sha256(raw).hexdigest()[:16]


def _compute_grade(risk_score: int) -> str:
    if risk_score == 0:
        return "A"
    if risk_score <= 15:
        return "B"
    if risk_score <= 35:
        return "C"
    if risk_score <= 60:
        return "D"
    return "F"


class ZKMPCBridgeOracleAuditor:
    """Static security auditor for ZK proofs, MPC/TSS, cross-chain bridges, and DeFi oracles."""

    def __init__(self, rules: Sequence[AuditRule] = RULES) -> None:
        self.rules: Tuple[AuditRule, ...] = tuple(rules)

    def _iter_files(self, target_path: Path) -> Iterable[Path]:
        if target_path.is_file():
            yield target_path
            return
        for root, dirs, files in os.walk(target_path):
            dirs[:] = sorted(d for d in dirs if d not in EXCLUDED_DIRS)
            for fname in sorted(files):
                fpath = Path(root) / fname
                if fpath.suffix.lower() in SUPPORTED_EXTENSIONS or fname.lower().startswith(".env"):
                    yield fpath

    def audit_file(self, file_path: str | Path) -> List[AuditFinding]:
        path = Path(file_path)
        findings: List[AuditFinding] = []
        seen: set[str] = set()
        try:
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return findings

        rel_path = str(path)
        for line_no, raw_line in enumerate(content.splitlines(), start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue
            for rule in self.rules:
                if any(sp.search(raw_line) for sp in rule.safe_patterns):
                    continue
                if any(pat.search(raw_line) for pat in rule.patterns):
                    evidence = _redact_evidence(raw_line)
                    fp = _compute_fingerprint(rule.rule_id, rel_path, line_no, evidence)
                    if fp in seen:
                        continue
                    seen.add(fp)
                    findings.append(
                        AuditFinding(
                            rule_id=rule.rule_id,
                            title=rule.title,
                            severity=rule.severity,
                            cwe=rule.cwe,
                            mitre=rule.mitre,
                            file_path=rel_path,
                            line_number=line_no,
                            evidence=evidence,
                            description=rule.description,
                            remediation=rule.remediation,
                            fingerprint=fp,
                        )
                    )
        return findings

    def audit_path(self, target: str | Path) -> AuditReport:
        target_path = Path(target)
        files_scanned = 0
        all_findings: List[AuditFinding] = []
        seen_fps: set[str] = set()

        for fpath in self._iter_files(target_path):
            files_scanned += 1
            for finding in self.audit_file(fpath):
                if finding.fingerprint not in seen_fps:
                    seen_fps.add(finding.fingerprint)
                    all_findings.append(finding)

        raw_score = sum(SEVERITY_WEIGHTS.get(f.severity, 0) for f in all_findings)
        risk_score = min(100, raw_score)
        grade = _compute_grade(risk_score)
        return AuditReport(
            target=str(target_path),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            grade=grade,
        )


def audit_zk_mpc_bridge_oracle(target: str | Path) -> AuditReport:
    """Convenience entry point to audit a file or directory for ZKMPC-001..ZKMPC-012."""
    return ZKMPCBridgeOracleAuditor().audit_path(target)


__all__ = [
    "AuditFinding",
    "AuditReport",
    "AuditRule",
    "RULES",
    "ZKMPCBridgeOracleAuditor",
    "audit_zk_mpc_bridge_oracle",
]
