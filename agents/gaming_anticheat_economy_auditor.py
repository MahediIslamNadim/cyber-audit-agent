"""RT-96: Gaming Backend, Multiplayer Netcode, Anti-Cheat & Virtual Economy Security Auditor.

Pure-Python 3 stdlib static Red Team auditor for multiplayer game backends
(Unity/Unreal/Godot/Nakama/PlayFab/Agones/Colyseus), UDP netcode, RCON admin
interfaces, anti-cheat enforcement, UGC mod sandboxes, and virtual economies.
"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Iterable

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 15,
    "MEDIUM": 8,
    "LOW": 3,
}

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".py",
        ".cs",
        ".cpp",
        ".hpp",
        ".h",
        ".go",
        ".rs",
        ".js",
        ".ts",
        ".lua",
        ".gd",
        ".yaml",
        ".yml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".properties",
        ".env",
    }
)

IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        "dist",
        "build",
        "target",
    }
)

_CRED_REDACT_RE = re.compile(
    r"(?i)(\b(?:rcon_?password|playfab_?secret_?key|nakama_?server_?key|"
    r"steam_?web_?api_?key|anticheat_?api_?secret|game_?admin_?token)\s*[:=]\s*)"
    r"(['\"]?[^\s'\",;}{]{6,}['\"]?)"
)


@dataclass(frozen=True)
class GamingSecurityRule:
    """Declarative rule definition for gaming backend & virtual economy auditing."""

    rule_id: str
    title: str
    severity: str
    cwe: str
    mitre: str
    description: str
    remediation: str
    patterns: tuple[re.Pattern[str], ...]
    safe_patterns: tuple[re.Pattern[str], ...] = ()


@dataclass
class GamingSecurityFinding:
    """Single deduplicated security finding emitted by GamingAntiCheatEconomyAuditor."""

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
    fingerprint: str = ""

    def __post_init__(self) -> None:
        if not self.fingerprint:
            raw = f"{self.rule_id}|{self.file_path}|{self.line_number}|{self.evidence}"
            self.fingerprint = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class GamingAuditReport:
    """Aggregated audit report with risk score, letter grade, and export helpers."""

    target: str
    files_scanned: int
    findings: list[GamingSecurityFinding] = field(default_factory=list)
    risk_score: int = 0
    risk_grade: str = "A"
    summary_by_severity: dict[str, int] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "files_scanned": self.files_scanned,
            "total_findings": len(self.findings),
            "risk_score": self.risk_score,
            "risk_grade": self.risk_grade,
            "summary_by_severity": dict(self.summary_by_severity),
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_markdown(self) -> str:
        lines: list[str] = [
            "# Gaming Backend, Multiplayer Netcode, Anti-Cheat & Virtual Economy Audit Report",
            "",
            f"- **Target:** `{self.target}`",
            f"- **Files Scanned:** {self.files_scanned}",
            f"- **Total Findings:** {len(self.findings)}",
            f"- **Risk Score:** {self.risk_score}/100 (Grade **{self.risk_grade}**)",
            "",
        ]
        if not self.findings:
            lines.append("No gaming backend, anti-cheat, or virtual economy security issues detected.")
            return "\n".join(lines)

        lines.extend(
            [
                "| Rule | Severity | CWE | MITRE | Location | Title |",
                "| :--- | :--- | :--- | :--- | :--- | :--- |",
            ]
        )
        for f in self.findings:
            loc = f"`{f.file_path}:{f.line_number}`"
            lines.append(
                f"| `{f.rule_id}` | **{f.severity}** | {f.cwe} | {f.mitre} | {loc} | {f.title} |"
            )
        return "\n".join(lines)

    def to_sarif(self) -> dict[str, Any]:
        """Export findings in SARIF 2.1.0 format for CI/CD code scanning."""
        severity_map = {
            "CRITICAL": "error",
            "HIGH": "error",
            "MEDIUM": "warning",
            "LOW": "note",
        }
        rules_meta: dict[str, dict[str, Any]] = {}
        results: list[dict[str, Any]] = []

        for f in self.findings:
            if f.rule_id not in rules_meta:
                rules_meta[f.rule_id] = {
                    "id": f.rule_id,
                    "name": f.title,
                    "shortDescription": {"text": f.title},
                    "fullDescription": {"text": f.description},
                    "help": {"text": f.remediation},
                    "properties": {
                        "cwe": f.cwe,
                        "mitre": f.mitre,
                        "severity": f.severity,
                    },
                }
            results.append(
                {
                    "ruleId": f.rule_id,
                    "level": severity_map.get(f.severity, "warning"),
                    "message": {
                        "text": f"{f.title} ({f.cwe}, {f.mitre}): {f.evidence}"
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": f.file_path},
                                "region": {"startLine": f.line_number},
                            }
                        }
                    ],
                    "fingerprints": {"primaryLocationLineHash": f.fingerprint},
                }
            )

        return {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "cyber-audit-agent/GamingAntiCheatEconomyAuditor",
                            "version": "1.0.0",
                            "rules": list(rules_meta.values()),
                        }
                    },
                    "results": results,
                }
            ],
        }


def _compile(pattern: str) -> re.Pattern[str]:
    return re.compile(pattern, re.IGNORECASE)


DEFAULT_RULES: tuple[GamingSecurityRule, ...] = (
    GamingSecurityRule(
        rule_id="GAME-001",
        title="Client-Authoritative Gameplay State, Movement, or Currency Trust",
        severity="CRITICAL",
        cwe="CWE-602",
        mitre="T1565",
        description=(
            "Game server trusts client-submitted coordinates, damage, or currency "
            "deltas without server-side authority, enabling speedhacks and god-mode."
        ),
        remediation=(
            "Enforce strict server-authoritative simulation for movement, combat, "
            "inventory, and currency mutations."
        ),
        patterns=(
            _compile(r"\b(?:trust_client_position|client_authoritative_currency|accept_client_damage)\s*[:=]\s*true\b"),
            _compile(r"\bserver_side_validation\s*[:=]\s*false\b"),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-002",
        title="Disabled Atomic Locking / Idempotency on Virtual Currency & Item Trade",
        severity="CRITICAL",
        cwe="CWE-362",
        mitre="T1565",
        description=(
            "Virtual economy trade or redemption flow disables transactional locking "
            "or idempotency keys, enabling concurrent item-duplication and double-spend."
        ),
        remediation=(
            "Wrap all inventory/currency transfers in serializable DB transactions "
            "with unique idempotency keys and row-level locking."
        ),
        patterns=(
            _compile(r"\b(?:inventory_trade_lock|economy_idempotency)\s*[:=]\s*false\b"),
            _compile(r"\ballow_concurrent_redemption\s*[:=]\s*true\b"),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-003",
        title="Hardcoded RCON Password, PlayFab/Nakama Key, or Anti-Cheat Secret",
        severity="CRITICAL",
        cwe="CWE-798",
        mitre="T1552.001",
        description=(
            "Plaintext RCON password, backend server key, Steam Web API key, or "
            "anti-cheat secret is hardcoded in server configs or source code."
        ),
        remediation=(
            "Inject RCON and backend API secrets via environment variables or a "
            "secrets manager and rotate any exposed credentials."
        ),
        patterns=(
            _compile(
                r"\b(?:rcon_?password|playfab_?secret_?key|nakama_?server_?key|"
                r"steam_?web_?api_?key|anticheat_?api_?secret|game_?admin_?token)\s*[:=]\s*"
                r"['\"]?[A-Za-z0-9_\-./+=]{6,}['\"]?"
            ),
        ),
        safe_patterns=(
            _compile(r"(?:os\.getenv|process\.env|env\.|secrets\.|REPLACE_ME|<[^>]+>)"),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-004",
        title="Predictable Non-Cryptographic RNG Used for Lootbox / Gacha / Drops",
        severity="HIGH",
        cwe="CWE-330",
        mitre="T1565",
        description=(
            "Lootbox, gacha, or rare-item drop logic relies on predictable non-CSPRNG "
            "generators (Math.random, random.random, LCG), enabling seed prediction."
        ),
        remediation=(
            "Use server-side cryptographically secure RNG (secrets / crypto.randomInt "
            "/ OsRng) for all economy, loot, and matchmaking rolls."
        ),
        patterns=(
            _compile(r"\b(?:lootbox_rng|gacha_prng)\s*[:=]\s*['\"]?(?:math_random|lcg|mersenne)['\"]?"),
            _compile(r"\buse_csprng_drops\s*[:=]\s*false\b"),
            _compile(r"\b(?:loot|gacha|drop_roll)[^\n]*(?:Math\.random|random\.random)\s*\("),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-005",
        title="Exposed Game Server RCON or Admin Console Bound to Wildcard 0.0.0.0",
        severity="CRITICAL",
        cwe="CWE-284",
        mitre="T1190",
        description=(
            "RCON or game server admin console binds to 0.0.0.0 or disables "
            "authentication, exposing arbitrary server command execution."
        ),
        remediation=(
            "Bind RCON/admin consoles to 127.0.0.1 or a private management VPN and "
            "enforce strong authentication and IP allowlists."
        ),
        patterns=(
            _compile(r"\b(?:rcon_?bind|admin_console_bind)\s*[:=]\s*['\"]?0\.0\.0\.0['\"]?"),
            _compile(r"\brcon_?auth\s*[:=]\s*false\b"),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-006",
        title="Unencrypted Multiplayer UDP Netcode or Disabled Packet Replay Protection",
        severity="HIGH",
        cwe="CWE-319",
        mitre="T1040",
        description=(
            "Multiplayer transport disables DTLS/AEAD packet encryption or replay "
            "sequence checking, allowing packet sniffing, spoofing, and replay cheats."
        ),
        remediation=(
            "Enable DTLS or authenticated AEAD packet encryption with monotonic "
            "sequence numbers and sliding-window replay protection."
        ),
        patterns=(
            _compile(r"\b(?:netcode_encryption|udp_dtls_enabled|packet_replay_check|enable_packet_signing)\s*[:=]\s*false\b"),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-007",
        title="Anti-Cheat Enforcement or Server-Side Speed/Teleport Sanity Check Disabled",
        severity="HIGH",
        cwe="CWE-693",
        mitre="T1562.001",
        description=(
            "Production game server disables anti-cheat enforcement or server-side "
            "movement/speed sanity checks."
        ),
        remediation=(
            "Keep anti-cheat telemetry and server-side movement, cooldown, and line-of-sight "
            "sanity checks enabled in all competitive environments."
        ),
        patterns=(
            _compile(r"\b(?:anticheat_enabled|speedhack_check|teleport_validation|vac_secure)\s*[:=]\s*false\b"),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-008",
        title="Unauthenticated Matchmaking, Lobby Join, or Leaderboard Score Submission",
        severity="HIGH",
        cwe="CWE-306",
        mitre="T1190",
        description=(
            "Leaderboard score submission or matchmaking API accepts unauthenticated "
            "or unsigned client requests, enabling trivial leaderboard spoofing."
        ),
        remediation=(
            "Require verified session tokens and server-signed match results for all "
            "leaderboard updates and matchmaking tickets."
        ),
        patterns=(
            _compile(r"\b(?:leaderboard_auth_required|matchmaking_verify_ticket)\s*[:=]\s*false\b"),
            _compile(r"\ballow_anonymous_score_submit\s*[:=]\s*true\b"),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-009",
        title="Unsandboxed User-Generated Mod / Lua / Script Execution on Game Server",
        severity="CRITICAL",
        cwe="CWE-94",
        mitre="T1059",
        description=(
            "User-generated content (UGC) or server mod scripting disables Lua/JS "
            "sandboxing or exposes os.execute, allowing remote code execution."
        ),
        remediation=(
            "Run UGC scripts inside a strict capability-restricted sandbox with "
            "os/io/debug libraries stripped and instruction quotas enforced."
        ),
        patterns=(
            _compile(r"\b(?:lua_sandbox_enabled|ugc_script_sandbox)\s*[:=]\s*false\b"),
            _compile(r"\ballow_mod_os_execute\s*[:=]\s*true\b"),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-010",
        title="Disabled In-App Purchase (IAP) Receipt Verification or Client Price Trust",
        severity="HIGH",
        cwe="CWE-345",
        mitre="T1565",
        description=(
            "Store backend skips Apple/Google/Steam IAP receipt verification or trusts "
            "client-supplied item prices, enabling free-purchase fraud."
        ),
        remediation=(
            "Always verify IAP receipts server-side against official store APIs and "
            "look up authoritative item prices from the server catalog."
        ),
        patterns=(
            _compile(r"\bverify_iap_receipt\s*[:=]\s*false\b"),
            _compile(r"\b(?:trust_client_price|skip_store_receipt_check)\s*[:=]\s*true\b"),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-011",
        title="Missing Game Server Packet Rate Limiting or Unbounded Chat/RPC Flood",
        severity="HIGH",
        cwe="CWE-400",
        mitre="T1499",
        description=(
            "Dedicated game server disables per-client packet, RPC, or chat rate "
            "limiting, exposing match instances to amplification and crash DoS."
        ),
        remediation=(
            "Enforce per-connection packet/RPC token buckets, payload size caps, "
            "and automatic disconnect thresholds on flood detection."
        ),
        patterns=(
            _compile(r"\b(?:packet_rate_limit|chat_rate_limit|max_packets_per_sec)\s*[:=]\s*(?:0|false|none|null)\b"),
        ),
    ),
    GamingSecurityRule(
        rule_id="GAME-012",
        title="Disabled Virtual Economy Ledger, Ban, or Anti-Cheat Audit Logging",
        severity="MEDIUM",
        cwe="CWE-778",
        mitre="T1562.008",
        description=(
            "Audit logging for virtual currency ledger changes, player trades, or "
            "anti-cheat detections is disabled, obstructing fraud investigations."
        ),
        remediation=(
            "Maintain immutable append-only audit trails for all currency mint/burn, "
            "trade, IAP, and anti-cheat enforcement events."
        ),
        patterns=(
            _compile(r"\b(?:economy_audit_log|anticheat_telemetry_log|trade_audit_trail)\s*[:=]\s*false\b"),
        ),
    ),
)


def _redact_evidence(line: str) -> str:
    """Mask sensitive gaming server or RCON credentials in evidence snippets."""
    redacted = _CRED_REDACT_RE.sub(r"\1[REDACTED]", line.strip())
    if len(redacted) > 220:
        return redacted[:217] + "..."
    return redacted


def _score_to_grade(score: int) -> str:
    if score == 0:
        return "A"
    if score <= 20:
        return "B"
    if score <= 45:
        return "C"
    if score <= 75:
        return "D"
    return "F"


class GamingAntiCheatEconomyAuditor:
    """Static Red Team auditor for multiplayer game backends & virtual economies."""

    def __init__(
        self,
        rules: Iterable[GamingSecurityRule] = DEFAULT_RULES,
        max_file_bytes: int = 512_000,
    ) -> None:
        self.rules: tuple[GamingSecurityRule, ...] = tuple(rules)
        self.max_file_bytes = max_file_bytes

    def _is_supported_file(self, path: Path) -> bool:
        return path.suffix.lower() in SUPPORTED_EXTENSIONS

    def audit_file(self, file_path: str | Path, base_dir: Path | None = None) -> list[GamingSecurityFinding]:
        """Audit a single source or configuration file and return deduplicated findings."""
        path = Path(file_path)
        if not path.is_file():
            return []
        try:
            if path.stat().st_size > self.max_file_bytes:
                return []
            content = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        display_path = str(path.relative_to(base_dir)) if base_dir else str(path)
        findings: list[GamingSecurityFinding] = []
        seen: set[str] = set()

        for line_number, line in enumerate(content.splitlines(), start=1):
            stripped = line.strip()
            if not stripped:
                continue
            for rule in self.rules:
                if rule.safe_patterns and any(sp.search(line) for sp in rule.safe_patterns):
                    continue
                if any(pat.search(line) for pat in rule.patterns):
                    evidence = _redact_evidence(line)
                    finding = GamingSecurityFinding(
                        rule_id=rule.rule_id,
                        title=rule.title,
                        severity=rule.severity,
                        cwe=rule.cwe,
                        mitre=rule.mitre,
                        file_path=display_path,
                        line_number=line_number,
                        evidence=evidence,
                        description=rule.description,
                        remediation=rule.remediation,
                    )
                    if finding.fingerprint not in seen:
                        seen.add(finding.fingerprint)
                        findings.append(finding)

        return findings

    def audit_directory(self, target_dir: str | Path) -> GamingAuditReport:
        """Recursively audit a directory and produce a scored GamingAuditReport."""
        root = Path(target_dir)
        all_findings: list[GamingSecurityFinding] = []
        seen_fingerprints: set[str] = set()
        files_scanned = 0

        if root.is_file():
            files_scanned = 1
            for f in self.audit_file(root):
                if f.fingerprint not in seen_fingerprints:
                    seen_fingerprints.add(f.fingerprint)
                    all_findings.append(f)
        elif root.is_dir():
            for current_root, dirnames, filenames in os.walk(root):
                dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_DIRS)
                for filename in sorted(filenames):
                    candidate = Path(current_root) / filename
                    if not self._is_supported_file(candidate):
                        continue
                    files_scanned += 1
                    for f in self.audit_file(candidate, base_dir=root):
                        if f.fingerprint not in seen_fingerprints:
                            seen_fingerprints.add(f.fingerprint)
                            all_findings.append(f)

        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
        all_findings.sort(
            key=lambda f: (
                severity_order.get(f.severity, 99),
                f.file_path,
                f.line_number,
                f.rule_id,
            )
        )

        summary: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        raw_score = 0
        for f in all_findings:
            summary[f.severity] = summary.get(f.severity, 0) + 1
            raw_score += SEVERITY_WEIGHTS.get(f.severity, 5)

        risk_score = min(100, raw_score)
        return GamingAuditReport(
            target=str(root),
            files_scanned=files_scanned,
            findings=all_findings,
            risk_score=risk_score,
            risk_grade=_score_to_grade(risk_score),
            summary_by_severity=summary,
        )
