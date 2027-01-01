"""Offline pytest suite for RT-96 GamingAntiCheatEconomyAuditor."""

from __future__ import annotations

from pathlib import Path

from agents.gaming_anticheat_economy_auditor import GamingAntiCheatEconomyAuditor


def test_detects_all_twelve_gaming_rules_and_redacts_secrets(tmp_path: Path) -> None:
    """Verify all 12 rules (GAME-001..GAME-012) trigger accurately with secret redaction."""
    synthetic_rcon = "RCON_" + "SuperSecret9988"
    synthetic_nakama = "NAKAMA_" + "KeyAlpha7766"

    # GAME-001, GAME-002, GAME-003, GAME-005, GAME-006, GAME-007
    (tmp_path / "server.yaml").write_text(
        "trust_client_position: true\n"
        "inventory_trade_lock: false\n"
        f'rcon_password: "{synthetic_rcon}"\n'
        f'nakama_server_key: "{synthetic_nakama}"\n'
        'rcon_bind: "0.0.0.0"\n'
        "netcode_encryption: false\n"
        "anticheat_enabled: false\n",
        encoding="utf-8",
    )

    # GAME-004, GAME-008, GAME-009, GAME-010, GAME-011, GAME-012
    (tmp_path / "economy.ts").write_text(
        "const loot = Math.random();\n"
        "const leaderboard_auth_required = false;\n"
        "const lua_sandbox_enabled = false;\n"
        "const verify_iap_receipt = false;\n"
        "const packet_rate_limit = 0;\n"
        "const economy_audit_log = false;\n",
        encoding="utf-8",
    )

    auditor = GamingAntiCheatEconomyAuditor()
    report = auditor.audit_directory(tmp_path)

    found_rules = {f.rule_id for f in report.findings}
    expected_rules = {f"GAME-{i:03d}" for i in range(1, 13)}
    assert expected_rules.issubset(found_rules), f"Missing rules: {expected_rules - found_rules}"
    assert report.risk_score == 100
    assert report.risk_grade == "F"
    assert report.files_scanned == 2

    # Verify secrets are redacted in evidence
    for finding in report.findings:
        assert synthetic_rcon not in finding.evidence
        assert synthetic_nakama not in finding.evidence
        if finding.rule_id == "GAME-003":
            assert "[REDACTED]" in finding.evidence


def test_hardened_gaming_baseline_produces_zero_findings(tmp_path: Path) -> None:
    """Verify a hardened multiplayer game server configuration passes cleanly."""
    (tmp_path / "server.yaml").write_text(
        "server_side_validation: true\n"
        "inventory_trade_lock: true\n"
        "economy_idempotency: true\n"
        'rcon_password: "${secrets.RCON_PASSWORD}"\n'
        'rcon_bind: "127.0.0.1"\n'
        "netcode_encryption: true\n"
        "anticheat_enabled: true\n"
        "leaderboard_auth_required: true\n"
        "lua_sandbox_enabled: true\n"
        "verify_iap_receipt: true\n"
        "packet_rate_limit: 120\n"
        "economy_audit_log: true\n",
        encoding="utf-8",
    )

    auditor = GamingAntiCheatEconomyAuditor()
    report = auditor.audit_directory(tmp_path)

    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_grade == "A"
    assert "No gaming backend, anti-cheat, or virtual economy security issues detected." in report.to_markdown()


def test_single_file_audit_and_json_markdown_sarif_exports(tmp_path: Path) -> None:
    """Verify single-file auditing and JSON / Markdown / SARIF 2.1.0 export integrity."""
    target_file = tmp_path / "store.yaml"
    target_file.write_text(
        "verify_iap_receipt: false\n"
        "trade_audit_trail: false\n",
        encoding="utf-8",
    )

    auditor = GamingAntiCheatEconomyAuditor()
    report = auditor.audit_directory(target_file)

    assert report.files_scanned == 1
    assert {f.rule_id for f in report.findings} == {"GAME-010", "GAME-012"}
    assert report.risk_score == 23
    assert report.risk_grade == "C"

    data = report.to_dict()
    assert data["total_findings"] == 2
    assert data["risk_grade"] == "C"

    md = report.to_markdown()
    assert "GAME-010" in md
    assert "GAME-012" in md

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 2
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "cyber-audit-agent/GamingAntiCheatEconomyAuditor"
