"""Unit tests for RT-50 Web3, Smart Contract & Blockchain RPC Security Auditor."""

from __future__ import annotations

import json
from pathlib import Path

from redteam_web3_smartcontract_auditor import (
    Web3SmartContractAuditor,
    run_web3_smartcontract_audit,
)


def _fake_hex_key() -> str:
    return "0x" + ("ab" * 32)


def _fake_mnemonic() -> str:
    words = [
        "alpha",
        "bravo",
        "charlie",
        "delta",
        "echo",
        "foxtrot",
        "golf",
        "hotel",
        "india",
        "juliet",
        "kilo",
        "lima",
    ]
    return " ".join(words)


def test_detects_hardcoded_wallet_private_key_and_redacts() -> None:
    auditor = Web3SmartContractAuditor()
    key = _fake_hex_key()
    findings = auditor.scan_text(f'DEPLOYER_KEY = "{key}"\n', "hardhat.config.ts")
    assert len(findings) == 1
    assert findings[0].rule_id == "WEB3-001"
    assert findings[0].severity == "critical"
    assert key not in findings[0].snippet
    assert "[REDACTED]" in findings[0].snippet


def test_detects_hardcoded_mnemonic_and_redacts() -> None:
    auditor = Web3SmartContractAuditor()
    phrase = _fake_mnemonic()
    findings = auditor.scan_text(f'MNEMONIC="{phrase}"\n', ".env")
    assert len(findings) == 1
    assert findings[0].rule_id == "WEB3-001"
    assert "alpha bravo" not in findings[0].snippet
    assert "[REDACTED]" in findings[0].snippet


def test_detects_exposed_blockchain_rpc_and_admin_api() -> None:
    auditor = Web3SmartContractAuditor()
    script = (
        "geth --http --http.addr 0.0.0.0 --http.api eth,net,web3,admin,personal\n"
        "geth --allow-insecure-unlock\n"
    )
    findings = auditor.scan_text(script, "start_node.sh")
    assert len(findings) == 2
    assert all(f.rule_id == "WEB3-002" for f in findings)
    assert all(f.severity == "critical" for f in findings)


def test_detects_delegatecall_and_selfdestruct_in_solidity() -> None:
    auditor = Web3SmartContractAuditor()
    sol = (
        "pragma solidity 0.8.24;\n"
        "contract Proxy {\n"
        "    function exec(address target, bytes calldata data) external {\n"
        "        (bool ok,) = target.delegatecall(data);\n"
        "        require(ok);\n"
        "    }\n"
        "    function kill(address payable to) external {\n"
        "        selfdestruct(to);\n"
        "    }\n"
        "}\n"
    )
    findings = auditor.scan_text(sol, "Proxy.sol")
    rule_ids = [f.rule_id for f in findings]
    assert rule_ids.count("WEB3-003") == 2


def test_detects_reentrancy_low_level_call_without_guard() -> None:
    auditor = Web3SmartContractAuditor()
    sol = (
        "pragma solidity 0.8.24;\n"
        "contract Vault {\n"
        "    function withdraw(uint256 amt) external {\n"
        '        (bool ok,) = msg.sender.call{value: amt}("");\n'
        "        require(ok);\n"
        "    }\n"
        "}\n"
    )
    findings = auditor.scan_text(sol, "Vault.sol")
    assert [f.rule_id for f in findings] == ["WEB3-004"]
    assert findings[0].severity == "high"


def test_skips_call_value_when_nonreentrant_guard_present() -> None:
    auditor = Web3SmartContractAuditor()
    sol = (
        "pragma solidity 0.8.24;\n"
        "contract SafeVault {\n"
        "    function withdraw(uint256 amt) external nonReentrant {\n"
        '        (bool ok,) = msg.sender.call{value: amt}("");\n'
        "        require(ok);\n"
        "    }\n"
        "}\n"
    )
    findings = auditor.scan_text(sol, "SafeVault.sol")
    assert findings == []


def test_detects_tx_origin_authentication() -> None:
    auditor = Web3SmartContractAuditor()
    sol = (
        "pragma solidity 0.8.24;\n"
        "contract Auth {\n"
        "    address owner;\n"
        "    function onlyOwner() internal view {\n"
        '        require(tx.origin == owner, "not owner");\n'
        "    }\n"
        "}\n"
    )
    findings = auditor.scan_text(sol, "Auth.sol")
    assert [f.rule_id for f in findings] == ["WEB3-005"]


def test_detects_weak_randomness_and_floating_pragma() -> None:
    auditor = Web3SmartContractAuditor()
    sol = (
        "pragma solidity ^0.8.0;\n"
        "contract Lottery {\n"
        "    function pick() external view returns (uint256) {\n"
        "        return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender)));\n"
        "    }\n"
        "}\n"
    )
    findings = auditor.scan_text(sol, "Lottery.sol")
    assert [f.rule_id for f in findings] == ["WEB3-006", "WEB3-006"]
    assert all(f.severity == "medium" for f in findings)


def test_clean_contract_and_config_produce_grade_a(tmp_path: Path) -> None:
    (tmp_path / "Token.sol").write_text(
        "pragma solidity 0.8.24;\n"
        "contract Token {\n"
        "    address public immutable owner;\n"
        "    constructor() { owner = msg.sender; }\n"
        "}\n",
        encoding="utf-8",
    )
    (tmp_path / "rpc.sh").write_text(
        "geth --http --http.addr 127.0.0.1 --http.api eth,net,web3\n",
        encoding="utf-8",
    )
    report = run_web3_smartcontract_audit(tmp_path)
    assert report.files_scanned == 2
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"
    assert "No Web3, smart contract, or blockchain RPC security issues detected." in report.to_markdown()


def test_skips_oversized_files_and_ignored_directories(tmp_path: Path) -> None:
    ignored = tmp_path / "node_modules"
    ignored.mkdir()
    (ignored / "bad.sol").write_text("pragma solidity ^0.8.0;\n", encoding="utf-8")

    big_file = tmp_path / "huge.sol"
    big_file.write_text("pragma solidity ^0.8.0;\n" + ("a" * 2048), encoding="utf-8")

    auditor = Web3SmartContractAuditor(max_file_bytes=512)
    report = auditor.scan_directory(tmp_path)
    assert report.files_scanned == 0
    assert len(report.skipped_files) == 1
    assert report.findings == []


def test_report_serialization_json_dict_and_markdown(tmp_path: Path) -> None:
    (tmp_path / "Vuln.sol").write_text(
        "pragma solidity ^0.8.0;\n"
        "contract Vuln {\n"
        "    function boom(address payable a) external { selfdestruct(a); }\n"
        "}\n",
        encoding="utf-8",
    )
    report = run_web3_smartcontract_audit(tmp_path)
    data = report.to_dict()
    parsed = json.loads(report.to_json())
    md = report.to_markdown()

    assert data == parsed
    assert data["total_findings"] == 2
    assert data["risk_score"] == 33
    assert data["grade"] == "C"
    assert "WEB3-003" in md
    assert "WEB3-006" in md
    assert "## Remediation Summary" in md


def test_ignores_comment_lines_and_non_solidity_rules() -> None:
    auditor = Web3SmartContractAuditor()
    py_code = "# tx.origin == owner\n# target.delegatecall(data)\n"
    findings = auditor.scan_text(py_code, "notes.py")
    assert findings == []
