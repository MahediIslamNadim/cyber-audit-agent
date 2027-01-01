"""Offline unit tests for RT-74 Web3, Smart Contract (Solidity/EVM) & DeFi Auditor."""

from __future__ import annotations

from pathlib import Path

from agents.smart_contract_web3_auditor import (
    SmartContractWeb3Auditor,
    audit_web3_contracts,
)


def _write(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def test_detects_all_12_web3_rules_and_redacts_private_keys(tmp_path: Path) -> None:
    # Construct synthetic 64-hex test key dynamically to avoid static secret scanners
    fake_hex_key = "0x" + ("ab" * 16) + ("cd" * 16)

    _write(
        tmp_path / "hardhat.config.js",
        (
            "module.exports = {\n"
            "  networks: {\n"
            "    mainnet: {\n"
            f'      PRIVATE_KEY: "{fake_hex_key}",\n'
            "    },\n"
            "  },\n"
            "};\n"
        ),
    )

    _write(
        tmp_path / "Vault.sol",
        (
            "pragma solidity ^0.8.0;\n"
            "contract VulnerableVault {\n"
            "    address public owner;\n"
            "    address[] public users;\n"
            "    mapping(address => uint256) public balances;\n"
            "    function initialize(address _owner) external {\n"
            "        owner = _owner;\n"
            "    }\n"
            "    function withdraw(uint256 amount) external {\n"
            "        require(tx.origin == owner);\n"
            '        (bool ok, ) = msg.sender.call{value: amount}("");\n'
            "        require(ok);\n"
            "        balances[msg.sender] -= amount;\n"
            "    }\n"
            "    function forward(address target, bytes calldata data) external {\n"
            "        target.delegatecall(data);\n"
            "    }\n"
            "    function kill() external {\n"
            "        selfdestruct(payable(owner));\n"
            "    }\n"
            "    function pickWinner() external view returns (uint256) {\n"
            "        return uint256(keccak256(abi.encodePacked(block.timestamp, msg.sender)));\n"
            "    }\n"
            "    function sendDust(address payable to) external {\n"
            "        to.send(1);\n"
            "    }\n"
            "    function spotPrice(address pair) external view returns (uint112, uint112) {\n"
            "        (uint112 r0, uint112 r1, ) = IPair(pair).getReserves();\n"
            "        return (r0, r1);\n"
            "    }\n"
            "    function verify(bytes32 h, uint8 v, bytes32 r, bytes32 s) external pure returns (address) {\n"
            "        return ecrecover(h, v, r, s);\n"
            "    }\n"
            "    function distribute() external {\n"
            "        for (uint256 i = 0; i < users.length; i++) {\n"
            "            balances[users[i]] += 1;\n"
            "        }\n"
            "    }\n"
            "}\n"
        ),
    )

    report = audit_web3_contracts(tmp_path)
    rule_ids = {f.rule_id for f in report.findings}

    expected = {f"WEB3-{i:03d}" for i in range(1, 13)}
    assert expected.issubset(rule_ids), f"Missing rules: {expected - rule_ids}"
    assert report.risk_score == 100
    assert report.grade == "F"
    assert report.scanned_files == 2

    all_evidence = "\n".join(f.evidence for f in report.findings)
    assert fake_hex_key not in all_evidence
    assert "[REDACTED" in all_evidence


def test_hardened_solidity_and_hardhat_produces_zero_findings(tmp_path: Path) -> None:
    _write(
        tmp_path / "hardhat.config.js",
        (
            "module.exports = {\n"
            "  networks: {\n"
            "    mainnet: {\n"
            "      accounts: [process.env.DEPLOYER_KEY],\n"
            "    },\n"
            "  },\n"
            "};\n"
        ),
    )

    _write(
        tmp_path / "SafeVault.sol",
        (
            "pragma solidity 0.8.28;\n"
            "contract SafeVault {\n"
            "    address public owner;\n"
            "    mapping(address => uint256) public balances;\n"
            "    function initialize(address _owner) external initializer {\n"
            "        owner = _owner;\n"
            "    }\n"
            "    function withdraw(uint256 amount) external nonReentrant {\n"
            "        require(msg.sender == owner);\n"
            "        balances[msg.sender] -= amount;\n"
            '        (bool ok, ) = msg.sender.call{value: amount}("");\n'
            "        require(ok);\n"
            "    }\n"
            "}\n"
        ),
    )

    report = SmartContractWeb3Auditor().audit_directory(tmp_path)
    assert report.findings == []
    assert report.risk_score == 0
    assert report.grade == "A"


def test_sarif_and_markdown_export_structure(tmp_path: Path) -> None:
    _write(
        tmp_path / "Legacy.sol",
        (
            "pragma solidity 0.8.28;\n"
            "contract Legacy {\n"
            "    function check() external view returns (bool) {\n"
            "        return tx.origin == msg.sender;\n"
            "    }\n"
            "}\n"
        ),
    )

    report = audit_web3_contracts(tmp_path)
    assert len(report.findings) == 1
    assert report.findings[0].rule_id == "WEB3-005"

    sarif = report.to_sarif()
    assert sarif["version"] == "2.1.0"
    run = sarif["runs"][0]
    assert run["tool"]["driver"]["name"] == "cyber-audit-agent/smart-contract-web3-auditor"
    assert len(run["results"]) == 1
    assert run["results"][0]["ruleId"] == "WEB3-005"

    md = report.to_markdown()
    assert "# Web3, Smart Contract (Solidity/EVM) & DeFi Security Audit Report" in md
    assert "WEB3-005" in md
    as_dict = report.to_dict()
    assert as_dict["risk_score"] == 25
    assert as_dict["grade"] == "C"
