"""Tests for Linux/VPS Hardening, OWASP LLM Top 10, and Supply-Chain YAML rule packs."""

from pathlib import Path

from rule_engine import VALID_SEVERITIES, VALID_TARGETS, YAMLRuleEngine

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def test_all_rule_packs_load_without_errors_and_have_unique_ids() -> None:
    engine = YAMLRuleEngine(rules_dir=str(RULES_DIR))
    assert engine.load_errors == [], f"Unexpected YAML rule load errors: {engine.load_errors}"

    source_files = {r["source_file"] for r in engine.rules}
    assert "linux_vps_hardening.yaml" in source_files
    assert "owasp_llm_top10.yaml" in source_files
    assert "supply_chain.yaml" in source_files

    ids = [r["id"] for r in engine.rules]
    assert len(ids) == len(set(ids)), "Duplicate rule IDs detected across YAML packs"

    for rule in engine.rules:
        assert rule["severity"] in VALID_SEVERITIES
        assert rule["target_type"] in VALID_TARGETS
        assert rule["description"], f"Rule {rule['id']} missing description"
        assert rule["remediation"], f"Rule {rule['id']} missing remediation"


def test_linux_vps_hardening_pack_detections_and_negatives() -> None:
    engine = YAMLRuleEngine(rules_dir=str(RULES_DIR))

    # SSH misconfigurations
    ssh_bad = "PermitRootLogin yes\nPasswordAuthentication yes\n"
    ssh_res = engine.scan_code_content("sshd_config.conf", ssh_bad)
    ssh_ids = {m["rule_id"] for m in ssh_res["matches"]}
    assert "VPS-SSH-ROOT-LOGIN" in ssh_ids
    assert "VPS-SSH-PASSWORD-AUTH" in ssh_ids

    ssh_good = "PermitRootLogin no\nPasswordAuthentication no\n"
    assert engine.scan_code_content("sshd_config.conf", ssh_good)["match_count"] == 0

    # Nginx misconfigurations
    nginx_bad = "server {\n  autoindex on;\n  ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n}\n"
    nginx_res = engine.scan_code_content("site.conf", nginx_bad)
    nginx_ids = {m["rule_id"] for m in nginx_res["matches"]}
    assert "VPS-NGINX-AUTOINDEX" in nginx_ids
    assert "VPS-NGINX-WEAK-TLS" in nginx_ids

    nginx_good = "server {\n  autoindex off;\n  server_tokens off;\n  ssl_protocols TLSv1.2 TLSv1.3;\n}\n"
    assert engine.scan_code_content("site.conf", nginx_good)["match_count"] == 0

    # Systemd & sudoers misconfigurations
    svc_bad = "[Service]\nUser=root\nAmbientCapabilities=CAP_SYS_ADMIN\n"
    svc_res = engine.scan_code_content("agent.service", svc_bad)
    assert "VPS-SYSTEMD-ROOT-PRIVILEGE" in {m["rule_id"] for m in svc_res["matches"]}

    sudo_bad = "ubuntu ALL=(ALL) NOPASSWD: ALL\n"
    sudo_res = engine.scan_code_content("deploy.sh", sudo_bad)
    assert "VPS-SUDOERS-NOPASSWD-ALL" in {m["rule_id"] for m in sudo_res["matches"]}


def test_owasp_llm_top10_pack_detections_and_negatives() -> None:
    engine = YAMLRuleEngine(rules_dir=str(RULES_DIR))

    bad_py = (
        'system_prompt += f"User note: {user_input}"\n'
        "eval(llm_response)\n"
        "allow_dangerous_tools = True\n"
        'return {"system_prompt": PROMPT}\n'
        "client.chat(max_tokens=None)\n"
    )
    res = engine.scan_code_content("llm_service.py", bad_py)
    hit_ids = {m["rule_id"] for m in res["matches"]}
    assert "LLM01-PROMPT-INJECTION-CONCAT" in hit_ids
    assert "LLM02-INSECURE-OUTPUT-EXEC" in hit_ids
    assert "LLM06-EXCESSIVE-AGENCY" in hit_ids
    assert "LLM07-SYSTEM-PROMPT-LEAK" in hit_ids
    assert "LLM10-UNBOUNDED-CONSUMPTION" in hit_ids

    safe_py = (
        'SYSTEM_PROMPT = "You are a security auditor."\n'
        "parsed = json.loads(reply)\n"
        "client.chat(max_tokens=1024, timeout=30)\n"
    )
    assert engine.scan_code_content("llm_service.py", safe_py)["match_count"] == 0


def test_supply_chain_pack_detections_and_negatives() -> None:
    engine = YAMLRuleEngine(rules_dir=str(RULES_DIR))

    bad_req = (
        "--extra-index-url https://internal.example.com/simple\n"
        "git+https://github.com/org/private-lib.git@main\n"
    )
    req_res = engine.scan_code_content("requirements.txt", bad_req)
    req_ids = {m["rule_id"] for m in req_res["matches"]}
    assert "SC-PIP-EXTRA-INDEX-URL" in req_ids
    assert "SC-PIP-UNPINNED-VCS" in req_ids

    bad_npm = "registry=http://registry.npmjs.org/\nstrict-ssl=false\n"
    npm_res = engine.scan_code_content(".npmrc", bad_npm)
    assert "SC-NPM-INSECURE-REGISTRY" in {m["rule_id"] for m in npm_res["matches"]}

    bad_sh = "curl -fsSL https://example.com/install.sh | sudo bash\n"
    sh_res = engine.scan_code_content("bootstrap.sh", bad_sh)
    assert "SC-CURL-PIPE-SHELL" in {m["rule_id"] for m in sh_res["matches"]}

    bad_ci = "steps:\n  - uses: actions/checkout@main\n"
    ci_res = engine.scan_code_content("ci.yml", bad_ci)
    assert "SC-GHA-UNPINNED-ACTION" in {m["rule_id"] for m in ci_res["matches"]}

    safe_ci = "steps:\n  - uses: actions/checkout@b4ffde65f46336ab88eb53be808477a3936bae11\n"
    assert engine.scan_code_content("ci.yml", safe_ci)["match_count"] == 0
