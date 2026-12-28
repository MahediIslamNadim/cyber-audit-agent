from pathlib import Path
from typing import Tuple

import pytest

import database
from agents.base import AgentResult
from agents.pattern_learner_agent import PatternLearnerAgent


class _StubRouter:
    def __init__(self, reply: str = "[]"):
        self.reply = reply
        self.called = 0

    def generate_text(self, agent_name: str, system_instruction: str, prompt: str, temperature: float = 0.1) -> Tuple[str, str]:
        self.called += 1
        return self.reply, "freellmapi"


@pytest.fixture
def isolated_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    db_file = tmp_path / "test_episodic.db"
    monkeypatch.setattr(database, "DB_NAME", str(db_file))
    database.init_db()
    return db_file


def test_episodic_memory_upsert_reinforcement_and_project_isolation(isolated_db: Path):
    res1 = database.upsert_episodic_memory(
        project_key="/var/www/shop-api",
        memory_type="false_positive",
        summary="Test fixture key in tests/conftest.py is not a production secret",
        category="Secrets",
        file_path="tests/conftest.py",
        confidence=0.85,
        cycle_num=1,
    )
    assert res1["is_new"] is True
    assert res1["hits"] == 1

    # Re-inserting the same memory reinforces hits and boosts confidence without duplicating
    res2 = database.upsert_episodic_memory(
        project_key="/var/www/shop-api",
        memory_type="false_positive",
        summary="Test fixture key in tests/conftest.py is not a production secret",
        category="Secrets",
        file_path="tests/conftest.py",
        confidence=0.85,
        cycle_num=2,
    )
    assert res2["is_new"] is False
    assert res2["hits"] == 2
    assert res2["confidence"] == pytest.approx(0.9, abs=1e-3)

    # Different project stays strictly isolated
    database.upsert_episodic_memory(
        project_key="/var/www/billing-app",
        memory_type="approved_patch",
        summary="Parameterized query in invoices.py",
        category="OWASP-Injection",
        file_path="invoices.py",
        cycle_num=1,
    )

    shop_memories = database.get_episodic_memories(project_key="shop-api")
    billing_memories = database.get_episodic_memories(project_key="billing-app")
    assert len(shop_memories) == 1
    assert len(billing_memories) == 1
    assert shop_memories[0]["project_key"] == "shop-api"
    assert billing_memories[0]["project_key"] == "billing-app"


def test_sync_episodic_memory_distills_false_positives_and_approved_patches(isolated_db: Path):
    # Create one false positive and one resolved issue with an approved patch
    fp_issue = database.upsert_bug_issue(
        title="Harmless localhost bind in dev script",
        category="Misconfiguration",
        severity="LOW",
        description="Binds to 127.0.0.1",
        remediation="No action needed",
        file_path="scripts/dev.py",
        cycle_num=1,
    )
    database.update_bug_issue_status(fp_issue["id"], "false_positive", updated_by="nadim")

    fixed_issue = database.upsert_bug_issue(
        title="SQL Injection in get_order",
        category="OWASP-Injection",
        severity="HIGH",
        description="String interpolation in SQL query",
        remediation="Use parameterized query",
        file_path="orders.py",
        cycle_num=1,
    )
    database.save_bug_issue_patch(
        fixed_issue["id"],
        "--- a/orders.py\n+++ b/orders.py\n@@ -1,2 +1,2 @@\n-cur.execute(f'SELECT {oid}')\n+cur.execute('SELECT ?', (oid,))\n",
    )
    database.update_bug_issue_status(fixed_issue["id"], "resolved", updated_by="nadim")

    agent = PatternLearnerAgent()
    sync1 = agent.sync_episodic_memory(project_key="shop-api", cycle_num=2)
    assert sync1["false_positives_synced"] == 1
    assert sync1["patches_synced"] == 1
    assert sync1["new_memories"] == 2
    assert sync1["reinforced_memories"] == 0

    # Second sync reinforces existing memories instead of duplicating
    sync2 = agent.sync_episodic_memory(project_key="shop-api", cycle_num=3)
    assert sync2["new_memories"] == 0
    assert sync2["reinforced_memories"] == 2

    context = agent.build_audit_memory_context(project_key="shop-api", file_paths=["orders.py"])
    assert "Project Episodic Memory (`shop-api`):" in context
    assert "Confirmed False Positives to Ignore:" in context
    assert "Harmless localhost bind in dev script" in context
    assert "Previously Approved Patches & Resolved Fixes" in context
    assert "SQL Injection in get_order" in context
    assert "cur.execute('SELECT ?', (oid,))" in context


def test_learn_from_report_records_patterns_and_episodic_memory(isolated_db: Path):
    # Pre-seed a false positive so INFO report still syncs it
    fp_issue = database.upsert_bug_issue(
        title="Expected self-signed dev cert",
        category="Misconfiguration",
        severity="LOW",
        description="Dev TLS cert",
        remediation="Ignore in dev",
        file_path="nginx/dev.conf",
        cycle_num=1,
    )
    database.update_bug_issue_status(fp_issue["id"], "false_positive", updated_by="nadim")

    agent = PatternLearnerAgent()

    # INFO report skips LLM call but still syncs episodic memory
    info_router = _StubRouter("[]")
    info_res = agent.learn_from_report(
        router=info_router,
        cycle_num=2,
        report_result=AgentResult(agent_name="ReportAgent", severity="INFO", summary="Clean"),
        project_key="core-api",
    )
    assert info_router.called == 0
    assert info_res["new_patterns"] == 0
    assert info_res["episodic_memories"]["false_positives_synced"] == 1

    # HIGH report extracts pattern and stores recurring_risk episodic memory
    pattern_json = (
        '[{"pattern_name": "Unsanitized Shell Call", "category": "OWASP-Injection", '
        '"severity": "HIGH", "language": "python", "regex_signature": "os\\\\.system\\\\(", '
        '"description": "Direct os.system invocation with dynamic input", '
        '"remediation": "Use subprocess.run with list arguments and shell=False"}]'
    )
    high_router = _StubRouter(pattern_json)
    high_res = agent.learn_from_report(
        router=high_router,
        cycle_num=3,
        report_result=AgentResult(agent_name="ReportAgent", severity="HIGH", summary="Found os.system in worker.py"),
        project_key="core-api",
    )
    assert high_router.called == 1
    assert high_res["new_patterns"] == 1
    assert high_res["patterns"] == ["Unsanitized Shell Call"]

    risk_memories = database.get_episodic_memories(project_key="core-api", memory_types=["recurring_risk"])
    assert len(risk_memories) == 1
    assert "Unsanitized Shell Call" in risk_memories[0]["summary"]

    # Empty project returns clean fallback message
    assert agent.build_audit_memory_context(project_key="brand-new-repo") == "No project episodic memory recorded yet."
