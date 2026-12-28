import asyncio
import json
import threading
import time
from typing import Any, Dict, List

import pytest

from agents.base import AgentResult
from agents.orchestrator import MultiAgentOrchestrator


class _StubRouter:
    def get_active_chain(self) -> List[str]:
        return ["freellmapi"]

    def get_status(self) -> Dict[str, Any]:
        return {"primary_provider": "freellmapi", "active_chain": ["freellmapi"]}


def _setup_orchestrator(
    monkeypatch: pytest.MonkeyPatch,
    max_concurrent: int = 3,
    timeout_seconds: float = 2.0,
) -> tuple[MultiAgentOrchestrator, List[Dict[str, Any]]]:
    monkeypatch.setenv("MAX_CONCURRENT_AGENTS", str(max_concurrent))
    monkeypatch.setenv("AGENT_TIMEOUT_SECONDS", str(timeout_seconds))
    monkeypatch.setenv("CODE_AUDIT_TIMEOUT_SECONDS", str(timeout_seconds))
    monkeypatch.setenv("SERVER_MONITOR_TIMEOUT_SECONDS", str(timeout_seconds))
    monkeypatch.setenv("THREAT_INTEL_TIMEOUT_SECONDS", str(timeout_seconds))
    monkeypatch.setenv("ENABLE_CODE_AUDIT", "true")
    monkeypatch.setenv("ENABLE_SERVER_MONITOR", "true")
    monkeypatch.setenv("ENABLE_THREAT_INTEL", "true")

    orch = MultiAgentOrchestrator()
    orch.router = _StubRouter()

    saved: List[Dict[str, Any]] = []
    monkeypatch.setattr("agents.orchestrator.save_finding", lambda **kwargs: saved.append(kwargs))
    monkeypatch.setattr("agents.orchestrator.telegram_notifier.send_finding_alert", lambda *args, **kwargs: None)

    monkeypatch.setattr(
        orch.report_agent,
        "synthesize_cycle",
        lambda router, cycle_num, sub_results, on_activity: AgentResult(
            agent_name="ReportAgent",
            severity="MEDIUM",
            summary=f"Synthesized {len(sub_results)} sub-agents",
            tools_used=[],
            provider_used="freellmapi",
        ),
    )
    monkeypatch.setattr(
        orch.triage_agent,
        "triage_report",
        lambda router, cycle_num, report, on_activity: {
            "new": 0,
            "duplicate": 0,
            "suppressed_fp": 0,
            "regression": 0,
            "actionable_ids": [],
            "high_new_ids": [],
        },
    )
    monkeypatch.setattr(
        orch.pattern_agent,
        "learn_from_report",
        lambda router, cycle_num, report, on_activity: {
            "new_patterns": 0,
            "reinforced_patterns": 0,
            "patterns": [],
        },
    )
    return orch, saved


def test_bounded_concurrency_enforces_semaphore_limit(monkeypatch: pytest.MonkeyPatch):
    orch, saved = _setup_orchestrator(monkeypatch, max_concurrent=2, timeout_seconds=3.0)

    lock = threading.Lock()
    state = {"active": 0, "peak": 0}

    def make_worker(name: str):
        def _run(router, cycle_num, on_activity):
            with lock:
                state["active"] += 1
                state["peak"] = max(state["peak"], state["active"])
            time.sleep(0.08)
            with lock:
                state["active"] -= 1
            return AgentResult(
                agent_name=name,
                severity="LOW",
                summary=f"{name} ok",
                tools_used=[f"tool_{name}"],
                provider_used="freellmapi",
            )

        return _run

    monkeypatch.setattr(orch.code_agent, "execute_cycle", make_worker("CodeAuditAgent"))
    monkeypatch.setattr(orch.server_agent, "execute_cycle", make_worker("ServerMonitorAgent"))
    monkeypatch.setattr(orch.threat_agent, "execute_cycle", make_worker("ThreatIntelAgent"))

    asyncio.run(orch._execute_multi_agent_cycle(cycle_num=1))

    assert state["peak"] == 2
    assert orch.last_cycle_degraded is False
    assert orch.last_cycle_duration_ms > 0.0
    assert len(saved) == 1
    breakdown = json.loads(saved[0]["agent_breakdown"])
    assert len(breakdown) == 3
    assert all(item["duration_ms"] is not None for item in breakdown)


def test_per_agent_timeout_triggers_graceful_degradation(monkeypatch: pytest.MonkeyPatch):
    orch, saved = _setup_orchestrator(monkeypatch, max_concurrent=3, timeout_seconds=0.08)

    def fast_agent(name: str):
        return lambda router, cycle_num, on_activity: AgentResult(
            agent_name=name,
            severity="LOW",
            summary=f"{name} completed",
            tools_used=["fast_tool"],
            provider_used="freellmapi",
        )

    def slow_server_agent(router, cycle_num, on_activity):
        time.sleep(0.35)
        return AgentResult(agent_name="ServerMonitorAgent", severity="INFO", summary="too slow")

    monkeypatch.setattr(orch.code_agent, "execute_cycle", fast_agent("CodeAuditAgent"))
    monkeypatch.setattr(orch.server_agent, "execute_cycle", slow_server_agent)
    monkeypatch.setattr(orch.threat_agent, "execute_cycle", fast_agent("ThreatIntelAgent"))

    asyncio.run(orch._execute_multi_agent_cycle(cycle_num=2))

    assert orch.last_cycle_degraded is True
    assert orch.agent_statuses["ServerMonitorAgent"]["status"] == "timeout"
    assert orch.agent_statuses["ServerMonitorAgent"]["last_severity"] == "TIMEOUT"
    assert orch.agent_statuses["CodeAuditAgent"]["status"] == "done"
    assert orch.agent_statuses["ThreatIntelAgent"]["status"] == "done"
    assert len(saved) == 1

    breakdown = {item["agent"]: item for item in json.loads(saved[0]["agent_breakdown"])}
    assert "Timed out" in (breakdown["ServerMonitorAgent"]["error"] or "")
    assert breakdown["CodeAuditAgent"]["error"] is None


def test_graceful_degradation_on_single_agent_exception(monkeypatch: pytest.MonkeyPatch):
    orch, saved = _setup_orchestrator(monkeypatch, max_concurrent=3, timeout_seconds=2.0)

    def crashing_agent(router, cycle_num, on_activity):
        raise RuntimeError("simulated threat intel outage")

    def healthy_agent(name: str):
        return lambda router, cycle_num, on_activity: AgentResult(
            agent_name=name,
            severity="MEDIUM",
            summary=f"{name} ok",
            tools_used=[],
            provider_used="freellmapi",
        )

    monkeypatch.setattr(orch.code_agent, "execute_cycle", healthy_agent("CodeAuditAgent"))
    monkeypatch.setattr(orch.server_agent, "execute_cycle", healthy_agent("ServerMonitorAgent"))
    monkeypatch.setattr(orch.threat_agent, "execute_cycle", crashing_agent)

    asyncio.run(orch._execute_multi_agent_cycle(cycle_num=3))

    assert orch.last_cycle_degraded is True
    assert orch.agent_statuses["ThreatIntelAgent"]["status"] == "error"
    assert orch.agent_statuses["ReportAgent"]["status"] == "done"
    assert len(saved) == 1


def test_all_sub_agents_failing_raises_runtime_error(monkeypatch: pytest.MonkeyPatch):
    orch, _ = _setup_orchestrator(monkeypatch, max_concurrent=3, timeout_seconds=2.0)

    def fail(router, cycle_num, on_activity):
        raise RuntimeError("boom")

    monkeypatch.setattr(orch.code_agent, "execute_cycle", fail)
    monkeypatch.setattr(orch.server_agent, "execute_cycle", fail)
    monkeypatch.setattr(orch.threat_agent, "execute_cycle", fail)

    with pytest.raises(RuntimeError, match="CodeAuditAgent: boom"):
        asyncio.run(orch._execute_multi_agent_cycle(cycle_num=4))


def test_parallel_post_processing_isolates_pattern_learner_failure(monkeypatch: pytest.MonkeyPatch):
    orch, saved = _setup_orchestrator(monkeypatch, max_concurrent=3, timeout_seconds=2.0)

    def ok_agent(name: str):
        return lambda router, cycle_num, on_activity: AgentResult(
            agent_name=name,
            severity="LOW",
            summary="ok",
            tools_used=[],
            provider_used="freellmapi",
        )

    monkeypatch.setattr(orch.code_agent, "execute_cycle", ok_agent("CodeAuditAgent"))
    monkeypatch.setattr(orch.server_agent, "execute_cycle", ok_agent("ServerMonitorAgent"))
    monkeypatch.setattr(orch.threat_agent, "execute_cycle", ok_agent("ThreatIntelAgent"))

    def failing_learner(router, cycle_num, report, on_activity):
        raise RuntimeError("pattern DB locked")

    monkeypatch.setattr(orch.pattern_agent, "learn_from_report", failing_learner)

    asyncio.run(orch._execute_multi_agent_cycle(cycle_num=5))

    assert orch.agent_statuses["FindingTriageAgent"]["status"] == "done"
    assert orch.agent_statuses["PatternLearnerAgent"]["status"] == "error"
    assert len(saved) == 1


def test_reload_config_clamps_invalid_concurrency_and_timeout(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("MAX_CONCURRENT_AGENTS", "999")
    monkeypatch.setenv("AGENT_TIMEOUT_SECONDS", "not_a_float")

    orch = MultiAgentOrchestrator()
    assert orch.max_concurrent_agents == 10
    assert orch.agent_timeout_seconds == 120.0
