import os
import json
import asyncio
import logging
from datetime import datetime
from typing import Dict, Any, List
from dotenv import load_dotenv

from database import save_finding
from event_bus import event_bus
from llm_router import llm_router
from notifications import telegram_notifier
from agents.base import AgentResult
from agents.code_audit_agent import CodeAuditAgent
from agents.server_monitor_agent import ServerMonitorAgent
from agents.threat_intel_agent import ThreatIntelAgent
from agents.report_agent import ReportAgent
from agents.pattern_learner_agent import PatternLearnerAgent
from agents.triage_patch_agent import FindingTriageAgent, AutoPatchAgent

load_dotenv()
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)


class MultiAgentOrchestrator:
    """
    World-Class Modular Multi-Agent Core:
    Coordinates CodeAuditAgent, ServerMonitorAgent, ThreatIntelAgent, ReportAgent,
    FindingTriageAgent, AutoPatchAgent, and PatternLearnerAgent in a resilient continuous loop.
    """

    def __init__(self):
        self.stop_event = asyncio.Event()
        self.pause_event = asyncio.Event()
        self.pause_event.set()

        self.task: asyncio.Task | None = None
        self.iteration: int = 0
        self.state: str = "stopped"
        self.current_activity: str = "Idle"
        self.last_error: str | None = None
        self.last_run_at: str | None = None

        self.router = llm_router
        self.agent_statuses: Dict[str, Dict[str, Any]] = {
            "CodeAuditAgent": {"status": "idle", "last_severity": "-", "last_run": None, "enabled": True},
            "ServerMonitorAgent": {"status": "idle", "last_severity": "-", "last_run": None, "enabled": True},
            "ThreatIntelAgent": {"status": "idle", "last_severity": "-", "last_run": None, "enabled": True},
            "ReportAgent": {"status": "idle", "last_severity": "-", "last_run": None, "enabled": True},
            "FindingTriageAgent": {"status": "idle", "last_severity": "0 new", "last_run": None, "enabled": True},
            "PatternLearnerAgent": {"status": "idle", "last_severity": "0 learned", "last_run": None, "enabled": True},
        }
        self.reload_config()

    def reload_config(self) -> None:
        self.loop_delay_seconds: int = int(os.getenv("LOOP_DELAY_SECONDS", "15"))
        self.retry_seconds: int = int(os.getenv("ERROR_RETRY_SECONDS", "20"))
        self.max_tool_steps: int = int(os.getenv("MAX_TOOL_STEPS", "6"))
        self.enable_code_audit: bool = os.getenv("ENABLE_CODE_AUDIT", "true").lower() == "true"
        self.enable_server_monitor: bool = os.getenv("ENABLE_SERVER_MONITOR", "true").lower() == "true"
        self.enable_threat_intel: bool = os.getenv("ENABLE_THREAT_INTEL", "true").lower() == "true"

        self.code_agent = CodeAuditAgent(max_tool_steps=self.max_tool_steps)
        self.server_agent = ServerMonitorAgent(max_tool_steps=self.max_tool_steps)
        self.threat_agent = ThreatIntelAgent(max_tool_steps=max(3, self.max_tool_steps - 2))
        self.report_agent = ReportAgent()
        self.triage_agent = FindingTriageAgent()
        self.patch_agent = AutoPatchAgent()
        self.pattern_agent = PatternLearnerAgent()

        self.agent_statuses["CodeAuditAgent"]["enabled"] = self.enable_code_audit
        self.agent_statuses["ServerMonitorAgent"]["enabled"] = self.enable_server_monitor
        self.agent_statuses["ThreatIntelAgent"]["enabled"] = self.enable_threat_intel
        self._broadcast_state()

    def _broadcast_state(self) -> None:
        event_bus.emit(
            event_type="state_snapshot",
            source="Orchestrator",
            message=self.current_activity,
            level="system",
            meta={
                "state": self.state,
                "activity": self.current_activity,
                "iterations": self.iteration,
                "last_run_at": self.last_run_at,
                "last_error": self.last_error,
                "agents": self.agent_statuses,
                "llm": self.router.get_status(),
            },
            store_in_history=False,
        )

    def _set_activity(self, msg: str) -> None:
        self.current_activity = msg
        self._broadcast_state()

    async def _run_sub_agent(self, agent_name: str, fn, cycle_num: int) -> AgentResult:
        self.agent_statuses[agent_name]["status"] = "running"
        self._broadcast_state()
        event_bus.emit(
            event_type="agent_start",
            source=agent_name,
            message=f"Started Cycle #{cycle_num}",
            level="agent",
        )
        try:
            result: AgentResult = await asyncio.to_thread(
                fn,
                self.router,
                cycle_num,
                self._set_activity,
            )
            self.agent_statuses[agent_name]["status"] = "done"
            self.agent_statuses[agent_name]["last_severity"] = result.severity
            self.agent_statuses[agent_name]["last_run"] = datetime.now().strftime("%H:%M:%S")
            self._broadcast_state()
            event_bus.emit(
                event_type="agent_done",
                source=agent_name,
                message=(
                    f"Finished Cycle #{cycle_num} via `{result.provider_used}` -> "
                    f"Severity: {result.severity} ({len(result.tools_used)} tools)"
                ),
                level="success" if result.severity in ("INFO", "LOW") else "warn",
            )
            return result
        except Exception as exc:
            logger.error(f"[{agent_name}] Cycle #{cycle_num} error: {exc}")
            self.agent_statuses[agent_name]["status"] = "error"
            self.agent_statuses[agent_name]["last_severity"] = "ERROR"
            self._broadcast_state()
            event_bus.emit(
                event_type="agent_error",
                source=agent_name,
                message=f"Cycle #{cycle_num} failed: {exc}",
                level="error",
            )
            return AgentResult(
                agent_name=agent_name,
                severity="INFO",
                summary=f"{agent_name} failed during cycle #{cycle_num}: {exc}",
                tools_used=[],
                error=str(exc),
            )

    async def _execute_multi_agent_cycle(self, cycle_num: int) -> None:
        if not self.router.get_active_chain():
            raise ValueError(
                "No LLM provider configured! Open /setup in the Web Interface to configure freellmapi, custom_http, or Gemini."
            )

        self._set_activity(f"Cycle #{cycle_num}: Dispatching specialized agents...")
        event_bus.emit(
            event_type="cycle_start",
            source="Orchestrator",
            message=f"=== Starting Multi-Agent Audit Cycle #{cycle_num} ===",
            level="system",
        )

        # Step 1: Concurrent CodeAuditAgent + ServerMonitorAgent + ThreatIntelAgent
        coros = []
        if self.enable_code_audit:
            coros.append(self._run_sub_agent("CodeAuditAgent", self.code_agent.execute_cycle, cycle_num))
        if self.enable_server_monitor:
            coros.append(self._run_sub_agent("ServerMonitorAgent", self.server_agent.execute_cycle, cycle_num))
        if self.enable_threat_intel:
            coros.append(self._run_sub_agent("ThreatIntelAgent", self.threat_agent.execute_cycle, cycle_num))

        if not coros:
            raise ValueError("All audit sub-agents are disabled in Setup.")

        sub_results: List[AgentResult] = await asyncio.gather(*coros)

        if all(r.error for r in sub_results):
            raise RuntimeError("; ".join(f"{r.agent_name}: {r.error}" for r in sub_results))

        # Step 2: ReportAgent correlation
        self.agent_statuses["ReportAgent"]["status"] = "running"
        self._broadcast_state()
        event_bus.emit(
            event_type="agent_start",
            source="ReportAgent",
            message=f"Correlating findings from {len(sub_results)} sub-agents...",
            level="agent",
        )
        try:
            final_report: AgentResult = await asyncio.to_thread(
                self.report_agent.synthesize_cycle,
                self.router,
                cycle_num,
                sub_results,
                self._set_activity,
            )
            self.agent_statuses["ReportAgent"]["status"] = "done"
            self.agent_statuses["ReportAgent"]["last_severity"] = final_report.severity
            self.agent_statuses["ReportAgent"]["last_run"] = datetime.now().strftime("%H:%M:%S")
            self._broadcast_state()
            event_bus.emit(
                event_type="agent_done",
                source="ReportAgent",
                message=f"Unified report generated via `{final_report.provider_used}` -> Severity: {final_report.severity}",
                level="success" if final_report.severity in ("INFO", "LOW") else "warn",
            )
        except Exception as exc:
            self.agent_statuses["ReportAgent"]["status"] = "error"
            self._broadcast_state()
            raise exc

        # Step 3: Finding Deduplication (Fingerprint Hash) + Auto-Patch for HIGH new/regression issues
        triage_stats = {"new": 0, "duplicate": 0, "suppressed_fp": 0, "regression": 0, "actionable_ids": [], "high_new_ids": []}
        self.agent_statuses["FindingTriageAgent"]["status"] = "running"
        self._broadcast_state()
        try:
            triage_stats = await asyncio.to_thread(
                self.triage_agent.triage_report,
                self.router,
                cycle_num,
                final_report,
                self._set_activity,
            )
            self.agent_statuses["FindingTriageAgent"]["status"] = "done"
            self.agent_statuses["FindingTriageAgent"]["last_severity"] = (
                f"+{triage_stats['new']} new / {triage_stats['duplicate']} dup / {triage_stats['suppressed_fp']} FP"
            )
            self.agent_statuses["FindingTriageAgent"]["last_run"] = datetime.now().strftime("%H:%M:%S")
            self._broadcast_state()

            for high_id in triage_stats.get("high_new_ids", [])[:2]:
                await asyncio.to_thread(
                    self.patch_agent.generate_patch_for_issue,
                    self.router,
                    high_id,
                    self._set_activity,
                )
        except Exception as exc:
            logger.error(f"[FindingTriageAgent] Cycle #{cycle_num} error: {exc}")
            self.agent_statuses["FindingTriageAgent"]["status"] = "error"
            self._broadcast_state()

        # Step 4: PatternLearnerAgent
        self.agent_statuses["PatternLearnerAgent"]["status"] = "running"
        self._broadcast_state()
        try:
            learn_stats = await asyncio.to_thread(
                self.pattern_agent.learn_from_report,
                self.router,
                cycle_num,
                final_report,
                self._set_activity,
            )
            self.agent_statuses["PatternLearnerAgent"]["status"] = "done"
            self.agent_statuses["PatternLearnerAgent"]["last_severity"] = (
                f"+{learn_stats['new_patterns']} new / {learn_stats['reinforced_patterns']} reinforced"
            )
            self.agent_statuses["PatternLearnerAgent"]["last_run"] = datetime.now().strftime("%H:%M:%S")
            self._broadcast_state()
            if learn_stats["patterns"]:
                event_bus.emit(
                    event_type="pattern_learned",
                    source="PatternLearnerAgent",
                    message=(
                        f"Mastered patterns (+{learn_stats['new_patterns']} new, "
                        f"{learn_stats['reinforced_patterns']} reinforced): {', '.join(learn_stats['patterns'])}"
                    ),
                    level="pattern",
                )
        except Exception as exc:
            logger.error(f"[PatternLearnerAgent] Cycle #{cycle_num} error: {exc}")
            self.agent_statuses["PatternLearnerAgent"]["status"] = "error"
            self._broadcast_state()

        # Step 5: Persist unified report to SQLite
        all_tools = sorted({t for r in sub_results for t in r.tools_used})
        breakdown = [
            {
                "agent": r.agent_name,
                "severity": r.severity,
                "provider": r.provider_used,
                "tools": r.tools_used,
                "error": r.error,
            }
            for r in sub_results
        ]

        target_label = f"Multi-Agent Cycle #{cycle_num} ({os.getenv('TARGET_AUDIT_DIR', './sample_code')})"
        save_finding(
            iteration=cycle_num,
            target=target_label,
            severity=final_report.severity,
            report=final_report.summary,
            tools_used=", ".join(all_tools),
            agent_breakdown=json.dumps(breakdown),
        )

        # Step 6: Smart Deduplicated Telegram Alerting
        total_triaged = (
            triage_stats["new"]
            + triage_stats["duplicate"]
            + triage_stats["suppressed_fp"]
            + triage_stats["regression"]
        )
        should_alert = len(triage_stats["actionable_ids"]) > 0 or total_triaged == 0
        if should_alert:
            await asyncio.to_thread(
                telegram_notifier.send_finding_alert,
                cycle_num,
                final_report.severity,
                target_label,
                final_report.summary,
            )
        else:
            event_bus.emit(
                event_type="alert_deduped",
                source="Orchestrator",
                message=(
                    f"Cycle #{cycle_num} Telegram alert suppressed "
                    f"({triage_stats['duplicate']} known duplicates, {triage_stats['suppressed_fp']} false positives)."
                ),
                level="info",
            )

        self.last_error = None
        self.last_run_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._broadcast_state()
        event_bus.emit(
            event_type="cycle_complete",
            source="Orchestrator",
            message=f"=== Cycle #{cycle_num} saved to SQLite (Severity: {final_report.severity}) ===",
            level="success",
            meta={"iteration": cycle_num, "severity": final_report.severity},
        )

    async def _interruptible_sleep(self, seconds: int) -> None:
        for remaining in range(seconds, 0, -1):
            if self.stop_event.is_set():
                return
            if not self.pause_event.is_set():
                self.state = "paused"
                self._set_activity("Paused by user")
                await self.pause_event.wait()
                if self.stop_event.is_set():
                    return
                self.state = "running"
            self._set_activity(f"Next multi-agent cycle in {remaining}s...")
            await asyncio.sleep(1)

    async def _loop(self) -> None:
        logger.info("Multi-Agent Orchestrator Loop started (runs until manually stopped).")
        event_bus.emit(
            event_type="system",
            source="Orchestrator",
            message=f"Continuous Multi-Agent Loop started (LLM Chain: {self.router.get_active_chain()}).",
            level="system",
        )

        while not self.stop_event.is_set():
            await self.pause_event.wait()
            if self.stop_event.is_set():
                break

            self.iteration += 1
            self.state = "running"

            try:
                await self._execute_multi_agent_cycle(self.iteration)
                if self.stop_event.is_set():
                    break
                await self._interruptible_sleep(self.loop_delay_seconds)
            except Exception as exc:
                self.last_error = str(exc)
                logger.error(f"[Orchestrator] Cycle #{self.iteration} error: {exc}. Retrying in {self.retry_seconds}s...")
                event_bus.emit(
                    event_type="error",
                    source="Orchestrator",
                    message=f"Cycle #{self.iteration} error: {exc} (retrying in {self.retry_seconds}s)",
                    level="error",
                )
                await self._interruptible_sleep(self.retry_seconds)

        self.state = "stopped"
        for status in self.agent_statuses.values():
            if status["status"] == "running":
                status["status"] = "idle"
        self._set_activity("Stopped")
        event_bus.emit(
            event_type="system",
            source="Orchestrator",
            message="Continuous Multi-Agent Loop stopped safely.",
            level="warn",
        )

    def start(self) -> str:
        if self.state == "paused":
            self.pause_event.set()
            self.state = "running"
            self._set_activity("Resumed by user")
            event_bus.emit("system", "Orchestrator", "Agent loop resumed by user.", level="system")
            return "resumed"

        if self.task and not self.task.done():
            return "already_running"

        self.stop_event.clear()
        self.pause_event.set()
        self.state = "running"
        self.task = asyncio.create_task(self._loop())
        self._broadcast_state()
        return "started"

    def pause(self) -> str:
        if self.state != "running":
            return "not_running"
        self.pause_event.clear()
        self.state = "paused"
        self._set_activity("Paused by user")
        event_bus.emit("system", "Orchestrator", "Agent loop paused by user.", level="warn")
        return "paused"

    def stop(self) -> str:
        if not self.task or self.task.done():
            self.state = "stopped"
            self._set_activity("Stopped")
            return "already_stopped"
        self.stop_event.set()
        self.pause_event.set()
        self.state = "stopping"
        self._set_activity("Stopping...")
        event_bus.emit("system", "Orchestrator", "Stop requested by user...", level="warn")
        return "stopping"
