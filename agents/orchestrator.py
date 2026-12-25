import os
import json
import asyncio
import logging
from datetime import datetime
from typing import Dict, Any, List
from dotenv import load_dotenv
from google import genai

from database import save_finding
from agents.base import AgentResult
from agents.code_audit_agent import CodeAuditAgent
from agents.server_monitor_agent import ServerMonitorAgent
from agents.report_agent import ReportAgent
from agents.pattern_learner_agent import PatternLearnerAgent

load_dotenv()
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)


class MultiAgentOrchestrator:
    """
    Modular Multi-Agent Core with Bug Pattern Learning:
    Coordinates CodeAuditAgent, ServerMonitorAgent, ReportAgent, and PatternLearnerAgent
    in a continuous, resilient loop with Start / Pause / Stop controls.
    """

    def __init__(self):
        self.stop_event = asyncio.Event()
        self.pause_event = asyncio.Event()
        self.pause_event.set()

        self.task: asyncio.Task | None = None
        self.iteration: int = 0
        self.state: str = "stopped"  # stopped | running | paused | stopping
        self.current_activity: str = "Idle"
        self.last_error: str | None = None
        self.last_run_at: str | None = None

        self.loop_delay_seconds: int = int(os.getenv("LOOP_DELAY_SECONDS", "10"))
        self.retry_seconds: int = int(os.getenv("ERROR_RETRY_SECONDS", "20"))
        self.max_tool_steps: int = int(os.getenv("MAX_TOOL_STEPS", "6"))
        self.model_name: str = os.getenv("GEMINI_MODEL", "gemini-2.5-flash")

        self.enable_code_audit: bool = os.getenv("ENABLE_CODE_AUDIT", "true").lower() == "true"
        self.enable_server_monitor: bool = os.getenv("ENABLE_SERVER_MONITOR", "true").lower() == "true"

        api_key = os.getenv("GEMINI_API_KEY", "")
        self.client = genai.Client(api_key=api_key) if api_key else None

        # Instantiate specialized agents
        self.code_agent = CodeAuditAgent(model_name=self.model_name, max_tool_steps=self.max_tool_steps)
        self.server_agent = ServerMonitorAgent(model_name=self.model_name, max_tool_steps=self.max_tool_steps)
        self.report_agent = ReportAgent(model_name=self.model_name)
        self.pattern_agent = PatternLearnerAgent(model_name=self.model_name)

        # Live per-agent telemetry for the Web Dashboard
        self.agent_statuses: Dict[str, Dict[str, Any]] = {
            "CodeAuditAgent": {"status": "idle", "last_severity": "-", "last_run": None, "enabled": self.enable_code_audit},
            "ServerMonitorAgent": {"status": "idle", "last_severity": "-", "last_run": None, "enabled": self.enable_server_monitor},
            "ReportAgent": {"status": "idle", "last_severity": "-", "last_run": None, "enabled": True},
            "PatternLearnerAgent": {"status": "idle", "last_severity": "0 learned", "last_run": None, "enabled": True},
        }

    def _set_activity(self, msg: str) -> None:
        self.current_activity = msg

    async def _run_sub_agent(self, agent_name: str, fn, cycle_num: int) -> AgentResult:
        self.agent_statuses[agent_name]["status"] = "running"
        try:
            result: AgentResult = await asyncio.to_thread(
                fn,
                self.client,
                cycle_num,
                self._set_activity,
            )
            self.agent_statuses[agent_name]["status"] = "done"
            self.agent_statuses[agent_name]["last_severity"] = result.severity
            self.agent_statuses[agent_name]["last_run"] = datetime.now().strftime("%H:%M:%S")
            return result
        except Exception as exc:
            logger.error(f"[{agent_name}] Cycle #{cycle_num} error: {exc}")
            self.agent_statuses[agent_name]["status"] = "error"
            self.agent_statuses[agent_name]["last_severity"] = "ERROR"
            return AgentResult(
                agent_name=agent_name,
                severity="INFO",
                summary=f"{agent_name} failed during cycle #{cycle_num}: {exc}",
                tools_used=[],
                error=str(exc),
            )

    async def _execute_multi_agent_cycle(self, cycle_num: int) -> None:
        if not self.client:
            raise ValueError("GEMINI_API_KEY is missing in .env")

        self._set_activity(f"Cycle #{cycle_num}: Dispatching specialized agents...")

        # Step 1: Run CodeAuditAgent & ServerMonitorAgent concurrently
        coros = []
        if self.enable_code_audit:
            coros.append(self._run_sub_agent("CodeAuditAgent", self.code_agent.execute_cycle, cycle_num))
        if self.enable_server_monitor:
            coros.append(self._run_sub_agent("ServerMonitorAgent", self.server_agent.execute_cycle, cycle_num))

        if not coros:
            raise ValueError("Both ENABLE_CODE_AUDIT and ENABLE_SERVER_MONITOR are disabled.")

        sub_results: List[AgentResult] = await asyncio.gather(*coros)

        if all(r.error for r in sub_results):
            raise RuntimeError("; ".join(f"{r.agent_name}: {r.error}" for r in sub_results))

        # Step 2: Correlate & synthesize via ReportAgent
        self.agent_statuses["ReportAgent"]["status"] = "running"
        try:
            final_report: AgentResult = await asyncio.to_thread(
                self.report_agent.synthesize_cycle,
                self.client,
                cycle_num,
                sub_results,
                self._set_activity,
            )
            self.agent_statuses["ReportAgent"]["status"] = "done"
            self.agent_statuses["ReportAgent"]["last_severity"] = final_report.severity
            self.agent_statuses["ReportAgent"]["last_run"] = datetime.now().strftime("%H:%M:%S")
        except Exception as exc:
            self.agent_statuses["ReportAgent"]["status"] = "error"
            raise exc

        # Step 3: Extract & master reusable bug patterns via PatternLearnerAgent
        self.agent_statuses["PatternLearnerAgent"]["status"] = "running"
        try:
            learn_stats = await asyncio.to_thread(
                self.pattern_agent.learn_from_report,
                self.client,
                cycle_num,
                final_report,
                self._set_activity,
            )
            self.agent_statuses["PatternLearnerAgent"]["status"] = "done"
            self.agent_statuses["PatternLearnerAgent"]["last_severity"] = (
                f"+{learn_stats['new_patterns']} new / {learn_stats['reinforced_patterns']} reinforced"
            )
            self.agent_statuses["PatternLearnerAgent"]["last_run"] = datetime.now().strftime("%H:%M:%S")
        except Exception as exc:
            logger.error(f"[PatternLearnerAgent] Cycle #{cycle_num} error: {exc}")
            self.agent_statuses["PatternLearnerAgent"]["status"] = "error"

        # Step 4: Persist unified report + per-agent breakdown to SQLite
        all_tools = sorted({t for r in sub_results for t in r.tools_used})
        breakdown = [
            {
                "agent": r.agent_name,
                "severity": r.severity,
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

        self.last_error = None
        self.last_run_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        logger.info(
            f"[Orchestrator] Cycle #{cycle_num} completed -> {final_report.severity} | Tools: {all_tools}"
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
                await self._interruptible_sleep(self.retry_seconds)

        self.state = "stopped"
        for status in self.agent_statuses.values():
            if status["status"] == "running":
                status["status"] = "idle"
        self._set_activity("Stopped")
        logger.info("Multi-Agent Orchestrator Loop stopped.")

    def start(self) -> str:
        if self.state == "paused":
            self.pause_event.set()
            self.state = "running"
            return "resumed"

        if self.task and not self.task.done():
            return "already_running"

        self.stop_event.clear()
        self.pause_event.set()
        self.state = "running"
        self.task = asyncio.create_task(self._loop())
        return "started"

    def pause(self) -> str:
        if self.state != "running":
            return "not_running"
        self.pause_event.clear()
        self.state = "paused"
        self._set_activity("Paused by user")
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
        return "stopping"
