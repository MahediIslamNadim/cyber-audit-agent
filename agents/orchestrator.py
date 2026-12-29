import asyncio
import json
import logging
import os
import time
from datetime import datetime
from typing import Any, Callable, Dict, List, Optional

from dotenv import load_dotenv

from agents.base import AgentResult
from agents.code_audit_agent import CodeAuditAgent
from agents.pattern_learner_agent import PatternLearnerAgent
from agents.report_agent import ReportAgent
from agents.server_monitor_agent import ServerMonitorAgent
from agents.threat_intel_agent import ThreatIntelAgent
from agents.triage_patch_agent import AutoPatchAgent, FindingTriageAgent
from database import save_finding
from event_bus import event_bus
from llm_router import llm_router
from notifications import telegram_notifier

load_dotenv()
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)
logger = logging.getLogger(__name__)


def _env_int(key: str, default: int, min_val: Optional[int] = None, max_val: Optional[int] = None) -> int:
    try:
        val = int(os.getenv(key) or str(default))
    except ValueError:
        val = default
    if min_val is not None:
        val = max(min_val, val)
    if max_val is not None:
        val = min(max_val, val)
    return val


def _env_float(key: str, default: float, min_val: Optional[float] = None, max_val: Optional[float] = None) -> float:
    try:
        val = float(os.getenv(key) or str(default))
    except ValueError:
        val = default
    if min_val is not None:
        val = max(min_val, val)
    if max_val is not None:
        val = min(max_val, val)
    return val


class MultiAgentOrchestrator:
    """
    World-Class Modular Multi-Agent Core:
    Coordinates CodeAuditAgent, ServerMonitorAgent, ThreatIntelAgent, ReportAgent,
    FindingTriageAgent, AutoPatchAgent, and PatternLearnerAgent in a resilient continuous loop
    with bounded concurrency, per-agent timeouts, and graceful degradation.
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
        self.last_cycle_degraded: bool = False
        self.last_cycle_duration_ms: float = 0.0
        self.consecutive_rate_limits: int = 0

        self.router = llm_router
        self.agent_statuses: Dict[str, Dict[str, Any]] = {
            "CodeAuditAgent": {"status": "idle", "last_severity": "-", "last_run": None, "last_duration_ms": None, "enabled": True},
            "ServerMonitorAgent": {"status": "idle", "last_severity": "-", "last_run": None, "last_duration_ms": None, "enabled": True},
            "ThreatIntelAgent": {"status": "idle", "last_severity": "-", "last_run": None, "last_duration_ms": None, "enabled": True},
            "ReportAgent": {"status": "idle", "last_severity": "-", "last_run": None, "last_duration_ms": None, "enabled": True},
            "FindingTriageAgent": {"status": "idle", "last_severity": "0 new", "last_run": None, "last_duration_ms": None, "enabled": True},
            "PatternLearnerAgent": {"status": "idle", "last_severity": "0 learned", "last_run": None, "last_duration_ms": None, "enabled": True},
        }
        self.reload_config()

    def reload_config(self) -> None:
        self.loop_delay_seconds: int = _env_int("LOOP_DELAY_SECONDS", 15, min_val=2)
        self.retry_seconds: int = _env_int("ERROR_RETRY_SECONDS", 20, min_val=5)
        self.max_tool_steps: int = _env_int("MAX_TOOL_STEPS", 6, min_val=1)
        self.max_concurrent_agents: int = _env_int("MAX_CONCURRENT_AGENTS", 3, min_val=1, max_val=10)
        self.agent_timeout_seconds: float = _env_float("AGENT_TIMEOUT_SECONDS", 120.0, min_val=0.05, max_val=1800.0)
        self.agent_timeouts: Dict[str, float] = {
            "CodeAuditAgent": _env_float("CODE_AUDIT_TIMEOUT_SECONDS", self.agent_timeout_seconds, min_val=0.05, max_val=1800.0),
            "ServerMonitorAgent": _env_float("SERVER_MONITOR_TIMEOUT_SECONDS", self.agent_timeout_seconds, min_val=0.05, max_val=1800.0),
            "ThreatIntelAgent": _env_float("THREAT_INTEL_TIMEOUT_SECONDS", self.agent_timeout_seconds, min_val=0.05, max_val=1800.0),
        }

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
                "last_cycle_degraded": self.last_cycle_degraded,
                "last_cycle_duration_ms": self.last_cycle_duration_ms,
                "orchestration": {
                    "max_concurrent_agents": self.max_concurrent_agents,
                    "agent_timeout_seconds": self.agent_timeout_seconds,
                },
                "agents": self.agent_statuses,
                "llm": self.router.get_status(),
            },
            store_in_history=False,
        )

    def _set_activity(self, msg: str) -> None:
        self.current_activity = msg
        self._broadcast_state()

    async def _run_sub_agent(
        self,
        agent_name: str,
        fn: Callable[..., AgentResult],
        cycle_num: int,
        semaphore: Optional[asyncio.Semaphore] = None,
        timeout_seconds: Optional[float] = None,
    ) -> AgentResult:
        timeout = timeout_seconds if timeout_seconds is not None else self.agent_timeouts.get(
            agent_name, self.agent_timeout_seconds
        )

        async def _execute() -> AgentResult:
            self.agent_statuses[agent_name]["status"] = "running"
            self._broadcast_state()
            event_bus.emit(
                event_type="agent_start",
                source=agent_name,
                message=f"Started Cycle #{cycle_num} (timeout={timeout:.1f}s)",
                level="agent",
            )
            start_ts = time.monotonic()
            try:
                result: AgentResult = await asyncio.wait_for(
                    asyncio.to_thread(
                        fn,
                        self.router,
                        cycle_num,
                        self._set_activity,
                    ),
                    timeout=timeout,
                )
                duration_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
                self.agent_statuses[agent_name]["status"] = "done"
                self.agent_statuses[agent_name]["last_severity"] = result.severity
                self.agent_statuses[agent_name]["last_run"] = datetime.now().strftime("%H:%M:%S")
                self.agent_statuses[agent_name]["last_duration_ms"] = duration_ms
                self._broadcast_state()
                event_bus.emit(
                    event_type="agent_done",
                    source=agent_name,
                    message=(
                        f"Finished Cycle #{cycle_num} via `{result.provider_used}` in {duration_ms:.0f}ms -> "
                        f"Severity: {result.severity} ({len(result.tools_used)} tools)"
                    ),
                    level="success" if result.severity in ("INFO", "LOW") else "warn",
                )
                return result
            except asyncio.TimeoutError:
                duration_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
                err_msg = f"Timed out after {timeout:.1f}s"
                logger.warning(f"[{agent_name}] Cycle #{cycle_num} {err_msg}")
                self.agent_statuses[agent_name]["status"] = "timeout"
                self.agent_statuses[agent_name]["last_severity"] = "TIMEOUT"
                self.agent_statuses[agent_name]["last_duration_ms"] = duration_ms
                self._broadcast_state()
                event_bus.emit(
                    event_type="agent_timeout",
                    source=agent_name,
                    message=f"Cycle #{cycle_num} timed out after {timeout:.1f}s (gracefully degraded)",
                    level="warn",
                )
                return AgentResult(
                    agent_name=agent_name,
                    severity="INFO",
                    summary=f"{agent_name} timed out during cycle #{cycle_num} after {timeout:.1f}s.",
                    tools_used=[],
                    error=err_msg,
                )
            except Exception as exc:
                duration_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
                logger.error(f"[{agent_name}] Cycle #{cycle_num} error: {exc}")
                self.agent_statuses[agent_name]["status"] = "error"
                self.agent_statuses[agent_name]["last_severity"] = "ERROR"
                self.agent_statuses[agent_name]["last_duration_ms"] = duration_ms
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

        if semaphore is not None:
            async with semaphore:
                return await _execute()
        return await _execute()

    async def _run_triage_and_patch(self, cycle_num: int, final_report: AgentResult) -> Dict[str, Any]:
        default_stats: Dict[str, Any] = {
            "new": 0,
            "duplicate": 0,
            "suppressed_fp": 0,
            "regression": 0,
            "actionable_ids": [],
            "high_new_ids": [],
        }
        self.agent_statuses["FindingTriageAgent"]["status"] = "running"
        self._broadcast_state()
        start_ts = time.monotonic()
        try:
            triage_stats = await asyncio.wait_for(
                asyncio.to_thread(
                    self.triage_agent.triage_report,
                    self.router,
                    cycle_num,
                    final_report,
                    self._set_activity,
                ),
                timeout=self.agent_timeout_seconds,
            )
            duration_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
            self.agent_statuses["FindingTriageAgent"]["status"] = "done"
            self.agent_statuses["FindingTriageAgent"]["last_severity"] = (
                f"+{triage_stats['new']} new / {triage_stats['duplicate']} dup / {triage_stats['suppressed_fp']} FP"
            )
            self.agent_statuses["FindingTriageAgent"]["last_run"] = datetime.now().strftime("%H:%M:%S")
            self.agent_statuses["FindingTriageAgent"]["last_duration_ms"] = duration_ms
            self._broadcast_state()

            for high_id in triage_stats.get("high_new_ids", [])[:2]:
                await asyncio.wait_for(
                    asyncio.to_thread(
                        self.patch_agent.generate_patch_for_issue,
                        self.router,
                        high_id,
                        self._set_activity,
                    ),
                    timeout=self.agent_timeout_seconds,
                )
            return triage_stats
        except asyncio.TimeoutError:
            duration_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
            logger.warning(f"[FindingTriageAgent] Cycle #{cycle_num} timed out after {self.agent_timeout_seconds:.1f}s")
            self.agent_statuses["FindingTriageAgent"]["status"] = "timeout"
            self.agent_statuses["FindingTriageAgent"]["last_duration_ms"] = duration_ms
            self._broadcast_state()
            return default_stats
        except Exception as exc:
            duration_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
            logger.error(f"[FindingTriageAgent] Cycle #{cycle_num} error: {exc}")
            self.agent_statuses["FindingTriageAgent"]["status"] = "error"
            self.agent_statuses["FindingTriageAgent"]["last_duration_ms"] = duration_ms
            self._broadcast_state()
            return default_stats

    async def _run_pattern_learner(self, cycle_num: int, final_report: AgentResult) -> None:
        self.agent_statuses["PatternLearnerAgent"]["status"] = "running"
        self._broadcast_state()
        start_ts = time.monotonic()
        try:
            learn_stats = await asyncio.wait_for(
                asyncio.to_thread(
                    self.pattern_agent.learn_from_report,
                    self.router,
                    cycle_num,
                    final_report,
                    self._set_activity,
                ),
                timeout=self.agent_timeout_seconds,
            )
            duration_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
            self.agent_statuses["PatternLearnerAgent"]["status"] = "done"
            self.agent_statuses["PatternLearnerAgent"]["last_severity"] = (
                f"+{learn_stats['new_patterns']} new / {learn_stats['reinforced_patterns']} reinforced"
            )
            self.agent_statuses["PatternLearnerAgent"]["last_run"] = datetime.now().strftime("%H:%M:%S")
            self.agent_statuses["PatternLearnerAgent"]["last_duration_ms"] = duration_ms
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
        except asyncio.TimeoutError:
            duration_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
            logger.warning(f"[PatternLearnerAgent] Cycle #{cycle_num} timed out after {self.agent_timeout_seconds:.1f}s")
            self.agent_statuses["PatternLearnerAgent"]["status"] = "timeout"
            self.agent_statuses["PatternLearnerAgent"]["last_duration_ms"] = duration_ms
            self._broadcast_state()
        except Exception as exc:
            duration_ms = round((time.monotonic() - start_ts) * 1000.0, 2)
            logger.error(f"[PatternLearnerAgent] Cycle #{cycle_num} error: {exc}")
            self.agent_statuses["PatternLearnerAgent"]["status"] = "error"
            self.agent_statuses["PatternLearnerAgent"]["last_duration_ms"] = duration_ms
            self._broadcast_state()

    async def _execute_multi_agent_cycle(self, cycle_num: int) -> None:
        if not self.router.get_active_chain():
            raise ValueError(
                "No LLM provider configured! Open /setup in the Web Interface to configure freellmapi, custom_http, or Gemini."
            )

        cycle_start = time.monotonic()
        self._set_activity(
            f"Cycle #{cycle_num}: Dispatching specialized agents (concurrency={self.max_concurrent_agents})..."
        )
        event_bus.emit(
            event_type="cycle_start",
            source="Orchestrator",
            message=f"=== Starting Multi-Agent Audit Cycle #{cycle_num} ===",
            level="system",
        )

        semaphore = asyncio.Semaphore(self.max_concurrent_agents)
        coros = []
        if self.enable_code_audit:
            coros.append(self._run_sub_agent("CodeAuditAgent", self.code_agent.execute_cycle, cycle_num, semaphore))
        if self.enable_server_monitor:
            coros.append(self._run_sub_agent("ServerMonitorAgent", self.server_agent.execute_cycle, cycle_num, semaphore))
        if self.enable_threat_intel:
            coros.append(self._run_sub_agent("ThreatIntelAgent", self.threat_agent.execute_cycle, cycle_num, semaphore))

        if not coros:
            raise ValueError("All audit sub-agents are disabled in Setup.")

        sub_results: List[AgentResult] = list(await asyncio.gather(*coros))

        failed_agents = [r.agent_name for r in sub_results if r.error]
        self.last_cycle_degraded = bool(failed_agents)

        if all(r.error for r in sub_results):
            raise RuntimeError("; ".join(f"{r.agent_name}: {r.error}" for r in sub_results))

        if self.last_cycle_degraded:
            event_bus.emit(
                event_type="cycle_degraded",
                source="Orchestrator",
                message=(
                    f"Cycle #{cycle_num} continuing with graceful degradation "
                    f"(failed/timed-out agents: {', '.join(failed_agents)})."
                ),
                level="warn",
                meta={"failed_agents": failed_agents},
            )

        self.agent_statuses["ReportAgent"]["status"] = "running"
        self._broadcast_state()
        event_bus.emit(
            event_type="agent_start",
            source="ReportAgent",
            message=f"Correlating findings from {len(sub_results)} sub-agents...",
            level="agent",
        )
        report_start = time.monotonic()
        try:
            final_report: AgentResult = await asyncio.wait_for(
                asyncio.to_thread(
                    self.report_agent.synthesize_cycle,
                    self.router,
                    cycle_num,
                    sub_results,
                    self._set_activity,
                ),
                timeout=self.agent_timeout_seconds,
            )
            report_ms = round((time.monotonic() - report_start) * 1000.0, 2)
            self.agent_statuses["ReportAgent"]["status"] = "done"
            self.agent_statuses["ReportAgent"]["last_severity"] = final_report.severity
            self.agent_statuses["ReportAgent"]["last_run"] = datetime.now().strftime("%H:%M:%S")
            self.agent_statuses["ReportAgent"]["last_duration_ms"] = report_ms
            self._broadcast_state()
            event_bus.emit(
                event_type="agent_done",
                source="ReportAgent",
                message=f"Unified report generated via `{final_report.provider_used}` -> Severity: {final_report.severity}",
                level="success" if final_report.severity in ("INFO", "LOW") else "warn",
            )
        except Exception as exc:
            self.agent_statuses["ReportAgent"]["status"] = "error"
            self.agent_statuses["ReportAgent"]["last_duration_ms"] = round((time.monotonic() - report_start) * 1000.0, 2)
            self._broadcast_state()
            raise exc

        # Run FindingTriageAgent (+ auto-patch) and PatternLearnerAgent in parallel
        triage_stats, _ = await asyncio.gather(
            self._run_triage_and_patch(cycle_num, final_report),
            self._run_pattern_learner(cycle_num, final_report),
        )

        all_tools = sorted({t for r in sub_results for t in r.tools_used})
        breakdown = [
            {
                "agent": r.agent_name,
                "severity": r.severity,
                "provider": r.provider_used,
                "tools": r.tools_used,
                "error": r.error,
                "duration_ms": self.agent_statuses.get(r.agent_name, {}).get("last_duration_ms"),
            }
            for r in sub_results
        ]

        target_label = f"Multi-Agent Cycle #{cycle_num} ({os.getenv('TARGET_AUDIT_DIR') or './sample_code'})"
        save_finding(
            iteration=cycle_num,
            target=target_label,
            severity=final_report.severity,
            report=final_report.summary,
            tools_used=", ".join(all_tools),
            agent_breakdown=json.dumps(breakdown),
        )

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
        self.consecutive_rate_limits = 0
        self.last_run_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.last_cycle_duration_ms = round((time.monotonic() - cycle_start) * 1000.0, 2)
        self._broadcast_state()
        event_bus.emit(
            event_type="cycle_complete",
            source="Orchestrator",
            message=(
                f"=== Cycle #{cycle_num} saved to SQLite in {self.last_cycle_duration_ms:.0f}ms "
                f"(Severity: {final_report.severity}, degraded={self.last_cycle_degraded}) ==="
            ),
            level="success" if not self.last_cycle_degraded else "warn",
            meta={
                "iteration": cycle_num,
                "severity": final_report.severity,
                "degraded": self.last_cycle_degraded,
                "duration_ms": self.last_cycle_duration_ms,
            },
        )

    def _compute_error_backoff(self, error_text: str) -> tuple[int, bool]:
        """Apply exponential backoff when upstream LLM providers return HTTP 429 / quota limits."""
        low = (error_text or "").lower()
        is_rate_limit = any(
            marker in low for marker in ("429", "rate_limit", "rate limit", "key_quota", "too many requests")
        )
        if is_rate_limit:
            self.consecutive_rate_limits += 1
            wait_s = min(600, self.retry_seconds * (2 ** min(self.consecutive_rate_limits, 5)))
            return wait_s, True
        self.consecutive_rate_limits = 0
        return self.retry_seconds, False

    async def _interruptible_sleep(self, seconds: int, label: str = "Next multi-agent cycle") -> None:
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
            self._set_activity(f"{label} in {remaining}s...")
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
                wait_seconds, is_rate_limit = self._compute_error_backoff(self.last_error)
                label = "Rate-limited — cooling down" if is_rate_limit else "Retrying cycle"
                logger.error(f"[Orchestrator] Cycle #{self.iteration} error: {exc}. Retrying in {wait_seconds}s...")
                event_bus.emit(
                    event_type="error",
                    source="Orchestrator",
                    message=f"Cycle #{self.iteration} error: {exc} (retrying in {wait_seconds}s)",
                    level="error",
                )
                await self._interruptible_sleep(wait_seconds, label=label)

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
