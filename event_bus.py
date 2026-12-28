import asyncio
import json
import logging
import os
import threading
import time
from collections import Counter, deque
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set
from fastapi import WebSocket

logger = logging.getLogger(__name__)


class StructuredJsonFormatter(logging.Formatter):
    """Formats log records as single-line JSON for systemd/journald and SIEM ingestion."""

    def format(self, record: logging.LogRecord) -> str:
        payload: Dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for attr in ("event_type", "source", "meta"):
            val = getattr(record, attr, None)
            if val is not None:
                payload[attr] = val
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, ensure_ascii=False, default=str)


def configure_structured_logging(level: Optional[str] = None) -> None:
    """Configures root logger with StructuredJsonFormatter when LOG_FORMAT=json (default)."""
    log_format = (os.getenv("LOG_FORMAT") or "json").strip().lower()
    level_name = (level or os.getenv("LOG_LEVEL") or "INFO").strip().upper()
    numeric_level = getattr(logging, level_name, logging.INFO)

    root = logging.getLogger()
    root.setLevel(numeric_level)
    if log_format != "json":
        return

    if not root.handlers:
        handler = logging.StreamHandler()
        handler.setFormatter(StructuredJsonFormatter())
        root.addHandler(handler)
    else:
        for handler in root.handlers:
            if not isinstance(handler.formatter, StructuredJsonFormatter):
                handler.setFormatter(StructuredJsonFormatter())


class LiveEventBus:
    """Thread-safe WebSocket broadcaster, structured logger, and runtime metrics collector."""

    def __init__(self, history_size: int = 150):
        self.connections: Set[WebSocket] = set()
        self.history: deque[Dict[str, Any]] = deque(maxlen=history_size)
        self._loop: Optional[asyncio.AbstractEventLoop] = None
        self._metrics_lock = threading.Lock()
        self._started_at: float = time.time()
        self._event_counts_by_type: Counter[str] = Counter()
        self._event_counts_by_level: Counter[str] = Counter()
        self._agent_runtimes: Dict[str, Dict[str, Any]] = {}
        self._llm_stats: Dict[str, Any] = {
            "total_calls": 0,
            "fallback_calls": 0,
            "errors": 0,
            "total_duration_ms": 0.0,
            "by_provider": {},
        }
        self._http_stats: Dict[str, Any] = {
            "total_requests": 0,
            "error_requests": 0,
            "total_duration_ms": 0.0,
            "by_status": {},
        }

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        self.connections.add(websocket)
        await websocket.send_json(
            {
                "type": "history",
                "events": list(self.history),
            }
        )

    def disconnect(self, websocket: WebSocket) -> None:
        self.connections.discard(websocket)

    def clear_history(self) -> None:
        self.history.clear()

    def reset_metrics(self) -> None:
        """Resets in-memory telemetry counters (primarily for unit tests)."""
        with self._metrics_lock:
            self._started_at = time.time()
            self._event_counts_by_type.clear()
            self._event_counts_by_level.clear()
            self._agent_runtimes.clear()
            self._llm_stats = {
                "total_calls": 0,
                "fallback_calls": 0,
                "errors": 0,
                "total_duration_ms": 0.0,
                "by_provider": {},
            }
            self._http_stats = {
                "total_requests": 0,
                "error_requests": 0,
                "total_duration_ms": 0.0,
                "by_status": {},
            }

    def record_agent_runtime(self, agent_name: str, duration_ms: float, ok: bool = True) -> None:
        clean_name = (agent_name or "unknown").strip()[:80]
        dur = max(0.0, float(duration_ms))
        with self._metrics_lock:
            bucket = self._agent_runtimes.setdefault(
                clean_name,
                {"runs": 0, "errors": 0, "total_ms": 0.0, "max_ms": 0.0, "last_ms": 0.0},
            )
            bucket["runs"] += 1
            if not ok:
                bucket["errors"] += 1
            bucket["total_ms"] += dur
            bucket["max_ms"] = max(bucket["max_ms"], dur)
            bucket["last_ms"] = round(dur, 2)

    def record_llm_call(
        self,
        provider: str,
        fallback_used: bool = False,
        ok: bool = True,
        duration_ms: float = 0.0,
    ) -> None:
        clean_provider = (provider or "unknown").strip()[:60]
        dur = max(0.0, float(duration_ms))
        with self._metrics_lock:
            self._llm_stats["total_calls"] += 1
            if fallback_used:
                self._llm_stats["fallback_calls"] += 1
            if not ok:
                self._llm_stats["errors"] += 1
            self._llm_stats["total_duration_ms"] += dur

            prov = self._llm_stats["by_provider"].setdefault(
                clean_provider,
                {"calls": 0, "errors": 0, "fallbacks": 0},
            )
            prov["calls"] += 1
            if not ok:
                prov["errors"] += 1
            if fallback_used:
                prov["fallbacks"] += 1

    def record_http_request(self, method: str, path: str, status_code: int, duration_ms: float) -> None:
        code = int(status_code)
        dur = max(0.0, float(duration_ms))
        status_key = str(code)
        with self._metrics_lock:
            self._http_stats["total_requests"] += 1
            if code >= 400:
                self._http_stats["error_requests"] += 1
            self._http_stats["total_duration_ms"] += dur
            self._http_stats["by_status"][status_key] = self._http_stats["by_status"].get(status_key, 0) + 1

    def get_metrics_snapshot(
        self,
        health: Optional[Dict[str, Any]] = None,
        findings_trend: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        with self._metrics_lock:
            uptime = round(max(0.0, time.time() - self._started_at), 2)
            agents_summary: Dict[str, Dict[str, Any]] = {}
            for name, data in self._agent_runtimes.items():
                runs = data["runs"]
                agents_summary[name] = {
                    "runs": runs,
                    "errors": data["errors"],
                    "avg_ms": round(data["total_ms"] / runs, 2) if runs else 0.0,
                    "max_ms": round(data["max_ms"], 2),
                    "last_ms": data["last_ms"],
                }

            total_llm = self._llm_stats["total_calls"]
            fallback_llm = self._llm_stats["fallback_calls"]
            fallback_rate = round(fallback_llm / total_llm, 4) if total_llm else 0.0
            avg_llm_ms = round(self._llm_stats["total_duration_ms"] / total_llm, 2) if total_llm else 0.0

            total_http = self._http_stats["total_requests"]
            avg_http_ms = round(self._http_stats["total_duration_ms"] / total_http, 2) if total_http else 0.0

            return {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "health": {
                    "uptime_seconds": uptime,
                    "active_ws_connections": len(self.connections),
                    **(health or {}),
                },
                "agent_runtime": agents_summary,
                "llm": {
                    "total_calls": total_llm,
                    "fallback_calls": fallback_llm,
                    "fallback_rate": fallback_rate,
                    "errors": self._llm_stats["errors"],
                    "avg_latency_ms": avg_llm_ms,
                    "by_provider": dict(self._llm_stats["by_provider"]),
                },
                "findings_trend": findings_trend or {},
                "http": {
                    "total_requests": total_http,
                    "error_requests": self._http_stats["error_requests"],
                    "avg_latency_ms": avg_http_ms,
                    "by_status": dict(self._http_stats["by_status"]),
                },
                "events": {
                    "total": sum(self._event_counts_by_type.values()),
                    "by_level": dict(self._event_counts_by_level),
                    "by_type": dict(self._event_counts_by_type),
                },
            }

    @staticmethod
    def render_prometheus_text(snapshot: Dict[str, Any]) -> str:
        """Renders a metrics snapshot in Prometheus text exposition format."""
        lines: List[str] = []
        health = snapshot.get("health", {})
        llm = snapshot.get("llm", {})
        http = snapshot.get("http", {})
        trend = snapshot.get("findings_trend", {})

        lines.append("# HELP cyber_agent_uptime_seconds Process uptime in seconds.")
        lines.append("# TYPE cyber_agent_uptime_seconds gauge")
        lines.append(f"cyber_agent_uptime_seconds {health.get('uptime_seconds', 0)}")

        lines.append("# HELP cyber_agent_ws_connections Active WebSocket connections.")
        lines.append("# TYPE cyber_agent_ws_connections gauge")
        lines.append(f"cyber_agent_ws_connections {health.get('active_ws_connections', 0)}")

        lines.append("# HELP cyber_agent_http_requests_total Total HTTP requests handled.")
        lines.append("# TYPE cyber_agent_http_requests_total counter")
        lines.append(f"cyber_agent_http_requests_total {http.get('total_requests', 0)}")

        lines.append("# HELP cyber_agent_http_errors_total Total 4xx/5xx HTTP responses.")
        lines.append("# TYPE cyber_agent_http_errors_total counter")
        lines.append(f"cyber_agent_http_errors_total {http.get('error_requests', 0)}")

        lines.append("# HELP cyber_agent_llm_calls_total Total LLM calls recorded.")
        lines.append("# TYPE cyber_agent_llm_calls_total counter")
        lines.append(f"cyber_agent_llm_calls_total {llm.get('total_calls', 0)}")

        lines.append("# HELP cyber_agent_llm_fallback_rate Ratio of LLM calls that required fallback.")
        lines.append("# TYPE cyber_agent_llm_fallback_rate gauge")
        lines.append(f"cyber_agent_llm_fallback_rate {llm.get('fallback_rate', 0.0)}")

        lines.append("# HELP cyber_agent_agent_runtime_avg_ms Average agent execution runtime in milliseconds.")
        lines.append("# TYPE cyber_agent_agent_runtime_avg_ms gauge")
        for agent_name, stats in snapshot.get("agent_runtime", {}).items():
            safe_label = agent_name.replace('"', '\\"')
            lines.append(f'cyber_agent_agent_runtime_avg_ms{{agent="{safe_label}"}} {stats.get("avg_ms", 0.0)}')

        lines.append("# HELP cyber_agent_findings_by_severity Recent findings grouped by severity.")
        lines.append("# TYPE cyber_agent_findings_by_severity gauge")
        for sev, count in (trend.get("by_severity") or {}).items():
            safe_sev = str(sev).replace('"', '\\"')
            lines.append(f'cyber_agent_findings_by_severity{{severity="{safe_sev}"}} {int(count)}')

        return "\n".join(lines) + "\n"

    @staticmethod
    def build_event(
        event_type: str,
        source: str,
        message: str,
        level: str = "info",
        meta: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        return {
            "type": event_type,
            "source": source,
            "message": message,
            "level": level,
            "meta": meta or {},
            "timestamp": datetime.now().strftime("%H:%M:%S"),
        }

    async def broadcast(self, payload: Dict[str, Any]) -> None:
        if not self.connections:
            return
        dead: List[WebSocket] = []
        for ws in list(self.connections):
            try:
                await ws.send_json(payload)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.connections.discard(ws)

    def emit(
        self,
        event_type: str,
        source: str,
        message: str,
        level: str = "info",
        meta: Optional[Dict[str, Any]] = None,
        store_in_history: bool = True,
    ) -> None:
        """Thread-safe emit usable from both async coroutines and worker threads."""
        payload = self.build_event(event_type, source, message, level, meta)
        if store_in_history:
            self.history.append(payload)

        with self._metrics_lock:
            self._event_counts_by_type[event_type] += 1
            self._event_counts_by_level[level] += 1

        meta_dict = meta or {}
        if "duration_ms" in meta_dict or "runtime_ms" in meta_dict:
            dur_val = meta_dict.get("duration_ms", meta_dict.get("runtime_ms", 0.0))
            try:
                self.record_agent_runtime(source, float(dur_val), ok=(level != "error"))
            except (TypeError, ValueError):
                pass

        if event_type == "llm_fallback" or meta_dict.get("fallback_used"):
            self.record_llm_call(
                provider=str(meta_dict.get("provider", source)),
                fallback_used=True,
                ok=(level != "error"),
                duration_ms=float(meta_dict.get("latency_ms", 0.0) or 0.0),
            )

        log_level = logging.ERROR if level == "error" else logging.WARNING if level == "warn" else logging.INFO
        logger.log(
            log_level,
            message,
            extra={"event_type": event_type, "source": source, "meta": meta_dict},
        )

        if not self._loop or self._loop.is_closed():
            return

        try:
            running_loop = asyncio.get_running_loop()
            if running_loop is self._loop:
                self._loop.create_task(self.broadcast(payload))
                return
        except RuntimeError:
            pass

        try:
            asyncio.run_coroutine_threadsafe(self.broadcast(payload), self._loop)
        except Exception as exc:
            logger.debug(f"EventBus broadcast skipped: {exc}")


event_bus = LiveEventBus()
