import asyncio
import logging
from collections import deque
from datetime import datetime
from typing import Any, Dict, List, Optional, Set
from fastapi import WebSocket

logger = logging.getLogger(__name__)


class LiveEventBus:
    """Thread-safe WebSocket broadcaster and in-memory ring buffer for live agent telemetry."""

    def __init__(self, history_size: int = 150):
        self.connections: Set[WebSocket] = set()
        self.history: deque[Dict[str, Any]] = deque(maxlen=history_size)
        self._loop: Optional[asyncio.AbstractEventLoop] = None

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
