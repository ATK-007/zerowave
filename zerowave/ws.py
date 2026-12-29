"""WebSocket alarm stream — pushes live alarms, circuit-breaker trips, and
approval updates to connected clients (SOC dashboards, etc.).

When Redis is available, pub/sub is used so multiple server instances can
share the same fan-out channel.  Falls back to in-memory broadcasting.
"""

from __future__ import annotations

import asyncio
import json
import logging
from typing import Any, Optional, Set

from fastapi import WebSocket, WebSocketDisconnect
from zerowave.storage import get_redis

logger = logging.getLogger("zerowave.ws")


class ConnectionManager:
    """Manages active WebSocket connections and broadcasts messages."""

    def __init__(self) -> None:
        self._connections: Set[WebSocket] = set()
        self._lock = asyncio.Lock()
        self._redis = get_redis()
        self._pubsub_task: Optional[asyncio.Task] = None

    # ------------------------------------------------------------------ #
    # Connection management
    # ------------------------------------------------------------------ #
    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.add(websocket)
        logger.info("ws.connect clients=%d", len(self._connections))

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(websocket)
        logger.info("ws.disconnect clients=%d", len(self._connections))

    # ------------------------------------------------------------------ #
    # Broadcasting
    # ------------------------------------------------------------------ #
    async def broadcast(self, message: dict[str, Any]) -> None:
        """Send a JSON message to all connected WebSocket clients."""
        payload = json.dumps(message, default=str)
        # Publish to Redis so other instances can fan out too.
        if self._redis and self._redis.is_available():
            try:
                self._redis.publish("zerowave:alarms", payload)  # type: ignore[attr-defined]
            except Exception:  # pragma: no cover - redis down
                pass
        # Fan out locally.
        async with self._lock:
            dead: Set[WebSocket] = set()
            for ws in self._connections:
                try:
                    await ws.send_text(payload)
                except Exception:
                    dead.add(ws)
            for ws in dead:
                self._connections.discard(ws)

    # ------------------------------------------------------------------ #
    # Redis pub/sub listener (multi-instance fan-out)
    # ------------------------------------------------------------------ #
    async def _redis_listener(self) -> None:
        if not self._redis or not self._redis.is_available():
            return
        try:
            pubsub = self._redis.subscribe("zerowave:alarms")  # type: ignore[attr-defined]
            if not pubsub:
                return
            while True:
                try:
                    message = pubsub.get_message(timeout=1.0)  # type: ignore[attr-defined]
                    if message and message.get("type") == "message":
                        data = json.loads(message["data"])
                        await self.broadcast(data)
                except Exception:  # pragma: no cover - redis down
                    await asyncio.sleep(1)
        except asyncio.CancelledError:
            pass

    def start_redis_listener(self) -> None:
        """Start the Redis pub/sub listener task."""
        if self._redis and self._redis.is_available() and self._pubsub_task is None:
            try:
                loop = asyncio.get_event_loop()
                self._pubsub_task = loop.create_task(self._redis_listener())
            except RuntimeError:
                pass  # no event loop yet; will be started on first connect

    def stop_redis_listener(self) -> None:
        if self._pubsub_task:
            self._pubsub_task.cancel()
            self._pubsub_task = None


manager = ConnectionManager()
