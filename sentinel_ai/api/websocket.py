"""
SENTINEL-AI API — WebSocket Real-Time Feed
============================================
Streams live threat events to connected clients.

Clients receive JSON messages on two channels:
  /ws/threats  → Real-time threat detections
  /ws/stats    → System stats every second

Usage (JavaScript):
    const ws = new WebSocket("ws://localhost:8080/ws/threats");
    ws.onmessage = (event) => {
        const threat = JSON.parse(event.data);
        console.log(threat.attack_type, threat.score);
    };

Authentication:
    Pass API key as query param:
    ws://localhost:8080/ws/threats?api_key=your-key
"""

from __future__ import annotations

import asyncio
import json
import time
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query
from sentinel_ai.core.logger import get_logger

log = get_logger("api.websocket")


class ConnectionManager:
    """
    Manages active WebSocket connections per channel.
    Thread-safe with asyncio locks.
    """

    def __init__(self) -> None:
        self._connections: dict[str, list[WebSocket]] = {
            "threats": [],
            "stats": [],
            "all": [],
        }
        self._lock = asyncio.Lock()

    async def connect(self, websocket: WebSocket, channel: str = "all") -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.setdefault(channel, []).append(websocket)
        log.info("WebSocket connected", channel=channel)

    async def disconnect(self, websocket: WebSocket, channel: str = "all") -> None:
        async with self._lock:
            conns = self._connections.get(channel, [])
            if websocket in conns:
                conns.remove(websocket)
        log.info("WebSocket disconnected", channel=channel)

    async def broadcast(self, channel: str, message: dict[str, Any]) -> None:
        """Send a message to all clients on a channel."""
        dead: list[WebSocket] = []
        payload = json.dumps(message)

        for ws in list(self._connections.get(channel, [])):
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append(ws)

        # Also broadcast to "all" channel subscribers
        if channel != "all":
            for ws in list(self._connections.get("all", [])):
                try:
                    await ws.send_text(payload)
                except Exception:
                    dead.append(ws)

        # Cleanup dead connections
        if dead:
            async with self._lock:
                for ws in dead:
                    for ch_list in self._connections.values():
                        if ws in ch_list:
                            ch_list.remove(ws)

    @property
    def connection_counts(self) -> dict[str, int]:
        return {ch: len(conns) for ch, conns in self._connections.items()}


# Shared connection manager
ws_manager = ConnectionManager()


def create_ws_router(app_state: dict) -> APIRouter:
    """Create the WebSocket router with access to app state."""
    router = APIRouter()

    import os
    _API_KEY = os.getenv("SENTINEL_API_KEY", "sentinel-dev-key-change-in-production")
    _AUTH_DISABLED = os.getenv("SENTINEL_AUTH_DISABLED", "false").lower() == "true"

    def _authenticate(api_key: str | None) -> bool:
        if _AUTH_DISABLED:
            return True
        return api_key == _API_KEY

    @router.websocket("/ws/threats")
    async def ws_threats(
        websocket: WebSocket,
        api_key: str | None = Query(None),
    ):
        """WebSocket feed for real-time threat detections."""
        if not _authenticate(api_key):
            await websocket.close(code=4001)
            return

        await ws_manager.connect(websocket, "threats")
        try:
            # Send welcome message
            await websocket.send_json({
                "type": "connected",
                "channel": "threats",
                "timestamp": time.time(),
            })
            # Keep alive — wait for disconnect
            while True:
                await asyncio.sleep(30)
                await websocket.send_json({"type": "ping", "timestamp": time.time()})
        except WebSocketDisconnect:
            pass
        finally:
            await ws_manager.disconnect(websocket, "threats")

    @router.websocket("/ws/stats")
    async def ws_stats(
        websocket: WebSocket,
        api_key: str | None = Query(None),
        interval: float = Query(1.0, ge=0.5, le=30.0),
    ):
        """WebSocket feed for system stats at configurable interval."""
        if not _authenticate(api_key):
            await websocket.close(code=4001)
            return

        await ws_manager.connect(websocket, "stats")
        try:
            await websocket.send_json({
                "type": "connected",
                "channel": "stats",
                "interval": interval,
                "timestamp": time.time(),
            })

            # Push stats at the requested interval
            while True:
                await asyncio.sleep(interval)
                stats = _build_stats_payload(app_state)
                await websocket.send_json(stats)
        except WebSocketDisconnect:
            pass
        except Exception:
            pass
        finally:
            await ws_manager.disconnect(websocket, "stats")

    @router.get("/api/v1/ws/connections", tags=["WebSocket"])
    async def ws_connections() -> dict:
        """Show number of active WebSocket connections per channel."""
        return {
            "connections": ws_manager.connection_counts,
            "timestamp": time.time(),
        }

    return router


def _build_stats_payload(app_state: dict) -> dict:
    """Build a stats payload for WebSocket push."""
    orchestrator = app_state.get("orchestrator")
    stats = orchestrator._stats if orchestrator else {}

    try:
        import psutil
        cpu = psutil.cpu_percent(interval=None)
        ram = psutil.virtual_memory().percent
    except ImportError:
        cpu, ram = 0.0, 0.0

    return {
        "type": "stats",
        "timestamp": time.time(),
        "packets": stats.get("packets", 0),
        "flows": stats.get("flows", 0),
        "threats": stats.get("threats", 0),
        "blocked": app_state.get("ip_blocker", _NullBlocker()).blocked_count,
        "cpu_percent": cpu,
        "ram_percent": ram,
        "mode": "active" if app_state.get("config", _NullConfig()).live_defense else "observe",
    }


class _NullBlocker:
    blocked_count = 0

class _NullConfig:
    live_defense = False
