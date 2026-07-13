"""WebSocket ConnectionManager — session-keyed async connection tracking.

Thread-safe via asyncio.Lock. Each session can have multiple connected
clients (e.g. multiple browser tabs monitoring the same scan). Events
are broadcast as JSON to every WebSocket in the session.

Usage from router or other modules:

    manager = ConnectionManager()
    await manager.connect(websocket, session_id)
    await manager.broadcast(session_id, "finding", {"severity": "high", ...})
"""
from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger("penkimi.ws")


class ConnectionManager:
    """Manages WebSocket connections keyed by session_id.

    Architecture:
        _connections: dict[str, set[WebSocket]]
            Maps session_id → set of active WebSocket connections.
            Multiple clients can watch the same session concurrently.
        _lock: asyncio.Lock
            Serializes connect/disconnect/broadcast to prevent races
            when multiple coroutines touch the same session's connection set.
    """

    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = {}
        self._lock = asyncio.Lock()

    # ── Lifecycle ────────────────────────────────────────────────────

    async def connect(self, websocket: WebSocket, session_id: str) -> None:
        """Accept a WebSocket and register it for the given session.

        The WebSocket is accepted (handshake completed) inside this method.
        After calling connect(), the client is ready to receive broadcasts.
        """
        await websocket.accept()
        async with self._lock:
            if session_id not in self._connections:
                self._connections[session_id] = set()
            self._connections[session_id].add(websocket)
        logger.info(
            "ws connected: session=%s total_in_session=%d total_sessions=%d",
            session_id,
            len(self._connections.get(session_id, set())),
            len(self._connections),
        )

    async def disconnect(self, websocket: WebSocket, session_id: str) -> None:
        """Remove a WebSocket from the session's connection pool.

        Safe to call even if the WebSocket is already removed (idempotent).
        Cleans up the session entry when no clients remain.
        """
        async with self._lock:
            conns = self._connections.get(session_id)
            if conns:
                conns.discard(websocket)
                if not conns:
                    del self._connections[session_id]
                    logger.info("ws session cleaned up: session=%s", session_id)
        logger.info(
            "ws disconnected: session=%s total_sessions=%d",
            session_id,
            len(self._connections),
        )

    # ── Broadcasting ────────────────────────────────────────────────

    async def broadcast(self, session_id: str, event_type: str, data: dict[str, Any]) -> None:
        """Send a JSON event to ALL clients connected to a session.

        Events that fail to send (disconnected client) are silently removed
        to avoid poisoning future broadcasts. The payload format is:

            {"event_type": "<type>", "session_id": "<sid>", "data": {...}}

        Args:
            session_id: Target session. Only clients watching this session receive the event.
            event_type: Event discriminator (e.g. "finding", "scan:event", "tool:output").
            data: Arbitrary JSON-serializable payload.
        """
        payload = json.dumps({
            "event_type": event_type,
            "session_id": session_id,
            "data": data,
        }, default=str)

        async with self._lock:
            conns = self._connections.get(session_id, set()).copy()

        dead: list[WebSocket] = []
        for ws in conns:
            try:
                await ws.send_text(payload)
            except Exception:
                logger.debug("broadcast send failed (will prune): session=%s", session_id)
                dead.append(ws)

        # Prune dead connections outside the hot path
        if dead:
            async with self._lock:
                active = self._connections.get(session_id)
                if active:
                    for ws in dead:
                        active.discard(ws)
                    if not active:
                        del self._connections[session_id]

    async def broadcast_all(self, event_type: str, data: dict[str, Any]) -> None:
        """Send a JSON event to EVERY connected client across all sessions.

        Use sparingly — e.g. for system-wide announcements (engine shutdown,
        maintenance mode, global heartbeat). For per-session events, prefer broadcast().
        """
        payload = json.dumps({
            "event_type": event_type,
            "data": data,
        }, default=str)

        async with self._lock:
            all_conns: list[tuple[str, WebSocket]] = []
            for sid, conns in self._connections.items():
                for ws in conns:
                    all_conns.append((sid, ws))

        dead: list[tuple[str, WebSocket]] = []
        for sid, ws in all_conns:
            try:
                await ws.send_text(payload)
            except Exception:
                dead.append((sid, ws))

        if dead:
            async with self._lock:
                for sid, ws in dead:
                    conns = self._connections.get(sid)
                    if conns:
                        conns.discard(ws)
                        if not conns:
                            del self._connections[sid]

    # ── Introspection ───────────────────────────────────────────────

    @property
    def active_sessions(self) -> list[str]:
        """Return session IDs that have at least one connected client."""
        return [sid for sid, conns in self._connections.items() if conns]

    def client_count(self, session_id: str | None = None) -> int:
        """Return the number of active connections.

        Args:
            session_id: If given, count clients for that session only.
                        If None, count all connected clients.
        """
        if session_id is not None:
            return len(self._connections.get(session_id, set()))
        return sum(len(conns) for conns in self._connections.values())


# ── Module-level singleton ──────────────────────────────────────────

ws_manager = ConnectionManager()
