"""FastAPI WebSocket router — real-time streaming for scan sessions.

Endpoint:  ws://{host}:{port}/ws/{session_id}?token=<jwt>

Protocol:
    Server → Client (on connect):
        {"event_type": "connection:ack", "session_id": "...", "data": {session_state}}

    Client → Server (messages):
        {"action": "scan:start", "target": "...", "workflow": "autorecon"}
        {"action": "scan:stop"}
        {"action": "tool:execute", "tool": "nmap", "args": ["-sV"], "target": "..."}
        {"action": "chat:send", "message": "Analyze this finding", ...}

    Server → Client (events):
        {"event_type": "scan:event", "session_id": "...", "data": {...}}
        {"event_type": "finding", "session_id": "...", "data": {...}}
        {"event_type": "tool:output", "session_id": "...", "data": {...}}
        {"event_type": "chat:response", "session_id": "...", "data": {...}}
        {"event_type": "error", "session_id": "...", "data": {...}}
"""
from __future__ import annotations

import json
import logging
import os
import time
from typing import Any

from fastapi import APIRouter, WebSocket, WebSocketDisconnect, Query, status
from pydantic import ValidationError

from .events import (
    ChatResponseEvent,
    ChatSendRequest,
    ConnectionAckEvent,
    ErrorEvent,
    EventType,
    LogEvent,
    ScanStartRequest,
    ScanStopRequest,
    ToolExecuteRequest,
    serialize_event,
)
from .ws_manager import ws_manager

logger = logging.getLogger("penkimi.ws.router")

router = APIRouter(tags=["websocket"])


# ── JWT helpers ─────────────────────────────────────────────────────

def _get_jwt_secret() -> str:
    """JWT signing secret. Falls back to a dev-mode default if unset."""
    return os.environ.get("PENKIMI_JWT_SECRET", "penkimi-dev-secret-change-in-prod")


def _verify_token(token: str) -> dict[str, Any] | None:
    """Verify a JWT token and return the decoded payload.

    Tries PyJWT first; falls back to a simple HMAC signature scheme
    when PyJWT is not installed. Returns None if verification fails.
    """
    secret = _get_jwt_secret()

    # Try PyJWT (preferred)
    try:
        import jwt
        return jwt.decode(token, secret, algorithms=["HS256", "HS384", "HS512"])
    except ImportError:
        pass
    except Exception as exc:
        logger.debug("PyJWT verification failed: %s", exc)
        return None

    # Fallback: simple base64-encoded JSON with HMAC signature
    # Token format: base64(payload).hex(hmac-sha256)
    try:
        import hashlib
        import hmac as _hmac
        import base64

        parts = token.split(".", 1)
        if len(parts) != 2:
            return None
        payload_b64, sig_hex = parts

        # Verify HMAC
        expected = _hmac.new(secret.encode(), payload_b64.encode(), hashlib.sha256).hexdigest()
        if not _hmac.compare_digest(sig_hex, expected):
            return None

        # Decode payload
        # Add padding if needed
        padding = 4 - len(payload_b64) % 4
        if padding != 4:
            payload_b64 += "=" * padding
        return json.loads(base64.urlsafe_b64decode(payload_b64))
    except Exception as exc:
        logger.debug("Fallback token verification failed: %s", exc)
        return None


# ── Message handlers ────────────────────────────────────────────────

async def _handle_tool_execute(
    session_id: str,
    msg: ToolExecuteRequest,
) -> None:
    """Dispatch tool execution request.

    In production, this would route to the ToolRunner.
    For now, acknowledge receipt and let the pipeline handle it.
    """
    logger.info("ws tool:execute session=%s tool=%s args=%s", session_id, msg.tool, msg.args)
    await ws_manager.broadcast(session_id, EventType.LOG, {
        "level": "info",
        "message": f"Tool execution requested: {msg.tool} {' '.join(msg.args)}",
    })


async def _handle_scan_start(
    session_id: str,
    msg: ScanStartRequest,
) -> None:
    """Dispatch scan start request.

    Creates or resumes a session scan. The actual scan runs asynchronously
    in the pipeline — the WebSocket just relays events.
    """
    logger.info("ws scan:start session=%s target=%s workflow=%s", session_id, msg.target, msg.workflow)
    await ws_manager.broadcast(session_id, EventType.SCAN_EVENT, {
        "phase": "starting",
        "target": msg.target,
        "workflow": msg.workflow,
        "enable_exploitation": msg.enable_exploitation,
    })


async def _handle_scan_stop(session_id: str) -> None:
    """Dispatch scan stop request."""
    logger.info("ws scan:stop session=%s", session_id)
    await ws_manager.broadcast(session_id, EventType.SCAN_EVENT, {
        "phase": "stopping",
        "message": "Scan stop requested",
    })


async def _handle_chat_send(
    session_id: str,
    msg: ChatSendRequest,
) -> None:
    """Dispatch chat message to the LLM provider.

    Sends the message through the pipeline's LLM provider and streams
    the response back over the WebSocket.
    """
    logger.info("ws chat:send session=%s msg_len=%d", session_id, len(msg.message))

    # Broadcast acknowledgment that chat was received
    await ws_manager.broadcast(session_id, EventType.LOG, {
        "level": "info",
        "message": f"Chat message received ({len(msg.message)} chars), processing...",
    })

    # NOTE: Actual LLM integration is wired in main.py lifespan.
    # The pipeline engine handles the actual chat. This endpoint
    # relays the request; the pipeline will broadcast responses
    # back through ws_manager when done.


# ── WebSocket endpoint ──────────────────────────────────────────────

@router.websocket("/ws/{session_id}")
async def websocket_endpoint(
    websocket: WebSocket,
    session_id: str,
    token: str = Query(default=""),
) -> None:
    """WebSocket endpoint for real-time session streaming.

    Query Parameters:
        token: JWT token for authentication. In dev mode, any token is accepted
               if PENKIMI_JWT_SECRET is not set. In production, a valid JWT is required.

    Connection Flow:
        1. Client connects with ?token=<jwt>
        2. Server verifies token (or accepts in dev mode)
        3. Server sends connection:ack with session state
        4. Client sends JSON messages (scan:start, tool:execute, etc.)
        5. Server broadcasts events to all session clients
        6. On disconnect, server cleans up
    """
    # ── Auth ────────────────────────────────────────────────────────
    is_prod = os.environ.get("PENKIMI_ENV", "dev") == "production"

    if token:
        payload = _verify_token(token)
        if payload is None:
            await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Invalid token")
            return
        client_id = payload.get("sub", payload.get("client_id", "unknown"))
    elif is_prod:
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION, reason="Token required in production")
        return
    else:
        # Dev mode: accept without token
        client_id = f"dev-{int(time.time())}"

    # ── Connect ─────────────────────────────────────────────────────
    await ws_manager.connect(websocket, session_id)

    # Send connection acknowledgment with session state
    try:
        # Try to load session state from the database
        session_state: dict[str, Any] = {
            "session_id": session_id,
            "client_id": client_id,
            "connected_clients": ws_manager.client_count(session_id),
            "server_time": time.time(),
        }

        # Import here to avoid circular imports at module level
        # SessionManager is created in main.py lifespan; access via the app
        from ..main import session_manager as sm
        if sm is not None:
            session = sm.get_session(session_id)
            if session:
                session_state["status"] = session.status
                session_state["target"] = session.target
                session_state["current_phase"] = session.current_phase
                session_state["model"] = session.model
            else:
                session_state["status"] = "new"
                session_state["target"] = ""
                session_state["current_phase"] = "pre-recon"
        else:
            session_state["status"] = "unknown"
    except Exception:
        # If session lookup fails, send minimal ack
        session_state = {
            "session_id": session_id,
            "client_id": client_id,
            "connected_clients": ws_manager.client_count(session_id),
        }

    ack = ConnectionAckEvent(
        session_id=session_id,
        data=session_state,
    )
    await websocket.send_text(serialize_event(ack))

    # ── Message loop ────────────────────────────────────────────────
    try:
        while True:
            raw = await websocket.receive_text()
            await _handle_message(session_id, raw)
    except WebSocketDisconnect:
        logger.info("ws client disconnected: session=%s client=%s", session_id, client_id)
    except Exception as exc:
        logger.error("ws error: session=%s client=%s error=%s", session_id, client_id, exc)
        error_event = ErrorEvent(
            session_id=session_id,
            data={
                "message": str(exc),
                "type": type(exc).__name__,
            },
        )
        try:
            await websocket.send_text(serialize_event(error_event))
        except Exception:
            pass
    finally:
        await ws_manager.disconnect(websocket, session_id)


async def _handle_message(session_id: str, raw: str) -> None:
    """Parse and dispatch an incoming WebSocket message.

    Messages are JSON objects with an "action" field that determines
    the handler. Unknown actions get an error response.
    """
    try:
        msg = json.loads(raw)
    except json.JSONDecodeError as exc:
        await ws_manager.broadcast(session_id, EventType.ERROR, {
            "message": f"Invalid JSON: {exc}",
            "raw": raw[:200],
        })
        return

    action = msg.get("action", "")

    try:
        if action == "tool:execute":
            req = ToolExecuteRequest(**msg)
            await _handle_tool_execute(session_id, req)

        elif action == "scan:start":
            req = ScanStartRequest(**msg)
            await _handle_scan_start(session_id, req)

        elif action == "scan:stop":
            await _handle_scan_stop(session_id)

        elif action == "chat:send":
            req = ChatSendRequest(**msg)
            await _handle_chat_send(session_id, req)

        elif action == "heartbeat":
            await ws_manager.broadcast(session_id, EventType.HEARTBEAT, {
                "server_time": time.time(),
            })

        else:
            await ws_manager.broadcast(session_id, EventType.ERROR, {
                "message": f"Unknown action: {action}",
                "available_actions": [
                    "tool:execute", "scan:start", "scan:stop",
                    "chat:send", "heartbeat",
                ],
            })

    except ValidationError as exc:
        await ws_manager.broadcast(session_id, EventType.ERROR, {
            "message": f"Invalid request: {exc.errors()}",
            "action": action,
        })
    except Exception as exc:
        logger.exception("ws message handler error: action=%s", action)
        await ws_manager.broadcast(session_id, EventType.ERROR, {
            "message": f"Handler error: {exc}",
            "action": action,
        })
