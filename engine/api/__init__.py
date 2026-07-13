"""engine.api — WebSocket streaming and real-time event system.

Public API:
    ws_manager       — ConnectionManager singleton for broadcast
    router           — FastAPI APIRouter mounting /ws/{session_id}
    serialize_event  — Convert any event model to JSON for WS transmission

    # Event models
    EventType, WSBaseEvent, ConnectionAckEvent, ScanEvent, FindingEvent,
    ToolOutputEvent, AgentStateEvent, LogEvent, ErrorEvent, ChatResponseEvent

    # Request models (client → server)
    ToolExecuteRequest, ScanStartRequest, ScanStopRequest, ChatSendRequest
"""
from __future__ import annotations

from .events import (
    AgentStateEvent,
    ChatResponseEvent,
    ChatSendRequest,
    ConnectionAckEvent,
    ErrorEvent,
    EventType,
    FindingEvent,
    LogEvent,
    ScanEvent,
    ScanStartRequest,
    ScanStopRequest,
    ToolExecuteRequest,
    ToolOutputEvent,
    WSBaseEvent,
    serialize_event,
)
from .ws_manager import ConnectionManager, ws_manager
from .ws_router import router

__all__ = [
    # Manager
    "ConnectionManager",
    "ws_manager",
    "router",
    # Serializer
    "serialize_event",
    # Event types
    "EventType",
    "WSBaseEvent",
    "ConnectionAckEvent",
    "ScanEvent",
    "FindingEvent",
    "ToolOutputEvent",
    "AgentStateEvent",
    "LogEvent",
    "ErrorEvent",
    "ChatResponseEvent",
    # Request models
    "ToolExecuteRequest",
    "ScanStartRequest",
    "ScanStopRequest",
    "ChatSendRequest",
]
