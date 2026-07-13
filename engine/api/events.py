"""WebSocket event types — typed Pydantic models for real-time streaming."""
from __future__ import annotations

import time
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class EventType(str, Enum):
    """All recognized WebSocket event types."""

    CONNECTION_ACK = "connection:ack"
    SCAN_START = "scan:start"
    SCAN_STOP = "scan:stop"
    SCAN_EVENT = "scan:event"
    FINDING = "finding"
    TOOL_OUTPUT = "tool:output"
    AGENT_STATE = "agent:state"
    LOG = "log"
    ERROR = "error"
    TOOL_EXECUTE = "tool:execute"
    CHAT_SEND = "chat:send"
    CHAT_RESPONSE = "chat:response"
    HEARTBEAT = "heartbeat"


class WSBaseEvent(BaseModel):
    """Common fields shared by every WebSocket event."""

    event_type: str
    timestamp: float = Field(default_factory=time.time)
    session_id: str
    data: dict[str, Any] = Field(default_factory=dict)


# ── Server → Client events ──────────────────────────────────────────


class ConnectionAckEvent(WSBaseEvent):
    """Sent immediately after a client connects — confirms session state."""

    event_type: str = Field(default=EventType.CONNECTION_ACK, frozen=True)


class ScanEvent(WSBaseEvent):
    """Emitted when a scan phase starts, progresses, or completes."""

    event_type: str = Field(default=EventType.SCAN_EVENT, frozen=True)


class FindingEvent(WSBaseEvent):
    """A new vulnerability finding has been discovered."""

    event_type: str = Field(default=EventType.FINDING, frozen=True)


class ToolOutputEvent(WSBaseEvent):
    """Raw output from a pentest tool (nmap, nikto, ffuf, etc.)."""

    event_type: str = Field(default=EventType.TOOL_OUTPUT, frozen=True)


class AgentStateEvent(WSBaseEvent):
    """Agent graph state change — agent started, completed, failed."""

    event_type: str = Field(default=EventType.AGENT_STATE, frozen=True)


class LogEvent(WSBaseEvent):
    """General log message (info, debug, warning)."""

    event_type: str = Field(default=EventType.LOG, frozen=True)


class ErrorEvent(WSBaseEvent):
    """Error notification — tool failure, scan crash, etc."""

    event_type: str = Field(default=EventType.ERROR, frozen=True)


class ChatResponseEvent(WSBaseEvent):
    """LLM chat response streamed back to the client."""

    event_type: str = Field(default=EventType.CHAT_RESPONSE, frozen=True)


# ── Client → Server events (parsed from raw messages) ───────────────


class ToolExecuteRequest(BaseModel):
    """Client requests tool execution."""

    action: str = "tool:execute"
    tool: str = ""
    args: list[str] = Field(default_factory=list)
    target: str = ""


class ScanStartRequest(BaseModel):
    """Client requests scan start."""

    action: str = "scan:start"
    target: str = ""
    workflow: str = "autorecon"
    enable_exploitation: bool = False


class ScanStopRequest(BaseModel):
    """Client requests scan stop."""

    action: str = "scan:stop"


class ChatSendRequest(BaseModel):
    """Client sends a chat message to the LLM."""

    action: str = "chat:send"
    message: str = ""
    system_prompt: str = ""
    temperature: float = 0.3


# ── Serializer ──────────────────────────────────────────────────────


def serialize_event(event: WSBaseEvent) -> str:
    """Convert any event model to a JSON string for WebSocket transmission.

    Usage:
        event = FindingEvent(session_id="abc", data={"severity": "critical", "title": "RCE"})
        ws.send_text(serialize_event(event))
    """
    return event.model_dump_json()
