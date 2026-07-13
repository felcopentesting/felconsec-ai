"""Domain event system — all inter-module communication uses events."""
from __future__ import annotations

import asyncio
import logging
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4

logger = logging.getLogger(__name__)

EventHandler = Callable[["DomainEvent"], Coroutine[Any, Any, None]]


class DomainEvent:
    """Base domain event with routing metadata."""
    def __init__(
        self,
        type: str,
        source: str = "",
        data: dict[str, Any] | None = None,
        session_id: str = "",
        target_id: str = "",
    ):
        self.id = uuid4().hex
        self.type = type
        self.source = source
        self.timestamp = datetime.now(timezone.utc).isoformat()
        self.data = data or {}
        self.session_id = session_id
        self.target_id = target_id


# ── Predefined Event Types ────────────────────────────────────────────────

# Pipeline lifecycle
SCAN_STARTED = "scan:started"
SCAN_COMPLETED = "scan:completed"
SCAN_FAILED = "scan:failed"
SCAN_CANCELLED = "scan:cancelled"

# Agent lifecycle
AGENT_STARTED = "agent:started"
AGENT_COMPLETED = "agent:completed"
AGENT_FAILED = "agent:failed"
AGENT_STEP = "agent:step"
AGENT_FINDING = "agent:finding"

# Tool lifecycle
TOOL_STARTED = "tool:started"
TOOL_COMPLETED = "tool:completed"
TOOL_FAILED = "tool:failed"
TOOL_OUTPUT = "tool:output"

# System
SYSTEM_STARTUP = "system:startup"
SYSTEM_SHUTDOWN = "system:shutdown"
SYSTEM_ERROR = "system:error"
SYSTEM_CONFIG_CHANGED = "system:config:changed"

# Memory
MEMORY_SAVED = "memory:saved"
MEMORY_SEARCHED = "memory:searched"

# Plugin
PLUGIN_LOADED = "plugin:loaded"
PLUGIN_UNLOADED = "plugin:unloaded"
PLUGIN_ERROR = "plugin:error"


class EventBus:
    """Async in-process event bus. Swappable with RabbitMQ implementation."""

    def __init__(self) -> None:
        self._handlers: dict[str, list[EventHandler]] = {}
        self._wildcard_handlers: list[EventHandler] = []
        self._lock = asyncio.Lock()

    def register(self, event_type: str, handler: EventHandler) -> None:
        """Register a handler for a specific event type."""
        if event_type not in self._handlers:
            self._handlers[event_type] = []
        self._handlers[event_type].append(handler)

    def register_all(self, handler: EventHandler) -> None:
        """Register a handler for all event types."""
        self._wildcard_handlers.append(handler)

    def unregister(self, event_type: str, handler: EventHandler) -> None:
        if event_type in self._handlers:
            self._handlers[event_type] = [
                h for h in self._handlers[event_type] if h is not handler
            ]

    async def publish(self, event: DomainEvent) -> None:
        """Publish event to all matching handlers."""
        handlers = list(self._wildcard_handlers)

        if event.type in self._handlers:
            handlers.extend(self._handlers[event.type])

        # Also match wildcard patterns (e.g., "agent:*")
        base = event.type.split(":")[0] + ":*"
        if base in self._handlers:
            handlers.extend(self._handlers[base])

        if not handlers:
            logger.debug("No handlers for event: %s", event.type)
            return

        for handler in handlers:
            try:
                await handler(event)
            except Exception:
                logger.exception("Handler failed for event %s", event.type)

    async def publish_batch(self, events: list[DomainEvent]) -> None:
        for event in events:
            await self.publish(event)

    def clear(self) -> None:
        self._handlers.clear()
        self._wildcard_handlers.clear()


# Singleton
event_bus = EventBus()
