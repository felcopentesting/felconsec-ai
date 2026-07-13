"""Agent interface — every agent implements this contract."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, AsyncIterator
from enum import Enum


class AgentStatus(Enum):
    IDLE = "idle"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class AgentContext:
    """Context passed to every agent containing shared data."""
    session_id: str
    target: str
    target_id: str = ""
    parent_session_id: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentEvent:
    """Event emitted by an agent during execution."""
    type: str  # plan:started, tool:executing, tool:stdout, step:complete, etc.
    agent: str
    timestamp: float
    data: dict[str, Any] = field(default_factory=dict)
    findings: list[Any] = field(default_factory=list)


@dataclass
class AgentResult:
    """Structured result every agent returns after run()."""
    success: bool
    status: AgentStatus
    session_id: str
    findings: list[Any] = field(default_factory=list)
    summary: str = ""
    duration: float = 0.0
    error: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


class IAgent(Protocol):
    """Contract every agent in the pipeline fulfills."""

    @property
    def name(self) -> str:
        ...

    @property
    def description(self) -> str:
        ...

    async def plan(self, context: AgentContext) -> list[dict[str, Any]]:
        """Analyze context and return execution plan steps."""
        ...

    async def run(
        self,
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> AgentResult:
        """Execute the agent's plan and return structured results."""
        ...

    async def validate(self, result: AgentResult) -> bool:
        """Validate agent results are sound before passing downstream."""
        ...

    async def report(self, result: AgentResult) -> dict[str, Any]:
        """Generate structured report data from agent results."""
        ...
