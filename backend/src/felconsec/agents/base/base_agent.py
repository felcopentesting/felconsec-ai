"""Base agent — all agents inherit from this."""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

from felconsec.core.di.container import Container
from felconsec.core.errors import AgentExecutionError
from felconsec.core.events.event_bus import (
    DomainEvent, AGENT_STARTED, AGENT_COMPLETED, AGENT_FAILED, AGENT_STEP, AGENT_FINDING,
    event_bus,
)
from felconsec.core.interfaces.agent import (
    IAgent, AgentContext, AgentResult, AgentStatus, AgentEvent,
)

logger = logging.getLogger(__name__)


class BaseAgent:
    """Base for all agents with lifecycle management.

    Subclasses override: name, description, plan(), run_tools(), validate(), report().
    """

    name: str = "base"
    description: str = "Base agent"
    version: str = "1.0.0"

    def __init__(self, container: Container | None = None) -> None:
        self.container = container
        self._cancelled = False

    async def plan(self, context: AgentContext) -> list[dict[str, Any]]:
        """Override with agent-specific planning logic."""
        return [{"step": "default", "tool": "none", "params": {}}]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        """Override with agent-specific tool execution logic."""
        return []

    async def validate(self, result: AgentResult) -> bool:
        """Override with agent-specific validation."""
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        """Override with agent-specific report generation."""
        return {
            "agent": self.name,
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }

    async def run(
        self,
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> AgentResult:
        """Execute agent lifecycle: plan -> run_tools -> validate -> report."""
        start = time.monotonic()

        await event_bus.publish(DomainEvent(
            type=AGENT_STARTED,
            source=self.name,
            data={"session_id": context.session_id, "target": context.target},
            session_id=context.session_id,
        ))

        try:
            # 1. Plan
            plan = await self.plan(context)

            await event_bus.publish(DomainEvent(
                type=AGENT_STEP,
                source=self.name,
                data={"step": "plan", "plan": plan},
                session_id=context.session_id,
            ))

            if self._cancelled:
                return AgentResult(
                    success=False, status=AgentStatus.CANCELLED,
                    session_id=context.session_id, duration=time.monotonic() - start,
                )

            # 2. Execute
            findings_data = await self.run_tools(plan, context, event_callback)

            if self._cancelled:
                return AgentResult(
                    success=False, status=AgentStatus.CANCELLED,
                    session_id=context.session_id, duration=time.monotonic() - start,
                )

            # Convert findings
            findings = []
            for fd in findings_data:
                if hasattr(fd, "findings"):
                    findings.extend(fd.findings)
                elif isinstance(fd, dict) and "findings" in fd:
                    findings.extend(fd["findings"])

            duration = time.monotonic() - start

            result = AgentResult(
                success=True,
                status=AgentStatus.COMPLETED if not self._cancelled else AgentStatus.CANCELLED,
                session_id=context.session_id,
                findings=findings,
                summary=f"{self.name} completed: {len(findings)} findings",
                duration=duration,
            )

            # 3. Validate
            if not await self.validate(result):
                result.success = False
                result.status = AgentStatus.FAILED
                result.error = f"{self.name} validation failed"

            # 4. Report
            report_data = await self.report(result)

            await event_bus.publish(DomainEvent(
                type=AGENT_COMPLETED,
                source=self.name,
                data={
                    "session_id": context.session_id,
                    "findings_count": len(findings),
                    "duration": duration,
                    "report": report_data,
                },
                session_id=context.session_id,
            ))

            return result

        except asyncio.CancelledError:
            return AgentResult(
                success=False, status=AgentStatus.CANCELLED,
                session_id=context.session_id, duration=time.monotonic() - start,
                error="Agent cancelled",
            )
        except Exception as e:
            duration = time.monotonic() - start
            logger.exception("Agent %s failed", self.name)
            await event_bus.publish(DomainEvent(
                type=AGENT_FAILED,
                source=self.name,
                data={"error": str(e), "duration": duration},
                session_id=context.session_id,
            ))
            return AgentResult(
                success=False, status=AgentStatus.FAILED,
                session_id=context.session_id,
                duration=duration,
                error=str(e),
            )

    def cancel(self) -> None:
        self._cancelled = True

    @property
    def is_cancelled(self) -> bool:
        return self._cancelled

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "version": self.version,
        }
