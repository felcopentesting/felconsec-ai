"""PenKimi multi-agent orchestrator.

Provides DAG-based workflow execution with parallel agent dispatch,
per-agent model selection, chain-of-thought coordination, and real-time
event streaming over WebSocket.

Public API
----------
    WorkflowEngine   — Async generator-based orchestrator that runs
                       predefined pentest workflows as DAGs of agents.
                       Yields structured events for real-time streaming.

    OrchestratorAgent — High-level facade combining WorkflowEngine and
                        CoordinatorAgent. One-shot entrypoint for running
                        a workflow from end to end, or inspecting state.

    CoordinatorAgent — Chain-of-thought reasoning agent that sits between
                       workflow steps. Analyzes findings, suggests next
                       steps, generates final reports, and rates threats
                       using CVSS 4.0.

    AgentType        — Enumeration of all recognised agent types.
    AgentConfig      — Per-agent runtime configuration (model, provider, params).
    OrchestratorState — Serializable snapshot of execution state.
    WorkflowDefinition — DAG specification with step definitions.
    StepDefinition   — A single step in a workflow (agent_type + dependencies).
    CancelToken      — Lightweight cancellation mechanism.
    BUILTIN_WORKFLOWS — Predefined workflow definitions.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, AsyncGenerator

from .agent_config import (
    AgentConfig,
    AgentType,
    BUILTIN_WORKFLOWS,
    OrchestratorState,
    StepDefinition,
    WorkflowDefinition,
)
from .coordinator import CoordinatorAgent
from .workflow import (
    CancelToken,
    WorkflowEngine,
)

__all__ = [
    # Core classes
    "WorkflowEngine",
    "OrchestratorAgent",
    "CoordinatorAgent",
    # Configuration
    "AgentConfig",
    "AgentType",
    "OrchestratorState",
    "WorkflowDefinition",
    "StepDefinition",
    "CancelToken",
    # Constants
    "BUILTIN_WORKFLOWS",
]

logger = logging.getLogger(__name__)


class OrchestratorAgent:
    """High-level facade for running multi-agent pentest workflows.

    Wraps ``WorkflowEngine`` and ``CoordinatorAgent`` into a single
    entrypoint. Designed for callers who want to run a workflow from
    start to finish without managing the async generator directly.

    For lower-level control (e.g. streaming events to a WebSocket),
    use ``WorkflowEngine.execute_workflow()`` directly.

    Usage::

        orchestrator = OrchestratorAgent()
        result = await orchestrator.run_workflow(
            workflow_type="web-quick",
            target="https://example.com",
        )
        print(result["state"].status)   # "completed" | "error"
        print(result["findings"])        # all findings by agent
    """

    def __init__(
        self,
        coordinator: CoordinatorAgent | None = None,
        engine: WorkflowEngine | None = None,
    ) -> None:
        self.engine = engine or WorkflowEngine()
        self.coordinator = coordinator or CoordinatorAgent()

    # ── Workflow execution ─────────────────────────────────────────

    async def run_workflow(
        self,
        workflow_type: str,
        target: str,
        session_id: str | None = None,
        agent_configs: dict[str, AgentConfig] | None = None,
    ) -> dict[str, Any]:
        """Run a complete workflow from start to finish.

        Collects all events and returns the final state and findings.

        Args:
            workflow_type: One of ``"full-audit"``, ``"web-quick"``,
                           ``"api-audit"``, ``"deep-dive"`` or a custom
                           registered workflow.
            target: The target domain / URL / IP.
            session_id: Optional identifier. Generated if omitted.
            agent_configs: Override default agent configurations.

        Returns:
            Dict with keys:
                - ``session_id`` — the session identifier
                - ``state`` — the final ``OrchestratorState``
                - ``findings`` — dict of agent_type -> [finding, ...]
                - ``events`` — list of all events that were yielded
                - ``report`` — ``FinalReport`` if the workflow completed
        """
        cancel_token = CancelToken()
        events: list[dict[str, Any]] = []

        async for event in self.engine.execute_workflow(
            workflow_type=workflow_type,
            target=target,
            session_id=session_id,
            agent_configs=agent_configs,
            cancel_token=cancel_token,
        ):
            events.append(event)

            if event["type"] == "workflow:error":
                logger.error(
                    "workflow %s failed: %s",
                    workflow_type, event.get("error", "unknown"),
                )
                break

        # Resolve session_id from events or the engine
        sid = session_id or events[0].get("metadata", {}).get("session_id", "")

        state = self.engine.get_state(sid)
        if state is None:
            state = self.engine.load_checkpoint(sid)

        findings = state.findings if state else {}

        # Generate report if completed
        report = None
        if state and state.status == "completed":
            session_data = {
                "target": target,
                "session_id": sid,
                "workflow_type": workflow_type,
                "duration": state.updated_at - state.started_at,
            }
            try:
                report = await self.coordinator.generate_final_report(
                    findings=findings,
                    session_data=session_data,
                )
            except Exception as e:
                logger.warning("report generation failed: %s", e)

        return {
            "session_id": sid,
            "state": state,
            "findings": findings,
            "events": events,
            "report": report,
        }

    async def stream_workflow(
        self,
        workflow_type: str,
        target: str,
        session_id: str | None = None,
        agent_configs: dict[str, AgentConfig] | None = None,
    ) -> AsyncGenerator[dict[str, Any], None]:
        """Stream workflow events as an async generator.

        Thin wrapper around ``WorkflowEngine.execute_workflow()``.
        Each yielded event is JSON-serialisable for WebSocket relay::

            orchestrator = OrchestratorAgent()
            async for event in orchestrator.stream_workflow(
                workflow_type="full-audit",
                target="https://example.com",
            ):
                await websocket.send_json(event)
        """
        cancel_token = CancelToken()
        async for event in self.engine.execute_workflow(
            workflow_type=workflow_type,
            target=target,
            session_id=session_id,
            agent_configs=agent_configs,
            cancel_token=cancel_token,
        ):
            yield event

    # ── Analysis helpers ───────────────────────────────────────────

    async def analyze_step(
        self,
        agent_type: str,
        findings: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Run coordinator analysis on a single step's findings."""
        result = await self.coordinator.analyze_findings(
            all_findings={agent_type: findings},
            step=agent_type,
        )
        return {
            "summary": result.summary,
            "risk_level": result.risk_level,
            "key_findings": result.key_findings,
            "suggestions": [
                {
                    "agent_type": s.agent_type.value,
                    "confidence": s.confidence,
                    "reasoning": s.reasoning,
                }
                for s in result.suggested_next_steps
            ],
        }

    async def rate_threat(self, cvss_vector: str) -> dict[str, Any]:
        """Rate a threat using CVSS 4.0."""
        return await self.coordinator.rate_threat(cvss_vector)

    async def generate_report(
        self,
        findings: dict[str, list[dict[str, Any]]],
        session_data: dict[str, Any],
    ) -> Any:
        """Generate a structured final report from all findings."""
        return await self.coordinator.generate_final_report(
            findings=findings,
            session_data=session_data,
        )

    # ── Lifecycle helpers ──────────────────────────────────────────

    def cancel_workflow(self, session_id: str) -> None:
        """Cancel a running workflow by session ID.

        Note: This requires the caller to pass the ``CancelToken`` to
        ``execute_workflow()``. The ``OrchestratorAgent`` does not store
        tokens automatically — override ``_get_cancel_token`` in a
        subclass or manage tokens externally for full cancellation support.
        """
        state = self.engine.get_state(session_id)
        if state:
            state.status = "cancelled"
        logger.info("cancellation requested for session %s", session_id)

    def get_state(self, session_id: str) -> OrchestratorState | None:
        """Retrieve the current state for a session."""
        return self.engine.get_state(session_id) or self.engine.load_checkpoint(
            session_id
        )

    def list_workflows(self) -> dict[str, str]:
        """List available workflow types with descriptions."""
        return self.engine.list_workflows()
