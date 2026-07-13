"""
Pipeline Engine — DAG-based agent orchestration for FelconSec AI.

Coordinates up to 12 agents in a directed acyclic graph (DAG) workflow,
handling session lifecycle, parallel execution, cancellation, and state
persistence.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Coroutine

from felconsec.agents import (
    PlannerAgent,
    ReconAgent,
    AttackSurfaceAgent,
    FingerprintAgent,
    AuthAgent,
    AuthorizationAgent,
    BrowserAgent,
    APIAgent,
    BusinessLogicAgent,
    ValidationAgent,
    ReportAgent,
)
from felconsec.agents.base.base_agent import BaseAgent
from felconsec.core.errors import PipelineError
from felconsec.core.events.event_bus import (
    AGENT_COMPLETED,
    AGENT_FAILED,
    AGENT_STARTED,
    AGENT_STEP,
    DomainEvent,
    SCAN_CANCELLED,
    SCAN_COMPLETED,
    SCAN_FAILED,
    SCAN_STARTED,
    event_bus,
)
from felconsec.core.interfaces.agent import AgentContext, AgentResult, AgentStatus

logger = logging.getLogger(__name__)

# ── Workflow Definitions ─────────────────────────────────────────────────────

# Full DAG: Target -> Planner -> Recon -> AttackSurface -> Fingerprint ->
#           Auth + Authorization (parallel) -> Browser + API (parallel) ->
#           BusinessLogic -> Validation -> Report
#
# Each workflow is a dict:
#   "agents": ordered list of agent names (topologically sorted)
#   "parallel_groups": list of lists, each inner list runs concurrently
#   "description": human-readable purpose

WORKFLOWS: dict[str, dict[str, Any]] = {
    "full-audit": {
        "description": (
            "Complete 12-agent security audit: planner, recon, attack-surface, "
            "fingerprint, auth, authorization, browser, api, business-logic, "
            "validation, report"
        ),
        "agents": [
            "planner",
            "recon",
            "attack_surface",
            "fingerprint",
            "auth",
            "authorization",
            "browser",
            "api",
            "business_logic",
            "validation",
            "report",
        ],
        "parallel_groups": [
            ["auth", "authorization"],
            ["browser", "api"],
        ],
    },
    "web-quick": {
        "description": (
            "Rapid 6-agent web assessment: planner, recon, attack-surface, "
            "fingerprint, validation, report"
        ),
        "agents": [
            "planner",
            "recon",
            "attack_surface",
            "fingerprint",
            "validation",
            "report",
        ],
        "parallel_groups": [],
    },
    "api-audit": {
        "description": (
            "5-agent API-focused audit: planner, recon, api, "
            "validation, report"
        ),
        "agents": [
            "planner",
            "recon",
            "api",
            "validation",
            "report",
        ],
        "parallel_groups": [],
    },
    "deep-dive": {
        "description": (
            "Full 12-agent audit + exploit validation: planner, recon, "
            "attack-surface, fingerprint, auth, authorization, browser, api, "
            "business-logic, validation, report"
        ),
        "agents": [
            "planner",
            "recon",
            "attack_surface",
            "fingerprint",
            "auth",
            "authorization",
            "browser",
            "api",
            "business_logic",
            "validation",
            "report",
        ],
        "parallel_groups": [
            ["auth", "authorization"],
            ["browser", "api"],
        ],
    },
}

# Agent class registry — name -> class
AGENT_REGISTRY: dict[str, type[BaseAgent]] = {
    "planner": PlannerAgent,
    "recon": ReconAgent,
    "attack_surface": AttackSurfaceAgent,
    "fingerprint": FingerprintAgent,
    "auth": AuthAgent,
    "authorization": AuthorizationAgent,
    "browser": BrowserAgent,
    "api": APIAgent,
    "business_logic": BusinessLogicAgent,
    "validation": ValidationAgent,
    "report": ReportAgent,
}

# Dependency map: agent -> list of agents it depends on
AGENT_DEPENDENCIES: dict[str, list[str]] = {
    "planner": [],
    "recon": ["planner"],
    "attack_surface": ["recon"],
    "fingerprint": ["recon", "attack_surface"],
    "auth": ["fingerprint"],
    "authorization": ["fingerprint"],
    "browser": ["fingerprint", "auth"],
    "api": ["fingerprint", "authorization"],
    "business_logic": ["browser", "api"],
    "validation": ["business_logic"],
    "report": ["validation"],
}


# ── Session State ────────────────────────────────────────────────────────────

@dataclass
class PipelineSession:
    """Runtime state for a single pipeline execution."""

    session_id: str
    workflow_type: str
    target: str
    target_id: str = ""
    status: str = "pending"  # pending | running | completed | failed | cancelled
    started_at: float = 0.0
    completed_at: float = 0.0
    agents: dict[str, AgentResult] = field(default_factory=dict)
    current_agent: str = ""
    error: str = ""
    cancelled: bool = False
    context: AgentContext | None = None


# ── Pipeline Engine ──────────────────────────────────────────────────────────

class PipelineEngine:
    """
    Orchestrates agent execution in a DAG workflow.

    Usage:
        engine = PipelineEngine()
        session_id = await engine.execute("https://target.com", "full-audit")
        status = engine.get_status(session_id)
        engine.cancel(session_id)
    """

    def __init__(self) -> None:
        self._sessions: dict[str, PipelineSession] = {}
        self._lock = asyncio.Lock()
        self._tasks: dict[str, asyncio.Task] = {}

    # ── Public API ───────────────────────────────────────────────────────

    async def execute(
        self,
        target: str,
        workflow_type: str = "full-audit",
        session_id: str | None = None,
        target_id: str = "",
        event_callback: Callable[[DomainEvent], Coroutine[Any, Any, None]] | None = None,
    ) -> str:
        """
        Start a pipeline execution.

        Args:
            target: Target URL, domain, or IP.
            workflow_type: One of "full-audit", "web-quick", "api-audit", "deep-dive".
            session_id: Optional explicit session ID (auto-generated if omitted).
            target_id: Optional database target ID for persistence.
            event_callback: Optional async callback invoked for every DomainEvent.

        Returns:
            session_id for status polling and cancellation.

        Raises:
            PipelineError: If workflow_type is unknown or target is empty.
        """
        if not target:
            raise PipelineError("Target cannot be empty")
        if workflow_type not in WORKFLOWS:
            raise PipelineError(
                f"Unknown workflow type '{workflow_type}'. "
                f"Available: {list(WORKFLOWS.keys())}"
            )

        if not session_id:
            from uuid import uuid4
            session_id = f"scan_{uuid4().hex[:12]}"

        context = AgentContext(
            session_id=session_id,
            target=target,
            target_id=target_id,
            metadata={"workflow_type": workflow_type},
        )

        session = PipelineSession(
            session_id=session_id,
            workflow_type=workflow_type,
            target=target,
            target_id=target_id,
            context=context,
        )

        async with self._lock:
            self._sessions[session_id] = session

        # Launch the pipeline task in the background
        task = asyncio.create_task(
            self._run_pipeline(session, event_callback),
            name=f"pipeline-{session_id}",
        )
        self._tasks[session_id] = task
        task.add_done_callback(lambda _: self._tasks.pop(session_id, None))

        return session_id

    def cancel(self, session_id: str) -> bool:
        """
        Cancel a running pipeline.

        Returns True if a running session was found and marked for cancellation,
        False if the session does not exist or is already finished.
        """
        session = self._sessions.get(session_id)
        if not session:
            return False
        if session.status not in ("pending", "running"):
            return False

        session.cancelled = True
        session.status = "cancelled"

        # Cancel the asyncio task
        task = self._tasks.get(session_id)
        if task and not task.done():
            task.cancel()

        return True

    def get_status(self, session_id: str) -> dict[str, Any]:
        """
        Return structured status for a pipeline session.

        Returns empty dict if session_id is unknown.
        """
        session = self._sessions.get(session_id)
        if not session:
            return {}

        return {
            "session_id": session.session_id,
            "workflow_type": session.workflow_type,
            "target": session.target,
            "status": session.status,
            "current_agent": session.current_agent,
            "agents": {
                name: {
                    "success": result.success,
                    "status": result.status.value,
                    "findings_count": len(result.findings),
                    "duration": round(result.duration, 2),
                    "summary": result.summary,
                    "error": result.error,
                }
                for name, result in session.agents.items()
            },
            "progress": self._compute_progress(session),
            "started_at": session.started_at,
            "completed_at": session.completed_at,
            "duration": round(session.completed_at - session.started_at, 2)
            if session.completed_at
            else 0.0,
            "error": session.error,
        }

    def list_sessions(self) -> list[dict[str, Any]]:
        """Return lightweight status for all sessions."""
        return [
            {
                "session_id": s.session_id,
                "target": s.target,
                "workflow_type": s.workflow_type,
                "status": s.status,
                "agent_count": len(s.agents),
            }
            for s in self._sessions.values()
        ]

    # ── Internal Pipeline Execution ──────────────────────────────────────

    async def _run_pipeline(
        self,
        session: PipelineSession,
        event_callback: Callable[[DomainEvent], Coroutine[Any, Any, None]] | None,
    ) -> None:
        """Execute the full pipeline DAG."""
        session.status = "running"
        session.started_at = time.monotonic()

        workflow = WORKFLOWS[session.workflow_type]
        agent_names = list(workflow["agents"])  # ordered list
        parallel_groups = workflow.get("parallel_groups", [])

        # Build flat-parallel execution plan
        execution_plan = self._build_execution_plan(agent_names, parallel_groups)

        await self._publish_event(
            DomainEvent(
                type=SCAN_STARTED,
                source="pipeline",
                data={
                    "session_id": session.session_id,
                    "target": session.target,
                    "workflow_type": session.workflow_type,
                    "execution_plan": execution_plan,
                },
                session_id=session.session_id,
            ),
            event_callback,
        )

        try:
            # Shared context — agents write findings, next agents read them
            pipeline_context: dict[str, Any] = {
                "target": session.target,
                "session_id": session.session_id,
                "target_id": session.target_id,
                "workflow_type": session.workflow_type,
                "all_findings": [],
                "agent_results": {},
                "agent_data": {},
            }

            for step_idx, step in enumerate(execution_plan):
                if session.cancelled:
                    break

                # step is either a single agent name or a list of parallel agents
                if isinstance(step, str):
                    await self._run_single_agent(
                        session, step, pipeline_context, event_callback
                    )
                elif isinstance(step, list):
                    await self._run_parallel_agents(
                        session, step, pipeline_context, event_callback
                    )

            # Determine final status
            if session.cancelled:
                session.status = "cancelled"
                await self._publish_event(
                    DomainEvent(
                        type=SCAN_CANCELLED,
                        source="pipeline",
                        data={"session_id": session.session_id},
                        session_id=session.session_id,
                    ),
                    event_callback,
                )
            else:
                # Check if any agent failed
                failed_agents = [
                    name
                    for name, result in session.agents.items()
                    if not result.success and result.status != AgentStatus.CANCELLED
                ]
                if failed_agents:
                    session.status = "failed"
                    session.error = f"Agents failed: {', '.join(failed_agents)}"
                    await self._publish_event(
                        DomainEvent(
                            type=SCAN_FAILED,
                            source="pipeline",
                            data={
                                "session_id": session.session_id,
                                "failed_agents": failed_agents,
                                "error": session.error,
                            },
                            session_id=session.session_id,
                        ),
                        event_callback,
                    )
                else:
                    session.status = "completed"
                    await self._publish_event(
                        DomainEvent(
                            type=SCAN_COMPLETED,
                            source="pipeline",
                            data={
                                "session_id": session.session_id,
                                "agent_count": len(session.agents),
                                "total_findings": len(
                                    pipeline_context.get("all_findings", [])
                                ),
                            },
                            session_id=session.session_id,
                        ),
                        event_callback,
                    )

        except asyncio.CancelledError:
            session.status = "cancelled"
            session.cancelled = True
            await self._publish_event(
                DomainEvent(
                    type=SCAN_CANCELLED,
                    source="pipeline",
                    data={"session_id": session.session_id},
                    session_id=session.session_id,
                ),
                event_callback,
            )
        except Exception as e:
            session.status = "failed"
            session.error = str(e)
            logger.exception("Pipeline %s failed", session.session_id)
            await self._publish_event(
                DomainEvent(
                    type=SCAN_FAILED,
                    source="pipeline",
                    data={"session_id": session.session_id, "error": str(e)},
                    session_id=session.session_id,
                ),
                event_callback,
            )

        session.completed_at = time.monotonic()

    async def _run_single_agent(
        self,
        session: PipelineSession,
        agent_name: str,
        pipeline_context: dict[str, Any],
        event_callback: Callable[[DomainEvent], Coroutine[Any, Any, None]] | None,
    ) -> None:
        """Run a single agent and collect results."""
        agent_cls = AGENT_REGISTRY.get(agent_name)
        if not agent_cls:
            logger.warning("Unknown agent '%s' — skipping", agent_name)
            return

        agent = agent_cls()
        session.current_agent = agent_name

        # Build context with accumulated findings
        context = AgentContext(
            session_id=session.session_id,
            target=session.target,
            target_id=session.target_id,
            metadata={
                "workflow_type": session.workflow_type,
                "all_findings": pipeline_context.get("all_findings", []),
                "agent_results": pipeline_context.get("agent_results", {}),
                "agent_data": pipeline_context.get("agent_data", {}),
                "target_data": pipeline_context.get("target_data"),
            },
        )

        result = await agent.run(context, event_callback)

        # Store results
        session.agents[agent_name] = result
        pipeline_context["agent_results"][agent_name] = {
            "success": result.success,
            "status": result.status.value,
            "findings": result.findings,
            "summary": result.summary,
            "error": result.error,
        }
        # Collect all findings
        for finding in result.findings:
            pipeline_context["all_findings"].append(finding)
        # Store raw agent data for downstream consumption
        pipeline_context["agent_data"][agent_name] = {
            "findings": result.findings,
            "metadata": result.metadata,
        }

    async def _run_parallel_agents(
        self,
        session: PipelineSession,
        agent_names: list[str],
        pipeline_context: dict[str, Any],
        event_callback: Callable[[DomainEvent], Coroutine[Any, Any, None]] | None,
    ) -> None:
        """Run multiple independent agents concurrently."""
        coros = [
            self._run_single_agent(session, name, pipeline_context, event_callback)
            for name in agent_names
        ]
        await asyncio.gather(*coros, return_exceptions=True)

    @staticmethod
    def _build_execution_plan(
        agent_names: list[str],
        parallel_groups: list[list[str]],
    ) -> list[str | list[str]]:
        """
        Convert ordered agent list + parallel groups into an execution plan.

        Example:
            agents = [a,b,c,d,e,f]
            parallel_groups = [[b,c], [d,e]]
            Result: [a, [b,c], [d,e], f]
        """
        # Build a set of agents that are in parallel groups (flattened)
        parallel_flat: set[str] = set()
        for group in parallel_groups:
            for name in group:
                parallel_flat.add(name)

        # Track which agents are consumed
        consumed: set[str] = set()
        plan: list[str | list[str]] = []

        # Walk through agent_names — if an agent is in a parallel group,
        # emit the whole group once (first encounter) and mark all as consumed
        for name in agent_names:
            if name in consumed:
                continue
            # Check if this agent belongs to a parallel group
            group: list[str] | None = None
            for pg in parallel_groups:
                if name in pg:
                    group = pg
                    break
            if group is not None:
                # Only emit if none of the group members are consumed yet
                if not any(m in consumed for m in group):
                    plan.append(group)
                    for m in group:
                        consumed.add(m)
            else:
                plan.append(name)
                consumed.add(name)

        return plan

    @staticmethod
    def _compute_progress(session: PipelineSession) -> dict[str, Any]:
        """Return progress metrics for a session."""
        workflow = WORKFLOWS.get(session.workflow_type, {})
        total_agents = len(workflow.get("agents", []))
        completed = sum(
            1 for r in session.agents.values() if r.status in
            (AgentStatus.COMPLETED, AgentStatus.FAILED, AgentStatus.CANCELLED)
        )
        running = sum(
            1 for r in session.agents.values() if r.status == AgentStatus.RUNNING
        )

        return {
            "total": total_agents,
            "completed": completed,
            "running": running,
            "pending": total_agents - completed - running,
            "percent": round((completed / total_agents * 100) if total_agents else 0, 1),
        }

    async def _publish_event(
        self,
        event: DomainEvent,
        event_callback: Callable[[DomainEvent], Coroutine[Any, Any, None]] | None,
    ) -> None:
        """Publish event to bus and optional callback."""
        await event_bus.publish(event)
        if event_callback:
            try:
                await event_callback(event)
            except Exception:
                logger.exception("Event callback failed for %s", event.type)


# ── Convenience ──────────────────────────────────────────────────────────────

pipeline_engine = PipelineEngine()

__all__ = [
    "PipelineEngine",
    "PipelineSession",
    "pipeline_engine",
    "WORKFLOWS",
    "AGENT_REGISTRY",
    "AGENT_DEPENDENCIES",
]
