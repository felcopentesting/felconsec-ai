"""Pipeline engine — workflow orchestration with DAG execution."""
from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from felconsec.core.events.event_bus import EventBus, DomainEvent
from felconsec.core.interfaces.agent import AgentResult
from felconsec.core.interfaces.tool import Finding

logger = logging.getLogger(__name__)


class PipelineStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


@dataclass
class PipelineStep:
    """A single step in the pipeline workflow."""
    agent_type: str
    params: dict[str, Any] = field(default_factory=dict)
    depends_on: list[str] = field(default_factory=list)
    timeout: int = 600
    retries: int = 0
    status: PipelineStatus = PipelineStatus.PENDING
    result: AgentResult | None = None
    error: str | None = None
    started_at: float = 0.0
    completed_at: float = 0.0


@dataclass
class PipelineRun:
    """A full pipeline execution run."""
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    target: str = ""
    workflow: str = "full-audit"
    status: PipelineStatus = PipelineStatus.PENDING
    steps: list[PipelineStep] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: float = field(default_factory=time.time)
    started_at: float = 0.0
    completed_at: float = 0.0
    model: str = "big-pickle"
    progress: float = 0.0


# ── Built-in Workflows ─────────────────────────────────────────────────────

WORKFLOWS: dict[str, list[dict[str, Any]]] = {
    "full-audit": [
        {"agent": "planner", "depends_on": []},
        {"agent": "recon", "depends_on": ["planner"]},
        {"agent": "attack_surface", "depends_on": ["recon"]},
        {"agent": "fingerprint", "depends_on": ["attack_surface"]},
        {"agent": "auth", "depends_on": ["fingerprint"]},
        {"agent": "authorization", "depends_on": ["auth"]},
        {"agent": "browser", "depends_on": ["authorization"]},
        {"agent": "api_agent", "depends_on": ["browser"]},
        {"agent": "business_logic", "depends_on": ["api_agent"]},
        {"agent": "validation", "depends_on": ["business_logic"]},
        {"agent": "report", "depends_on": ["validation"]},
    ],
    "web-quick": [
        {"agent": "planner", "depends_on": []},
        {"agent": "recon", "depends_on": ["planner"]},
        {"agent": "attack_surface", "depends_on": ["recon"]},
        {"agent": "fingerprint", "depends_on": ["attack_surface"]},
        {"agent": "foundry", "depends_on": ["fingerprint"]},
        {"agent": "report", "depends_on": ["foundry"]},
    ],
    "api-audit": [
        {"agent": "planner", "depends_on": []},
        {"agent": "recon", "depends_on": ["planner"]},
        {"agent": "fingerprint", "depends_on": ["recon"]},
        {"agent": "auth", "depends_on": ["fingerprint"]},
        {"agent": "authorization", "depends_on": ["auth"]},
        {"agent": "api_agent", "depends_on": ["authorization"]},
        {"agent": "business_logic", "depends_on": ["api_agent"]},
        {"agent": "report", "depends_on": ["business_logic"]},
    ],
    "deep-dive": [
        {"agent": "planner", "depends_on": []},
        {"agent": "recon", "depends_on": ["planner"]},
        {"agent": "attack_surface", "depends_on": ["recon"]},
        {"agent": "fingerprint", "depends_on": ["attack_surface"]},
        {"agent": "auth", "depends_on": ["fingerprint"]},
        {"agent": "authorization", "depends_on": ["auth"]},
        {"agent": "api_agent", "depends_on": ["authorization"]},
        {"agent": "business_logic", "depends_on": ["api_agent"]},
        {"agent": "validation", "depends_on": ["business_logic"]},
        {"agent": "report", "depends_on": ["validation"]},
    ],
    "sc-only": [
        {"agent": "planner", "depends_on": []},
        {"agent": "fingerprint", "depends_on": ["planner"]},
        {"agent": "slither", "depends_on": ["fingerprint"]},
        {"agent": "foundry", "depends_on": ["fingerprint"]},
        {"agent": "report", "depends_on": ["slither", "foundry"]},
    ],
}


class PipelineEngine:
    """Executes pipelines as DAGs, running steps with dependency resolution."""

    def __init__(
        self,
        agent_registry: dict[str, Any],
        event_bus: EventBus | None = None,
        llm_func: Callable | None = None,
    ) -> None:
        self._agent_registry = agent_registry
        self._event_bus = event_bus
        self._llm_func = llm_func
        self._runs: dict[str, PipelineRun] = {}
        self._active_runs: dict[str, asyncio.Task] = {}

    def get_workflows(self) -> dict[str, list[dict[str, Any]]]:
        """Return available workflow definitions."""
        return {
            name: [{"agent": s["agent"], "depends_on": s["depends_on"]} for s in steps]
            for name, steps in WORKFLOWS.items()
        }

    async def start_run(
        self,
        target: str,
        workflow: str = "full-audit",
        model: str = "big-pickle",
        params: dict[str, Any] | None = None,
    ) -> PipelineRun:
        """Create and start a new pipeline run."""
        if workflow not in WORKFLOWS:
            raise ValueError(f"Unknown workflow: {workflow}. Available: {list(WORKFLOWS.keys())}")

        wf_steps = WORKFLOWS[workflow]
        run = PipelineRun(
            target=target,
            workflow=workflow,
            model=model,
            steps=[
                PipelineStep(
                    agent_type=s["agent"],
                    depends_on=s.get("depends_on", []),
                    params=params or {},
                )
                for s in wf_steps
            ],
            metadata={"params": params or {}},
        )

        self._runs[run.id] = run

        # Start async execution
        task = asyncio.create_task(self._execute_run(run))
        self._active_runs[run.id] = task

        if self._event_bus:
            await self._event_bus.publish(DomainEvent(
                type="pipeline:started",
                data={"run_id": run.id, "target": target, "workflow": workflow},
            ))

        return run

    async def _execute_run(self, run: PipelineRun) -> None:
        """Execute a pipeline run, resolving DAG dependencies."""
        run.status = PipelineStatus.RUNNING
        run.started_at = time.time()

        try:
            completed: set[str] = set()
            total_steps = len(run.steps)

            while len(completed) < total_steps:
                # Find ready steps
                ready = [
                    s for s in run.steps
                    if s.status == PipelineStatus.PENDING
                    and all(dep in completed for dep in s.depends_on)
                ]

                if not ready and len(completed) < total_steps:
                    # Check for deadlock
                    pending = [s for s in run.steps if s.status == PipelineStatus.PENDING]
                    blocked = [
                        s for s in pending
                        if not all(dep in completed for dep in s.depends_on)
                    ]
                    if blocked and not any(
                        s.status == PipelineStatus.RUNNING for s in run.steps
                    ):
                        deadlock_msg = f"Deadlock detected: {[b.agent_type for b in blocked]}"
                        logger.error(deadlock_msg)
                        run.status = PipelineStatus.FAILED
                        if self._event_bus:
                            await self._event_bus.publish(DomainEvent(
                                type="pipeline:failed",
                                data={"run_id": run.id, "error": deadlock_msg},
                            ))
                        return
                    await asyncio.sleep(0.1)
                    continue

                # Execute ready steps concurrently
                tasks = [self._execute_step(run, step) for step in ready]
                await asyncio.gather(*tasks)

                for step in ready:
                    completed.add(step.agent_type)

                # Update progress
                run.progress = (len(completed) / total_steps) * 100.0

                if self._event_bus:
                    await self._event_bus.publish(DomainEvent(
                        type="pipeline:progress",
                        data={
                            "run_id": run.id,
                            "progress": run.progress,
                            "completed": list(completed),
                        },
                    ))

            # Consolidate findings
            for step in run.steps:
                if step.result and step.result.findings:
                    run.findings.extend(step.result.findings)

            run.status = PipelineStatus.COMPLETED
            run.progress = 100.0
            logger.info("Pipeline %s completed for %s (%d findings)", run.id, run.target, len(run.findings))

        except asyncio.CancelledError:
            run.status = PipelineStatus.CANCELLED
            logger.warning("Pipeline %s cancelled", run.id)
        except Exception as e:
            run.status = PipelineStatus.FAILED
            run.metadata["error"] = str(e)
            logger.exception("Pipeline %s failed: %s", run.id, e)
        finally:
            run.completed_at = time.time()
            self._active_runs.pop(run.id, None)
            if self._event_bus:
                await self._event_bus.publish(DomainEvent(
                    type="pipeline:completed" if run.status == PipelineStatus.COMPLETED else "pipeline:failed",
                    data={
                        "run_id": run.id,
                        "status": run.status.value,
                        "findings_count": len(run.findings),
                        "duration": run.completed_at - run.started_at,
                    },
                ))

    async def _execute_step(
        self, run: PipelineRun, step: PipelineStep
    ) -> None:
        """Execute a single pipeline step via its agent."""
        step.status = PipelineStatus.RUNNING
        step.started_at = time.time()

        agent_cls = self._agent_registry.get(step.agent_type)
        if agent_cls is None:
            step.status = PipelineStatus.FAILED
            step.error = f"Unknown agent: {step.agent_type}"
            logger.error(step.error)
            return

        try:
            agent = agent_cls() if isinstance(agent_cls, type) else agent_cls

            if self._event_bus:
                await self._event_bus.publish(DomainEvent(
                    type="agent:starting",
                    data={"run_id": run.id, "agent": step.agent_type, "target": run.target},
                ))

            # Create agent context
            from felconsec.core.interfaces.agent import AgentContext
            context = AgentContext(
                target=run.target,
                session_id=run.id,
                model=run.model,
                metadata={
                    "workflow": run.workflow,
                    "step_params": step.params,
                    "run_id": run.id,
                },
            )

            # Plan
            plan_steps = await agent.plan(context)

            # Execute
            result = await agent.execute(context, plan_steps)

            # Validate
            is_valid = await agent.validate(result)

            step.result = result
            step.status = PipelineStatus.COMPLETED if is_valid else PipelineStatus.FAILED
            if not is_valid:
                step.error = "Agent validation failed"

            if self._event_bus:
                await self._event_bus.publish(DomainEvent(
                    type="agent:completed",
                    data={
                        "run_id": run.id,
                        "agent": step.agent_type,
                        "findings": len(result.findings),
                        "valid": is_valid,
                    },
                ))

        except asyncio.CancelledError:
            step.status = PipelineStatus.CANCELLED
            raise
        except Exception as e:
            step.status = PipelineStatus.FAILED
            step.error = str(e)
            logger.exception("Agent %s failed: %s", step.agent_type, e)

        finally:
            step.completed_at = time.time()

    def get_run(self, run_id: str) -> PipelineRun | None:
        """Get pipeline run by ID."""
        return self._runs.get(run_id)

    def list_runs(self) -> list[PipelineRun]:
        """List all pipeline runs."""
        return list(self._runs.values())

    async def cancel_run(self, run_id: str) -> bool:
        """Cancel a running pipeline."""
        task = self._active_runs.get(run_id)
        if task and not task.done():
            task.cancel()
            if run_id in self._runs:
                self._runs[run_id].status = PipelineStatus.CANCELLED
            return True
        return False

    def get_agent_types(self) -> list[str]:
        """Return registered agent types."""
        return list(self._agent_registry.keys())
