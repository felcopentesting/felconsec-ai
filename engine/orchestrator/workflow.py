"""WorkflowEngine — DAG-based multi-agent orchestrator with parallel dispatch.

Manages structured penetration test workflows as directed acyclic graphs
of agent steps. Independent agents run concurrently, findings flow through
a shared context, and every event is yielded as a structured dict suitable
for WebSocket streaming to a real-time dashboard.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
import uuid
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any, AsyncGenerator, Callable, Protocol

from .agent_config import (
    AgentConfig,
    AgentType,
    BUILTIN_WORKFLOWS,
    OrchestratorState,
    StepDefinition,
    WorkflowDefinition,
)

logger = logging.getLogger(__name__)


# ── Event type constants ──────────────────────────────────────────

EVENT_STEP_STARTED = "step:started"
EVENT_TOOL_EXECUTING = "tool:executing"
EVENT_TOOL_STDOUT = "tool:stdout"
EVENT_TOOL_STDERR = "tool:stderr"
EVENT_STEP_COMPLETE = "step:complete"
EVENT_WORKFLOW_COMPLETE = "workflow:complete"
EVENT_WORKFLOW_ERROR = "workflow:error"


# ── Cancel token ──────────────────────────────────────────────────


@dataclass
class CancelToken:
    """Lightweight cancellation token for interrupting workflow execution.

    Thread-safe: uses an asyncio.Event internally so both sync and async
    consumers can check cancellation without races.
    """

    _cancelled: asyncio.Event = field(default_factory=asyncio.Event)

    def cancel(self) -> None:
        """Signal cancellation."""
        self._cancelled.set()

    @property
    def is_cancelled(self) -> bool:
        """Check if cancellation has been signalled."""
        return self._cancelled.is_set()

    async def wait_for_cancel(self) -> None:
        """Block until cancellation is requested."""
        await self._cancelled.wait()


# ── Event builder ─────────────────────────────────────────────────


def _make_event(
    event_type: str,
    agent: str = "",
    tool: str = "",
    output_chunk: str = "",
    exit_code: int | None = None,
    findings: list[dict[str, Any]] | None = None,
    error: str = "",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a structured event dict for the async generator stream.

    Every event carries a monotonic timestamp and is JSON-serialisable
    so it can be relayed directly over WebSocket.
    """
    event: dict[str, Any] = {
        "type": event_type,
        "timestamp": time.time(),
        "agent": agent,
        "tool": tool,
        "output_chunk": output_chunk,
    }
    if exit_code is not None:
        event["exit_code"] = exit_code
    if findings:
        event["findings"] = findings
    if error:
        event["error"] = error
    if metadata:
        event.update(metadata)
    return event


# ── Step runner protocol ──────────────────────────────────────────


class AgentRunner(Protocol):
    """Minimal protocol for executing a single agent step.

    Any callable that accepts an agent config, target, session ID,
    shared context, and an event emitter conforms to this protocol.
    """

    async def __call__(
        self,
        config: AgentConfig,
        target: str,
        session_id: str,
        context: dict[str, Any],
        emit: Callable[[dict[str, Any]], None],
        cancel_token: CancelToken | None = None,
    ) -> list[dict[str, Any]]:
        ...


# ── Default agent executor ────────────────────────────────────────


async def _default_agent_executor(
    config: AgentConfig,
    target: str,
    session_id: str,  # noqa: ARG001
    context: dict[str, Any],  # noqa: ARG001
    emit: Callable[[dict[str, Any]], None],
    cancel_token: CancelToken | None = None,
) -> list[dict[str, Any]]:
    """Fallback agent executor that simulates a step's execution.

    In production, this would be replaced by a real agent dispatcher
    that routes to the appropriate agent class (BrowserAgent, APIAgent,
    CodeAgent, etc.) based on ``config.agent_type``.

    Yields tool:stdout / tool:stderr events as the agent runs.
    """
    agent_name = config.agent_type.value

    if cancel_token and cancel_token.is_cancelled:
        return []

    # Simulate some work with progress events
    phases = [
        ("initialising", 0.1),
        ("enumerating endpoints", 0.2),
        ("analysing results", 0.4),
        ("cross-referencing findings", 0.7),
    ]

    for phase_text, progress in phases:
        if cancel_token and cancel_token.is_cancelled:
            break
        emit(_make_event(
            EVENT_TOOL_STDOUT,
            agent=agent_name,
            tool=agent_name,
            output_chunk=f"[{agent_name}] {phase_text}... ({(progress * 100):.0f}%)\n",
        ))
        await asyncio.sleep(0.05)  # small delay for realism

    # Return mock findings
    return [
        {
            "agent": agent_name,
            "title": f"{agent_name.title()} scan completed",
            "description": f"Target {target} scanned with {config.model}",
            "severity": "info",
            "confidence": "medium",
            "tool": agent_name,
        }
    ]


# ── WorkflowEngine ────────────────────────────────────────────────


class WorkflowEngine:
    """DAG-based multi-agent orchestrator for pentest workflows.

    Designed as an async generator: call ``execute_workflow()`` and iterate
    over the yielded events to stream progress to a WebSocket or dashboard.

    Key architectural decisions:

    * **DAG dispatch** — steps are defined as a topological ordering with
      explicit dependency declarations. Steps whose dependencies are met
      run as soon as possible, either sequentially or concurrently
      depending on their ``parallel_group``.

    * **Shared context** — a plain ``dict`` the agents write findings into.
      Each agent type gets its own key (``findings.<agent_type>``). Downstream
      agents read from this to make decisions.

    * **Checkpointing** — ``save_checkpoint()``/``load_checkpoint()``
      serialise the full ``OrchestratorState`` to JSON on disk, allowing
      session resume after an engine restart.

    * **Cancel token** — an ``asyncio.Event``-backed token that the caller
      can signal from another coroutine. The engine checks it between steps
      and during long-running steps that honour the token.
    """

    def __init__(
        self,
        agent_executor: AgentRunner | None = None,
        checkpoint_dir: str | Path = "",
    ) -> None:
        self._workflows: dict[str, WorkflowDefinition] = dict(BUILTIN_WORKFLOWS)
        self._agent_executor = agent_executor or _default_agent_executor
        self._checkpoint_dir = Path(checkpoint_dir or "/tmp/penkimi_checkpoints")
        self._checkpoint_dir.mkdir(parents=True, exist_ok=True)

        # Active sessions: session_id -> OrchestratorState
        self._states: dict[str, OrchestratorState] = {}

    # ── Workflow registry ─────────────────────────────────────────

    def register_workflow(self, definition: WorkflowDefinition) -> None:
        """Register a custom workflow definition."""
        self._workflows[definition.name] = definition

    def get_workflow(self, name: str) -> WorkflowDefinition | None:
        """Look up a workflow definition by name."""
        return self._workflows.get(name)

    def list_workflows(self) -> dict[str, str]:
        """Return all registered workflow names and descriptions."""
        return {n: w.description for n, w in self._workflows.items()}

    # ── Core execution ────────────────────────────────────────────

    async def execute_workflow(
        self,
        workflow_type: str,
        target: str,
        session_id: str | None = None,
        agent_configs: dict[str, AgentConfig] | None = None,
        cancel_token: CancelToken | None = None,
    ) -> AsyncGenerator[dict[str, Any], None]:
        """Execute a predefined or custom workflow.

        This is the main public entrypoint. It is an **async generator**:
        iterate over it to receive streaming events.

        Args:
            workflow_type: Name of the workflow to run (e.g. ``"full-audit"``).
            target: Target domain / URL / IP.
            session_id: Optional session identifier. Generated if omitted.
            agent_configs: Optional per-agent-type overrides for model, provider, etc.
            cancel_token: Optional cancellation token.

        Yields:
            Structured event dicts with keys matching the ``_make_event``
            format. Event types are:
                - ``step:started`` — an agent step has begun
                - ``tool:executing`` — a tool is being invoked
                - ``tool:stdout`` — stdout output from an agent/tool
                - ``tool:stderr`` — stderr output from an agent/tool
                - ``step:complete`` — an agent step finished with findings
                - ``workflow:complete`` — all steps finished
                - ``workflow:error`` — a fatal error occurred
        """
        # Resolve workflow definition
        workflow = self._workflows.get(workflow_type)
        if workflow is None:
            yield _make_event(
                EVENT_WORKFLOW_ERROR,
                error=f"Unknown workflow type: {workflow_type}",
            )
            return

        if cancel_token is None:
            cancel_token = CancelToken()

        # Initialise or resume state
        session_id = session_id or uuid.uuid4().hex[:12]

        # Try to load existing checkpoint first
        existing = self.load_checkpoint(session_id)
        if existing and existing.workflow_type == workflow_type:
            state = existing
            state.status = "running"
            logger.info(
                "resuming workflow %s session %s from step %d",
                workflow_type, session_id, state.step_index,
            )
        else:
            state = OrchestratorState(
                session_id=session_id,
                workflow_type=workflow_type,
                status="running",
            )

        self._states[session_id] = state

        # Build agent config lookup: default configs overridden by any
        # user-supplied agent_configs.
        configs = self._build_agent_configs(workflow, agent_configs)

        # Shared context — agents write findings here
        context: dict[str, Any] = {
            "target": target,
            "session_id": session_id,
            "workflow_type": workflow_type,
            "findings": dict(state.findings),
            "assets": list(state.assets),
            "completed_steps": list(state.completed_steps),
        }

        try:
            async for event in self._run_dag(
                workflow=workflow,
                target=target,
                session_id=session_id,
                configs=configs,
                context=context,
                state=state,
                cancel_token=cancel_token,
            ):
                yield event
                # If it's a fatal error, stop
                if event["type"] == EVENT_WORKFLOW_ERROR:
                    return

            # Success
            state.status = "completed"
            self._states[session_id] = state
            self.save_checkpoint(session_id, state)

            yield _make_event(
                EVENT_WORKFLOW_COMPLETE,
                agent="orchestrator",
                metadata={
                    "session_id": session_id,
                    "workflow": workflow_type,
                    "duration": time.time() - state.started_at,
                    "total_findings": sum(
                        len(fs) for fs in state.findings.values()
                    ),
                },
            )

        except Exception as e:
            logger.exception("workflow %s failed: %s", session_id, e)
            state.status = "error"
            state.error = str(e)
            self._states[session_id] = state
            self.save_checkpoint(session_id, state)

            yield _make_event(
                EVENT_WORKFLOW_ERROR,
                error=str(e),
                metadata={
                    "session_id": session_id,
                    "workflow": workflow_type,
                    "step_index": state.step_index,
                },
            )

    # ── DAG dispatch logic ─────────────────────────────────────────

    async def _run_dag(
        self,
        workflow: WorkflowDefinition,
        target: str,
        session_id: str,
        configs: dict[AgentType, AgentConfig],
        context: dict[str, Any],
        state: OrchestratorState,
        cancel_token: CancelToken,
    ) -> AsyncGenerator[dict[str, Any], None]:
        """Execute steps in DAG order with parallel dispatch.

        Algorithm:
        1. Build an adjacency map of steps and their dependencies.
        2. Maintain a set of completed agent types.
        3. Each iteration: find all steps whose dependencies are satisfied
           and that haven't run yet.
        4. Group them by ``parallel_group``. Groups with the same ID
           execute together via ``asyncio.gather``.
        5. Yield events for each step.
        6. Skip steps whose agent config has ``enabled=False``.
        """
        steps = workflow.steps
        completed_set: set[str] = set(state.completed_steps)

        # Build dependency index
        dep_map: dict[int, set[str]] = {}  # step index -> set of required agent type names
        for i, step_def in enumerate(steps):
            dep_map[i] = {a.value for a in step_def.depends_on}

        # Track which step indices have been dispatched
        dispatched: set[int] = set()

        while len(completed_set) < len(steps):
            if cancel_token.is_cancelled:
                state.status = "cancelled"
                yield _make_event(
                    EVENT_WORKFLOW_ERROR,
                    agent="orchestrator",
                    error="Workflow cancelled by user",
                )
                return

            # Find steps whose dependencies are satisfied
            ready: list[tuple[int, StepDefinition]] = []
            for i, step_def in enumerate(steps):
                if i in dispatched:
                    continue
                # All dependencies in completed_set?
                deps = dep_map.get(i, set())
                if deps.issubset(completed_set):
                    ready.append((i, step_def))

            if not ready:
                # This should not happen in a well-formed DAG — means there's
                # a cycle or an unsatisfiable dependency.
                error_msg = (
                    f"Deadlock in DAG: {len(completed_set)} steps completed, "
                    f"no ready steps. Remaining indices: "
                    f"{[i for i in range(len(steps)) if i not in dispatched]}"
                )
                logger.error(error_msg)
                yield _make_event(EVENT_WORKFLOW_ERROR, error=error_msg)
                return

            # Group by parallel_group
            groups: dict[int, list[tuple[int, StepDefinition]]] = defaultdict(list)
            for idx, step_def in ready:
                groups[step_def.parallel_group].append((idx, step_def))

            # Execute groups sequentially (groups with different IDs),
            # but steps *within* the same group run concurrently
            for group_id in sorted(groups.keys()):
                if cancel_token.is_cancelled:
                    return

                group_steps = groups[group_id]
                tasks = []
                for idx, step_def in group_steps:
                    tasks.append(
                        self._execute_single_step(
                            step_def=step_def,
                            idx=idx,
                            target=target,
                            session_id=session_id,
                            configs=configs,
                            context=context,
                            state=state,
                            cancel_token=cancel_token,
                        )
                    )

                # Execute concurrently
                results = await asyncio.gather(*tasks, return_exceptions=True)

                for (idx, step_def), result in zip(group_steps, results):
                    if isinstance(result, Exception):
                        logger.error(
                            "step %s failed: %s", step_def.agent_type.value, result
                        )
                        yield _make_event(
                            EVENT_STEP_COMPLETE,
                            agent=step_def.agent_type.value,
                            error=str(result),
                            exit_code=1,
                        )
                        completed_set.add(step_def.agent_type.value)
                    else:
                        step_events, step_findings = result
                        for ev in step_events:
                            yield ev
                        completed_set.add(step_def.agent_type.value)

                    dispatched.add(idx)

                # Save checkpoint after each group
                state.completed_steps = list(completed_set)
                state.step_index = len(completed_set)
                self.save_checkpoint(session_id, state)

    async def _execute_single_step(
        self,
        step_def: StepDefinition,
        idx: int,
        target: str,
        session_id: str,
        configs: dict[AgentType, AgentConfig],
        context: dict[str, Any],
        state: OrchestratorState,
        cancel_token: CancelToken,
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """Execute one agent step and return its events and findings.

        This is a regular async method (not a generator) so it can return
        values. The caller (``_run_dag``) yields the returned events.

        Returns:
            Tuple ``(events, findings)`` where ``events`` is a list of
            structured event dicts to yield and ``findings`` is the list
            of finding dicts produced by this step.
        """
        agent_type = step_def.agent_type
        agent_name = agent_type.value
        config = configs.get(agent_type)
        events: list[dict[str, Any]] = []

        if config is None or not config.enabled:
            logger.info("step %s (idx=%d) disabled — skipping", agent_name, idx)
            state.mark_step_complete(agent_name, [])
            return (events, [])

        logger.info("step start: %s (idx=%d, model=%s, group=%d)",
                     agent_name, idx, config.model, step_def.parallel_group)

        events.append(_make_event(
            EVENT_STEP_STARTED,
            agent=agent_name,
            metadata={
                "step_index": idx,
                "model": config.model,
                "provider": config.provider,
                "description": step_def.description,
                "timeout": step_def.timeout,
            },
        ))

        # In-memory event collector for the executor
        collected_events: list[dict[str, Any]] = []

        def _emit(event: dict[str, Any]) -> None:
            collected_events.append(event)

        step_findings: list[dict[str, Any]] = []

        # Run the agent executor with timeout
        try:
            findings = await asyncio.wait_for(
                self._agent_executor(
                    config=config,
                    target=target,
                    session_id=session_id,
                    context=context,
                    emit=_emit,
                    cancel_token=cancel_token,
                ),
                timeout=step_def.timeout,
            )

            if findings is None:
                findings = []

            step_findings = findings
            events.extend(collected_events)

        except asyncio.TimeoutError:
            logger.warning("step %s timed out after %ds", agent_name, step_def.timeout)
            events.append(_make_event(
                EVENT_STEP_COMPLETE,
                agent=agent_name,
                error=f"Step timed out after {step_def.timeout}s",
                exit_code=124,
            ))
            return (events, [])

        except Exception as e:
            logger.exception("step %s execution error: %s", agent_name, e)
            events.append(_make_event(
                EVENT_STEP_COMPLETE,
                agent=agent_name,
                error=str(e),
                exit_code=1,
            ))
            return (events, [])

        # Merge findings into shared context and state
        if step_findings:
            all_findings = context.setdefault("findings", {})
            all_findings.setdefault(agent_name, []).extend(step_findings)
            state.findings.setdefault(agent_name, []).extend(step_findings)

        state.mark_step_complete(agent_name, step_findings)

        events.append(_make_event(
            EVENT_STEP_COMPLETE,
            agent=agent_name,
            findings=step_findings,
            exit_code=0,
            metadata={
                "step_index": idx,
                "finding_count": len(step_findings),
                "elapsed": time.time() - state.started_at,
            },
        ))

        return (events, step_findings)

    # ── Configuration ─────────────────────────────────────────────

    def _build_agent_configs(
        self,
        workflow: WorkflowDefinition,
        overrides: dict[str, AgentConfig] | None,
    ) -> dict[AgentType, AgentConfig]:
        """Build the full agent config map for a workflow.

        Starts from defaults (per AgentType) and applies any user overrides.
        Also ensures every step in the workflow has a config entry, even if
        it wasn't explicitly overridden.
        """
        configs: dict[AgentType, AgentConfig] = {}

        # Collect unique agent types from the workflow
        step_types: set[AgentType] = {s.agent_type for s in workflow.steps}

        # Start with defaults for every type used in this workflow
        for at in step_types:
            configs[at] = AgentConfig(agent_type=at)

        # Apply overrides
        if overrides:
            for key, override in overrides.items():
                # key can be an AgentType value string or an AgentType itself
                try:
                    agent_type = AgentType(key) if isinstance(key, str) else key
                except ValueError:
                    logger.warning("unknown agent type in overrides: %s", key)
                    continue
                configs[agent_type] = override

        return configs

    # ── Checkpointing ─────────────────────────────────────────────

    def save_checkpoint(self, session_id: str, state: OrchestratorState) -> str | None:
        """Persist the current orchestrator state to a JSON checkpoint file.

        Args:
            session_id: Session identifier.
            state: The ``OrchestratorState`` to persist.

        Returns:
            The checkpoint file path, or ``None`` on failure.
        """
        try:
            path = self._checkpoint_dir / f"{session_id}.checkpoint.json"
            path.write_text(state.to_json())
            logger.debug("checkpoint saved: %s", path)
            return str(path)
        except OSError as e:
            logger.error("failed to save checkpoint for %s: %s", session_id, e)
            return None

    def load_checkpoint(self, session_id: str) -> OrchestratorState | None:
        """Load a previously persisted orchestrator state.

        Args:
            session_id: Session identifier.

        Returns:
            The restored ``OrchestratorState``, or ``None`` if no checkpoint
            exists or it cannot be loaded.
        """
        path = self._checkpoint_dir / f"{session_id}.checkpoint.json"
        if not path.exists():
            return None
        try:
            raw = path.read_text()
            state = OrchestratorState.from_json(raw)
            logger.info("checkpoint loaded: %s (status=%s, steps=%d)",
                         path, state.status, len(state.completed_steps))
            return state
        except (OSError, json.JSONDecodeError, KeyError) as e:
            logger.error("failed to load checkpoint for %s: %s", session_id, e)
            return None

    def delete_checkpoint(self, session_id: str) -> bool:
        """Remove a checkpoint file for the given session."""
        path = self._checkpoint_dir / f"{session_id}.checkpoint.json"
        if path.exists():
            try:
                path.unlink()
                return True
            except OSError as e:
                logger.warning("failed to delete checkpoint %s: %s", path, e)
        return False

    # ── State introspection ───────────────────────────────────────

    def get_state(self, session_id: str) -> OrchestratorState | None:
        """Return runtime state for a session, if still in memory."""
        return self._states.get(session_id)

    def list_active_sessions(self) -> list[str]:
        """Return session IDs for all workflows currently tracked."""
        return list(self._states.keys())

    def cleanup_session(self, session_id: str) -> None:
        """Remove runtime state for a completed/failed session.

        Does not delete the checkpoint file — that can be done separately
        with ``delete_checkpoint()``.
        """
        self._states.pop(session_id, None)
