"""Agent coordinator — Strix-style hierarchical agent graph.
Manages agent lifecycle, parent-child relationships, and inter-agent messaging."""
from __future__ import annotations

import json
import logging
import asyncio
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .schema import AgentNode, AgentStatus

logger = logging.getLogger(__name__)


@dataclass
class AgentRuntime:
    task: asyncio.Task | None = None
    wake: asyncio.Event = field(default_factory=asyncio.Event)


class AgentCoordinator:
    """Orchestrates a tree of agents — parent spawns children, agents can
    send/receive messages, and the graph can be snapshotted/resumed."""

    def __init__(self) -> None:
        self.nodes: dict[str, AgentNode] = {}
        self.runtimes: dict[str, AgentRuntime] = {}
        self.pending_counts: dict[str, int] = {}
        self._lock = asyncio.Lock()

    # ── Registration ────────────────────────────────────────

    async def register(self, agent_id: str, name: str, parent_id: str | None = None,
                       task: str = "", skills: list[str] | None = None) -> None:
        async with self._lock:
            self.nodes[agent_id] = AgentNode(
                agent_id=agent_id, name=name, parent_id=parent_id,
                status="running", task=task, skills=skills or [],
            )
            self.runtimes.setdefault(agent_id, AgentRuntime())
            self.pending_counts.setdefault(agent_id, 0)
        logger.info("coordinator: registered %s (%s) parent=%s", agent_id, name, parent_id or "-")

    async def set_status(self, agent_id: str, status: AgentStatus) -> None:
        async with self._lock:
            if agent_id in self.nodes:
                self.nodes[agent_id].status = status
                rt = self.runtimes.setdefault(agent_id, AgentRuntime())
                rt.wake.set()

    async def request_stop(self, agent_id: str) -> None:
        async with self._lock:
            if agent_id in self.nodes:
                self.nodes[agent_id].status = "stopped"
                rt = self.runtimes.setdefault(agent_id, AgentRuntime())
                rt.wake.set()
                if rt.task and not rt.task.done():
                    rt.task.cancel()

    async def cancel_descendants(self, agent_id: str) -> None:
        """Cancel the entire subtree rooted at agent_id."""
        kids = [aid for aid, n in self.nodes.items() if n.parent_id == agent_id]
        for kid in kids:
            await self.cancel_descendants(kid)
        await self.request_stop(agent_id)

    # ── Graph Queries ───────────────────────────────────────

    def get_node(self, agent_id: str) -> AgentNode | None:
        return self.nodes.get(agent_id)

    def active_agents(self) -> list[AgentNode]:
        return [n for n in self.nodes.values() if n.status in ("running", "waiting")]

    def children_of(self, agent_id: str) -> list[AgentNode]:
        return [n for n in self.nodes.values() if n.parent_id == agent_id]

    def subtree_order(self, agent_id: str) -> list[str]:
        order: list[str] = []
        queue = [agent_id]
        while queue:
            aid = queue.pop(0)
            order.append(aid)
            queue.extend(n.agent_id for n in self.nodes.values() if n.parent_id == aid)
        return order

    async def snapshot(self) -> dict[str, Any]:
        async with self._lock:
            return {
                status
                for status in
                ({"agent_id": aid, "name": n.name, "parent_id": n.parent_id,
                  "status": n.status, "task": n.task, "skills": n.skills}
                 for aid, n in self.nodes.items())
            }

    async def graph_summary(self) -> dict[str, Any]:
        """Return a JSON-safe view of the current agent graph."""
        async with self._lock:
            agents = [{
                "agent_id": aid,
                "name": n.name,
                "status": n.status,
                "parent_id": n.parent_id,
                "task": n.task[:120] if n.task else "",
            } for aid, n in self.nodes.items()]
        return {"agents": agents, "active_count": len([a for a in agents if a["status"] in ("running", "waiting")])}
