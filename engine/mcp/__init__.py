"""PenKimi MCP (Model Context Protocol) integration layer.

Exposes PenKimi's pentest tools as MCP resources discoverable by
OpenCode and Hermes Agent CLIs, AND lets PenKimi discover models and
agents from those CLIs.

Exports
-------
- ``Router`` — alias for ``MCPServer.mount_router()`` (factory function)
- ``MCPServer`` — FastAPI-router MCP server with SSE transport
- ``MCPClient`` — connects to OpenCode/Hermes MCP servers for model/agent discovery
- ``AgentRegistry`` — manages agent config with model assignments
"""
from __future__ import annotations

from typing import Any

from .server import MCPServer
from .client import MCPClient
from .agent_registry import AgentRegistry

__all__ = [
    "MCPServer",
    "MCPClient",
    "AgentRegistry",
    "Router",
]


def Router(
    jwt_secret: str | None = None,
    require_auth: bool = False,
    **kwargs: Any,
):
    """Factory that creates an ``MCPServer`` instance and returns its
    FastAPI ``APIRouter``, ready to be ``include_router``-ed at ``/mcp``.

    Usage::

        from fastapi import FastAPI
        from engine.mcp import Router

        app = FastAPI()
        app.include_router(Router(require_auth=False), prefix="/mcp")
    """
    server = MCPServer(jwt_secret=jwt_secret, require_auth=require_auth, **kwargs)
    return server.mount_router()
