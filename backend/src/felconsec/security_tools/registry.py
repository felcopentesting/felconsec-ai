"""Tool registry — loads and provides access to all security tool wrappers."""
from __future__ import annotations

import logging
from typing import Any

from felconsec.security_tools.nmap.wrapper import NmapTool
from felconsec.security_tools.httpx.wrapper import HttpxTool
from felconsec.security_tools.katana.wrapper import KatanaTool
from felconsec.security_tools.nuclei.wrapper import NucleiTool
from felconsec.security_tools.naabu.wrapper import NaabuTool
from felconsec.security_tools.subfinder.wrapper import SubfinderTool
from felconsec.security_tools.amass.wrapper import AmassTool
from felconsec.security_tools.trufflehog.wrapper import TrufflehogTool
from felconsec.security_tools.semgrep.wrapper import SemgrepTool
from felconsec.security_tools.codeql.wrapper import CodeqlTool
from felconsec.security_tools.slither.wrapper import SlitherTool
from felconsec.security_tools.foundry.wrapper import FoundryTool

logger = logging.getLogger(__name__)


class ToolRegistry:
    """Central registry for all security tools.

    Singleton — accessed via ToolRegistry() or injected via container.
    """

    _instance: "ToolRegistry | None" = None

    def __new__(cls) -> "ToolRegistry":
        if cls._instance is None:
            cls._instance = super().__new__(cls)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self) -> None:
        if getattr(self, "_initialized", False):
            return
        self._initialized = True
        self._tools: dict[str, Any] = {}

    def register(self, name: str, tool: Any) -> None:
        """Register a tool wrapper."""
        self._tools[name] = tool

    def get(self, name: str) -> Any | None:
        """Get a tool by name."""
        return self._tools.get(name)

    def list_tools(self) -> list[dict[str, Any]]:
        """List all registered tools with their definitions."""
        return [
            {"name": name, "definition": tool.definition() if hasattr(tool, "definition") else {}}
            for name, tool in self._tools.items()
        ]

    def get_tool_for_cli(self, cli_name: str) -> Any | None:
        """Find a tool by its CLI binary name."""
        for tool in self._tools.values():
            if hasattr(tool, "name") and tool.name == cli_name:
                return tool
        return None


def create_tool_registry(container=None) -> ToolRegistry:
    """Create and populate the tool registry."""
    registry = ToolRegistry()

    tools = [
        ("nmap", NmapTool()),
        ("httpx", HttpxTool()),
        ("katana", KatanaTool()),
        ("nuclei", NucleiTool()),
        ("naabu", NaabuTool()),
        ("subfinder", SubfinderTool()),
        ("amass", AmassTool()),
        ("trufflehog", TrufflehogTool()),
        ("semgrep", SemgrepTool()),
        ("codeql", CodeqlTool()),
        ("slither", SlitherTool()),
        ("foundry", FoundryTool()),
    ]

    for name, tool in tools:
        registry.register(name, tool)

    if container:
        for name, tool in tools:
            container.register_instance(f"tool.{name}", tool)
        container.register_instance("tool_registry", registry)

    logger.info("Tool registry initialized with %d tools", len(tools))
    return registry
