"""Tool wrapper interface — all security tool wrappers implement this."""
from __future__ import annotations

from typing import Any, Protocol
from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import uuid4


@dataclass
class Finding:
    """Standardized finding from any security tool."""
    id: str = field(default_factory=lambda: uuid4().hex[:16])
    title: str = ""
    description: str = ""
    severity: str = "info"  # critical | high | medium | low | info
    cvss: float = 0.0
    cwe: str = ""
    evidence: str = ""
    reproduction: str = ""
    impact: str = ""
    likelihood: str = ""
    patch: str = ""
    references: list[str] = field(default_factory=list)
    tool_name: str = ""
    target: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class ToolResult:
    """Structured output from every tool execution."""
    success: bool = False
    duration: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    evidence: str = ""
    raw_output: str = ""
    exit_code: int = -1
    error: str = ""


@dataclass
class ToolDefinition:
    """Tool metadata for registration/discovery."""
    name: str
    description: str
    version: str = "1.0.0"
    input_schema: dict[str, Any] = field(default_factory=dict)
    requires_target: bool = True
    timeout: int = 300


class ITool(Protocol):
    """Contract every security tool wrapper fulfills."""

    @property
    def definition(self) -> ToolDefinition:
        ...

    async def execute(
        self,
        target: str,
        params: dict[str, Any] | None = None,
        timeout: int | None = None,
    ) -> ToolResult:
        """Run the tool against target with given params."""
        ...

    async def validate(self, result: ToolResult) -> bool:
        """Validate that tool output is structurally sound."""
        ...

    async def parse(self, raw_output: str) -> ToolResult:
        """Convert raw CLI output into structured ToolResult."""
        ...
