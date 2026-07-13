"""Base tool wrapper — all security tools inherit from this."""
from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import AsyncIterator
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.core.events.event_bus import (
    DomainEvent, TOOL_STARTED, TOOL_COMPLETED, TOOL_FAILED, TOOL_OUTPUT,
    event_bus,
)
from felconsec.core.interfaces.tool import ITool, ToolDefinition, ToolResult, Finding

logger = logging.getLogger(__name__)


class BaseTool:
    """Base for all security tool wrappers.

    Subclasses override: definition, build_command(), parse_output().
    """

    name: str = "base_tool"
    description: str = "Base security tool"
    version: str = "1.0.0"
    input_schema: dict[str, Any] = {}
    requires_target: bool = True
    default_timeout: int = 300

    @property
    def definition(self) -> ToolDefinition:
        return ToolDefinition(
            name=self.name,
            description=self.description,
            version=self.version,
            input_schema=self.input_schema,
            requires_target=self.requires_target,
            timeout=self.default_timeout,
        )

    async def execute(
        self,
        target: str,
        params: dict[str, Any] | None = None,
        timeout: int | None = None,
    ) -> ToolResult:
        """Execute the tool and return structured result."""
        start = time.monotonic()
        params = params or {}
        effective_timeout = timeout or self.default_timeout

        await event_bus.publish(DomainEvent(
            type=TOOL_STARTED,
            source=self.name,
            data={"target": target, "params": params, "timeout": effective_timeout},
        ))

        try:
            cmd = self.build_command(target, params)

            process = await asyncio.create_subprocess_shell(
                cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )

            try:
                stdout, stderr = await asyncio.wait_for(
                    process.communicate(), timeout=effective_timeout,
                )
            except asyncio.TimeoutError:
                process.kill()
                await process.wait()
                raise ToolExecutionError(f"Tool {self.name} timed out after {effective_timeout}s")

            raw_stdout = stdout.decode("utf-8", errors="replace")
            raw_stderr = stderr.decode("utf-8", errors="replace")
            exit_code = process.returncode or 0

            await event_bus.publish(DomainEvent(
                type=TOOL_OUTPUT,
                source=self.name,
                data={
                    "target": target,
                    "stdout_len": len(raw_stdout),
                    "stderr_len": len(raw_stderr),
                    "exit_code": exit_code,
                },
            ))

            result = await self.parse_output(
                raw_stdout=raw_stdout,
                raw_stderr=raw_stderr,
                exit_code=exit_code,
                target=target,
                params=params,
            )
            result.duration = time.monotonic() - start
            result.raw_output = raw_stdout

            await event_bus.publish(DomainEvent(
                type=TOOL_COMPLETED,
                source=self.name,
                data={
                    "target": target,
                    "duration": result.duration,
                    "findings_count": len(result.findings),
                    "success": result.success,
                },
            ))

            return result

        except ToolExecutionError:
            raise
        except Exception as e:
            duration = time.monotonic() - start
            logger.exception("Tool %s failed for target %s", self.name, target)
            await event_bus.publish(DomainEvent(
                type=TOOL_FAILED,
                source=self.name,
                data={"target": target, "error": str(e), "duration": duration},
            ))
            return ToolResult(
                success=False,
                duration=duration,
                exit_code=-1,
                error=str(e),
            )

    async def validate(self, result: ToolResult) -> bool:
        """Validate tool output is structurally sound."""
        return result.success or bool(result.findings)

    async def parse_output(
        self,
        raw_stdout: str,
        raw_stderr: str,
        exit_code: int,
        target: str,
        params: dict[str, Any] | None = None,
    ) -> ToolResult:
        """Override with tool-specific parsing logic."""
        return ToolResult(
            success=exit_code == 0,
            exit_code=exit_code,
            evidence=raw_stdout[:10000],
        )

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        """Override with tool-specific command construction."""
        raise NotImplementedError("Subclasses must override build_command()")

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "requires_target": self.requires_target,
            "timeout": self.default_timeout,
        }
