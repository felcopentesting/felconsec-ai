"""Tool runner — subprocess execution with timeout, output capture, and security scoping.
Wraps system-installed pentest tools (nmap, gobuster, ffuf, nikto, etc.)."""
from __future__ import annotations

import asyncio
import logging
import shlex
import subprocess
import time
from pathlib import Path
from typing import Any

from ..core.schema import ToolResult

logger = logging.getLogger(__name__)

# Tool allowlist — only these tools can be executed
ALLOWED_TOOLS = frozenset({
    "nmap", "sqlmap", "gobuster", "ffuf", "nikto", "curl", "dig", "whois",
    "whatweb", "wafw00f", "dirb", "sslscan", "testssl", "nuclei", "httpx",
    "subfinder", "katana", "gospider", "dalfox", "gau",
})


class ToolRunner:
    """Executes pentest tools as subprocesses with security guards."""

    def __init__(self, require_approval: bool = True,
                 allowlist: frozenset[str] | None = None,
                 default_timeout: int = 360):
        self.require_approval = require_approval
        self.allowlist = allowlist or ALLOWED_TOOLS
        self.default_timeout = default_timeout

    def is_allowed(self, tool: str) -> bool:
        return tool in self.allowlist

    async def run(self, tool: str, args: list[str], target: str,
                  session_id: str = "", timeout: int | None = None) -> ToolResult:
        """Run a tool subprocess and return parsed results."""
        if not self.is_allowed(tool):
            return ToolResult(output=f"Tool '{tool}' not in allowlist", exit_code=-1, duration=0)

        cmd = [tool] + self._resolve_target_arg(tool, target, args)
        timeout_s = timeout or self.default_timeout
        start = time.time()

        logger.info("run %s for session %s: %s", tool, session_id, " ".join(cmd))

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                limit=512 * 1024,
            )
            stdout_data, stderr_data = await asyncio.wait_for(
                proc.communicate(), timeout=timeout_s
            )
            stdout = stdout_data.decode("utf-8", errors="replace")
            stderr = stderr_data.decode("utf-8", errors="replace")
            duration = time.time() - start

            output = stdout
            if stderr:
                output += f"\n[STDERR]\n{stderr}"

            return ToolResult(output=output, exit_code=proc.returncode or 0, duration=duration)

        except asyncio.TimeoutError:
            duration = time.time() - start
            return ToolResult(
                output=f"[TIMEOUT] {tool} exceeded {timeout_s}s timeout",
                exit_code=-1, duration=duration,
            )
        except FileNotFoundError:
            logger.warning("tool not found: %s", tool)
            return ToolResult(output=f"[ERROR] {tool} not found on PATH", exit_code=-1, duration=0)
        except Exception as e:
            logger.exception("tool run error: %s", tool)
            return ToolResult(output=f"[ERROR] {e}", exit_code=-1, duration=time.time() - start)

    def _resolve_target_arg(self, tool: str, target: str, args: list[str]) -> list[str]:
        """Apply the target to tool args. Tools have different positional conventions."""
        if not args:
            if tool in ("whois", "nmap", "sslscan", "nikto"):
                return [target]
            if tool == "curl":
                return [target]
            return [target]
        # Replace placeholder or append target
        resolved = []
        has_target_placeholder = any("-t" in a for a in args) if tool == "nmap" else False
        for a in args:
            if a == "{target}":
                resolved.append(target)
            elif a == target:
                resolved.append(a)
            else:
                resolved.append(a)
        # If no target placeholder was used, the tool probably takes target at the end
        return resolved + [target]


class ToolExecutor:
    """High-level executor that coordinates the Supervisor's Hermes tool calls
    with the local tool runner. Bridges the Electron IPC tool:run calls."""

    def __init__(self, runner: ToolRunner):
        self.runner = runner

    async def execute(self, tool: str, args: list[str], target: str,
                      session_id: str = "") -> dict[str, Any]:
        result = await self.runner.run(tool, args, target, session_id)
        return {
            "output": result.output,
            "exitCode": result.exit_code,
            "duration": result.duration,
        }
