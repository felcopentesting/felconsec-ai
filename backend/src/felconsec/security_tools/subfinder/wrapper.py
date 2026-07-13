"""Subfinder wrapper — passive subdomain enumeration."""
from __future__ import annotations

import json
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("subfinder") is not None
TOOL_BIN: str = shutil.which("subfinder") or "subfinder"


class SubfinderTool(BaseTool):
    name: str = "subfinder"
    description: str = "Subfinder — passive subdomain discovery via OSINT sources (CRT.sh, SecurityTrails, etc.)"
    version: str = "2.6"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "sources": {
                "type": "string",
                "description": "Comma-separated sources to use (default all)",
                "default": "",
            },
            "recursive": {
                "type": "boolean",
                "description": "Enable recursive subdomain enumeration",
                "default": False,
            },
            "threads": {
                "type": "integer",
                "description": "Concurrent worker threads",
                "default": 10,
            },
            "timeout": {
                "type": "integer",
                "description": "Source query timeout in seconds",
                "default": 30,
            },
            "max_sources": {
                "type": "integer",
                "description": "Max sources to query per domain",
                "default": 0,
            },
            "all": {
                "type": "boolean",
                "description": "Use all sources (including slow ones)",
                "default": False,
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 300

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError("subfinder is not installed on this host")

        cmd = f"{TOOL_BIN} -d {target} -json"

        threads = params.get("threads", 10)
        cmd += f" -t {threads}"

        timeout = params.get("timeout", 30)
        cmd += f" -timeout {timeout}"

        if params.get("recursive", False):
            cmd += " -recursive"

        if params.get("all", False):
            cmd += " -all"

        sources = params.get("sources", "")
        if sources:
            cmd += f" -sources {sources}"

        max_sources = params.get("max_sources", 0)
        if max_sources > 0:
            cmd += f" -max-sources {max_sources}"

        cmd += " 2>/dev/null"
        return cmd

    async def parse_output(
        self,
        raw_stdout: str,
        raw_stderr: str,
        exit_code: int,
        target: str,
        params: dict[str, Any] | None = None,
    ) -> ToolResult:
        result = ToolResult(
            success=exit_code == 0,
            exit_code=exit_code,
        )

        if not raw_stdout.strip():
            result.error = "No output from subfinder (no subdomains discovered)"
            result.success = True
            return result

        if exit_code != 0:
            result.error = raw_stderr.strip() or "subfinder exited with code %d" % exit_code
            return result

        findings: list[Finding] = []
        result.metadata["subdomains"] = []
        seen: set[str] = set()

        for line in raw_stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            host = entry.get("host", "")
            if not host or host in seen:
                continue
            seen.add(host)

            source = entry.get("source", "unknown")
            input_domain = entry.get("input", target)

            result.metadata["subdomains"].append({
                "host": host,
                "source": source,
            })

            findings.append(Finding(
                title=f"Subdomain discovered: {host}",
                description=f"Subdomain {host} found via {source} for domain {input_domain}.",
                severity="info",
                tool_name=self.name,
                target=target,
                evidence=json.dumps(entry),
                metadata={
                    "host": host,
                    "source": source,
                    "input_domain": input_domain,
                },
            ))

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = True
        return result
