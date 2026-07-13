"""Httpx wrapper — HTTP probing, status codes, tech detection."""
from __future__ import annotations

import json
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("httpx") is not None
TOOL_BIN: str = shutil.which("httpx") or "httpx"


class HttpxTool(BaseTool):
    name: str = "httpx"
    description: str = "Httpx HTTP probing — status codes, titles, tech stack, CDN detection"
    version: str = "1.6"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "methods": {
                "type": "string",
                "description": "HTTP methods to probe (default 'GET')",
                "default": "GET",
            },
            "paths": {
                "type": "string",
                "description": "Comma-separated URL paths to probe",
                "default": "",
            },
            "threads": {
                "type": "integer",
                "description": "Concurrency threads",
                "default": 50,
            },
            "follow_redirects": {
                "type": "boolean",
                "description": "Follow HTTP redirects",
                "default": True,
            },
            "tech_detect": {
                "type": "boolean",
                "description": "Enable tech stack detection",
                "default": True,
            },
            "status_codes": {
                "type": "string",
                "description": "Filter on status codes (e.g., '200,301,302,403')",
                "default": "",
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 300

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError("httpx is not installed on this host")

        cmd = f"{TOOL_BIN} -u {target} -json"

        paths = params.get("paths", "")
        if paths:
            cmd += f" -path {paths}"

        threads = params.get("threads", 50)
        cmd += f" -t {threads}"

        if params.get("follow_redirects", True):
            cmd += " -follow-redirects"

        if params.get("tech_detect", True):
            cmd += " -tech-detect"

        status_filter = params.get("status_codes", "")
        if status_filter:
            cmd += f" -status-code {status_filter}"

        methods = params.get("methods", "GET")
        cmd += f" -x {methods}"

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
            result.error = "No output from httpx"
            return result

        if exit_code != 0:
            result.error = raw_stderr.strip() or "httpx exited with code %d" % exit_code
            return result

        findings: list[Finding] = []
        result.metadata["endpoints"] = []

        for line in raw_stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            url = entry.get("url", "")
            status_code = entry.get("status_code", 0)
            content_type = entry.get("content_type", "")
            content_length = entry.get("content_length", 0)
            title = entry.get("title", "")
            tech = entry.get("tech", []) or []
            webserver = entry.get("webserver", "")
            cdn_name = entry.get("cdn_name", "")
            response_time = entry.get("response_time", "")

            result.metadata["endpoints"].append({
                "url": url,
                "status_code": status_code,
                "content_type": content_type,
                "content_length": content_length,
                "title": title,
                "tech": tech,
            })

            severity = "info"
            if status_code and status_code >= 500:
                severity = "medium"
            elif status_code and status_code >= 400:
                severity = "low"

            title_str = (
                f"[{status_code}] {url}"
                + (f" — {title}" if title else "")
            )
            desc_parts = [f"httpx probe returned HTTP {status_code} for {url}"]
            if webserver:
                desc_parts.append(f"Server: {webserver}")
            if content_length:
                desc_parts.append(f"Size: {content_length} bytes")
            if tech:
                desc_parts.append(f"Tech: {', '.join(tech)}")

            findings.append(Finding(
                title=title_str,
                description=". ".join(desc_parts),
                severity=severity,
                tool_name=self.name,
                target=target,
                evidence=json.dumps(entry),
                metadata={
                    "url": url,
                    "status_code": status_code,
                    "content_type": content_type,
                    "content_length": content_length,
                    "title": title,
                    "tech": tech,
                    "webserver": webserver,
                    "cdn_name": cdn_name,
                    "response_time": response_time,
                },
            ))

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = len(findings) > 0 or exit_code == 0
        return result
