"""Katana wrapper — headless/non-headless web crawling for endpoint discovery."""
from __future__ import annotations

import json
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("katana") is not None
TOOL_BIN: str = shutil.which("katana") or "katana"


class KatanaTool(BaseTool):
    name: str = "katana"
    description: str = "Katana web crawler — endpoint discovery, parameter enumeration, JavaScript extraction"
    version: str = "1.1"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "headless": {
                "type": "boolean",
                "description": "Use headless browser for crawling JS-heavy pages",
                "default": False,
            },
            "depth": {
                "type": "integer",
                "description": "Maximum crawl depth",
                "default": 3,
            },
            "delay": {
                "type": "integer",
                "description": "Delay in seconds between requests",
                "default": 0,
            },
            "rate_limit": {
                "type": "integer",
                "description": "Max requests per second",
                "default": 50,
            },
            "scope": {
                "type": "string",
                "enum": ["strict", "subdomain", "same-domain"],
                "description": "Crawl scope",
                "default": "strict",
            },
            "known_files": {
                "type": "string",
                "description": "Known files to check (comma-separated, e.g., 'robots.txt,sitemap.xml')",
                "default": "",
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 600

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError("katana is not installed on this host")

        depth = params.get("depth", 3)
        delay = params.get("delay", 0)
        rate_limit = params.get("rate_limit", 50)
        scope = params.get("scope", "strict")
        headless = params.get("headless", False)

        cmd = (
            f"{TOOL_BIN} -u {target} "
            f"-d {depth} "
            f"-rl {rate_limit} "
            f"-jc "  # JSON output compact
        )

        if headless:
            cmd += "-headless "

        if delay > 0:
            cmd += f"-delay {delay} "

        cmd += f"-scope {scope} "

        known_files = params.get("known_files", "")
        if known_files:
            cmd += f"-kf {known_files} "

        cmd += "2>/dev/null"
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
            result.error = "No output from katana"
            return result

        if exit_code != 0:
            result.error = raw_stderr.strip() or "katana exited with code %d" % exit_code
            result.evidence = raw_stderr[:5000]
            return result

        findings: list[Finding] = []
        result.metadata["endpoints"] = []
        seen_urls: set[str] = set()

        for line in raw_stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue

            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                # Plain URL line
                url = line
                entry = {"url": url}

            url = entry.get("url", "")
            if not url or url in seen_urls:
                continue
            seen_urls.add(url)

            source = entry.get("source", "")
            tech = entry.get("tech", []) or []
            method = entry.get("method", "GET")
            endpoint_params = entry.get("parameters", []) or []
            status_code = entry.get("status_code", 0)

            endpoint_info = {
                "url": url,
                "source": source,
                "method": method,
                "status_code": status_code,
            }
            if tech:
                endpoint_info["tech"] = tech
            if endpoint_params:
                endpoint_info["parameters"] = endpoint_params
            result.metadata["endpoints"].append(endpoint_info)

            # Flag interesting endpoints
            severity = "info"
            tags = []
            if status_code and status_code >= 500:
                severity = "medium"
                tags.append("server-error")
            elif status_code and status_code >= 403:
                severity = "low"
                tags.append("forbidden")
            elif url.endswith((".js", ".json", ".xml", ".yaml", ".yml", ".env", ".git")):
                severity = "low"
                tags.append("sensitive-extension")

            desc_parts = [f"Katana discovered endpoint: {url}"]
            if source:
                desc_parts.append(f"Found via: {source}")
            if method != "GET":
                desc_parts.append(f"Method: {method}")
            if endpoint_params:
                desc_parts.append(f"Parameters: {','.join(endpoint_params)}")

            findings.append(Finding(
                title=f"[{method}] {url}" + (f" [{status_code}]" if status_code else ""),
                description=" — ".join(desc_parts),
                severity=severity,
                tool_name=self.name,
                target=target,
                evidence=json.dumps(entry),
                metadata=endpoint_info,
            ))

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = exit_code == 0
        return result
