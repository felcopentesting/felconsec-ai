"""Naabu wrapper — fast port scanning (connect/syn)."""
from __future__ import annotations

import json
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("naabu") is not None
TOOL_BIN: str = shutil.which("naabu") or "naabu"


class NaabuTool(BaseTool):
    name: str = "naabu"
    description: str = "Naabu port scanner — fast SYN/CONNECT scanning with service detection"
    version: str = "2.3"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "ports": {
                "type": "string",
                "description": "Port range (e.g., '80,443,8080-9000' or 'top100')",
                "default": "top100",
            },
            "scan_type": {
                "type": "string",
                "enum": ["s", "c"],
                "description": "Scan type: 's' = SYN, 'c' = CONNECT",
                "default": "s",
            },
            "rate": {
                "type": "integer",
                "description": "Packets per second",
                "default": 1000,
            },
            "timeout": {
                "type": "integer",
                "description": "Millisecond timeout per port",
                "default": 3000,
            },
            "verify": {
                "type": "boolean",
                "description": "Verify open ports with a retest",
                "default": True,
            },
            "service_detect": {
                "type": "boolean",
                "description": "Enable service version detection via probe",
                "default": True,
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 300

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError("naabu is not installed on this host")

        ports = params.get("ports", "top100")
        scan_type = params.get("scan_type", "s")
        rate = params.get("rate", 1000)
        timeout = params.get("timeout", 3000)
        verify = params.get("verify", True)
        service_detect = params.get("service_detect", True)

        cmd = (
            f"{TOOL_BIN} -host {target} "
            f"-p {ports} "
            f"-{scan_type} "
            f"-rate {rate} "
            f"-timeout {timeout} "
        )

        if verify:
            cmd += "-verify "
        if service_detect:
            cmd += "-service-discovery -service-probes "

        # JSON output
        cmd += "-json 2>/dev/null"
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
            result.error = "No output from naabu"
            return result

        if exit_code != 0:
            result.error = raw_stderr.strip() or "naabu exited with code %d" % exit_code
            result.evidence = raw_stderr[:5000]
            return result

        findings: list[Finding] = []
        result.metadata["ports"] = []

        for line in raw_stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            port = entry.get("port", 0)
            protocol = entry.get("protocol", "tcp")
            state = entry.get("state", "open")
            service = entry.get("service", "")
            version = entry.get("version", "")
            ip = entry.get("ip", target)

            result.metadata["ports"].append(entry)

            svc_str = f" ({service}{' ' + version if version else ''})" if service else ""
            title = f"Open port {protocol.upper()}/{port}{svc_str}"

            description = f"Port {port}/{protocol} is open on {target} ({ip})"
            if service:
                description += f" running {service}"
                if version:
                    description += f" {version}"
            description += "."

            findings.append(Finding(
                title=title,
                description=description,
                severity="info",
                tool_name=self.name,
                target=target,
                evidence=json.dumps(entry),
                metadata={
                    "port": port,
                    "protocol": protocol,
                    "state": state,
                    "service": service,
                    "version": version,
                    "ip": ip,
                },
            ))

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = True
        return result
