"""Nmap wrapper — network/service discovery scanning."""
from __future__ import annotations

import json
import re
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("nmap") is not None
NMAP_BIN: str = shutil.which("nmap") or "nmap"


class NmapTool(BaseTool):
    name: str = "nmap"
    description: str = "Nmap network scanner — port discovery, service fingerprinting, OS detection"
    version: str = "7.99"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "ports": {
                "type": "string",
                "description": "Port range or list (e.g., '22-1024', '80,443,8080')",
                "default": "1-10000",
            },
            "scan_type": {
                "type": "string",
                "enum": ["-sS", "-sT", "-sV", "-A"],
                "description": "Scan type: SYN stealth, TCP connect, version detect, aggressive",
                "default": "-sS",
            },
            "scripts": {
                "type": "string",
                "description": "NSE scripts to run (comma separated, e.g., 'default,vuln')",
                "default": "",
            },
            "rate": {
                "type": "integer",
                "description": "Max parallel probe rate",
                "default": 500,
            },
            "timing": {
                "type": "string",
                "enum": ["-T2", "-T3", "-T4", "-T5"],
                "description": "Timing template (polite to insane)",
                "default": "-T4",
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 600

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError("nmap is not installed on this host")

        ports = params.get("ports", "1-10000")
        scan_type = params.get("scan_type", "-sS")
        scripts = params.get("scripts", "")
        rate = params.get("rate", 500)
        timing = params.get("timing", "-T4")

        cmd = (
            f"{NMAP_BIN} "
            f"{scan_type} "
            f"{timing} "
            f"--max-rate {rate} "
            f"-p {ports} "
            f"-oX - "
        )
        if scripts:
            cmd += f"--script {scripts} "
        # Suppress banner — XML output goes to stdout
        cmd += f"--open {target} 2>/dev/null"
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
            result.error = "No output from nmap"
            return result

        if exit_code != 0:
            result.error = raw_stderr.strip() or "nmap exited with code %d" % exit_code
            result.evidence = raw_stderr[:5000]
            return result

        # Parse XML output for nmaprun > host > ports > port
        findings: list[Finding] = []
        seen: set[str] = set()

        # Extract port/state/service info from XML via regex
        # <port protocol="tcp" portid="22"><state state="open".../>
        #   <service name="ssh" product="OpenSSH" .../></port>
        port_pattern = re.compile(
            r'<port\s+protocol="([^"]*)"\s+portid="(\d+)">.*?'
            r'<state\s+state="([^"]+)".*?/>.*?'
            r'<service\s+name="([^"]*)"(?:\s+product="([^"]*)")?(?:\s+version="([^"]*)")?.*?/>',
            re.DOTALL,
        )

        for match in port_pattern.finditer(raw_stdout):
            proto = match.group(1)
            port = match.group(2)
            state = match.group(3)
            service = match.group(4)
            product = match.group(5) or ""
            version = match.group(6) or ""

            # Skip non-open
            if state != "open":
                continue

            key = f"{proto}/{port}"
            if key in seen:
                continue
            seen.add(key)

            svc_desc = service
            if product:
                svc_desc += f" ({product}"
                if version:
                    svc_desc += f" {version}"
                svc_desc += ")"

            title = f"Open port {proto.upper()}/{port} — {svc_desc}"
            description = (
                f"Port {port}/{proto} is open on {target}. "
                f"Service: {service}"
            )
            if product:
                description += f" running {product} {version}".strip()
            description += "."

            findings.append(Finding(
                title=title,
                description=description,
                severity="info",
                tool_name=self.name,
                target=target,
                evidence=f"[{proto.upper()}] {port}: {service} {product} {version}".strip(),
                metadata={
                    "port": int(port),
                    "protocol": proto,
                    "state": state,
                    "service": service,
                    "product": product,
                    "version": version,
                },
            ))

        # OS detection
        os_match = re.search(r'<osmatch\s+name="([^"]+)"', raw_stdout)
        if os_match:
            result.metadata["os_guess"] = os_match.group(1)

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = True
        return result
