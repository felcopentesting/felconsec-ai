"""Amass wrapper — thorough subdomain enumeration with ASN/network mapping."""
from __future__ import annotations

import json
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("amass") is not None
TOOL_BIN: str = shutil.which("amass") or "amass"

# amass subcommands: enum (enumerate), intel (OSINT gathering), track (track domains)
AMASS_MODE_ENUM = "enum"
AMASS_MODE_INTEL = "intel"


class AmassTool(BaseTool):
    name: str = "amass"
    description: str = "Amass — in-depth subdomain enumeration with ASN mapping, network graph, and passive/active sources"
    version: str = "4.2"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "mode": {
                "type": "string",
                "enum": ["enum", "intel"],
                "description": "enum = subdomain enumeration, intel = ASN/domain OSINT gathering",
                "default": "enum",
            },
            "passive": {
                "type": "boolean",
                "description": "Passive mode only (no DNS brute forcing)",
                "default": True,
            },
            "active": {
                "type": "boolean",
                "description": "Enable active enumeration methods (DNS brute force + zone transfer)",
                "default": False,
            },
            "sources": {
                "type": "string",
                "description": "Comma-separated source list",
                "default": "",
            },
            "max_depth": {
                "type": "integer",
                "description": "Maximum enumeration depth (1 = no recursion)",
                "default": 3,
            },
            "timeout": {
                "type": "integer",
                "description": "Enumeration timeout in minutes",
                "default": 30,
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 1200

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError("amass is not installed on this host")

        mode = params.get("mode", "enum")
        passive = params.get("passive", True)
        active = params.get("active", False)
        sources = params.get("sources", "")
        max_depth = params.get("max_depth", 3)
        timeout = params.get("timeout", 30)

        if mode == AMASS_MODE_INTEL:
            # OSINT: whois, reverse DNS, ASN lookup
            cmd = f"{TOOL_BIN} {AMASS_MODE_INTEL} -whois -d {target}"
        else:
            cmd = f"{TOOL_BIN} {AMASS_MODE_ENUM} -d {target} -json"

            if passive:
                cmd += " -passive"
            if active:
                cmd += " -active"
            if sources:
                cmd += f" -config sources {sources}"

            cmd += f" -max-depth {max_depth} -timeout {timeout}"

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
            result.error = "No output from amass"
            return result

        if exit_code != 0:
            result.error = raw_stderr.strip() or "amass exited with code %d" % exit_code
            result.evidence = raw_stderr[:5000]
            return result

        mode = (params or {}).get("mode", "enum")
        findings: list[Finding] = []
        result.metadata["subdomains"] = []
        seen: set[str] = set()

        if mode == AMASS_MODE_INTEL:
            # Intel mode returns plain text
            result.evidence = raw_stdout[:10000]
            result.success = True
            return result

        for line in raw_stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            name = entry.get("name", "")
            if not name or name in seen:
                continue
            seen.add(name)

            domain = entry.get("domain", target)
            addresses = entry.get("addresses", []) or []
            resolved_ips = [a.get("ip", "") for a in addresses if a.get("ip")]
            asns = list({a.get("asn", 0) for a in addresses if a.get("asn")})

            result.metadata["subdomains"].append({
                "name": name,
                "domain": domain,
                "resolved_ips": resolved_ips,
                "asns": asns,
            })

            desc_parts = [f"Subdomain discovered: {name}"]
            if resolved_ips:
                desc_parts.append(f"Resolved to {', '.join(resolved_ips)}")
            if asns:
                desc_parts.append(f"ASN: {', '.join(map(str, asns))}")

            findings.append(Finding(
                title=f"Subdomain: {name}",
                description=" — ".join(desc_parts),
                severity="info",
                tool_name=self.name,
                target=target,
                evidence=json.dumps(entry),
                metadata={
                    "name": name,
                    "domain": domain,
                    "addresses": addresses,
                    "resolved_ips": resolved_ips,
                    "asns": asns,
                },
            ))

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = True
        return result
