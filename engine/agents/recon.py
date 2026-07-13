"""Recon Agent — Shannon's second stage.
Active scanning: port scanning, service enumeration, directory discovery, WAF detection.
Runs the 10-step AutoRecon pipeline with AI-driven analysis of results."""
from __future__ import annotations

import logging
from typing import Any

from ..providers.base import LLMProvider
from ..tools.runner import ToolRunner

logger = logging.getLogger(__name__)

RECON_SYSTEM = """You are a Reconnaissance Analyst. Your job:
1. Execute active scanning within scope
2. Identify: open ports, services, directories, WAF
3. Look for: admin panels, API endpoints, version disclosures, default creds
4. Rate findings by severity: info < low < medium < high < critical
5. Output structured findings with reproducible evidence

RULES:
- Always use the target as-is, no path modifications
- Report misconfigurations (directory listing, default pages, outdated versions)
- Flag anything that looks like an API endpoint or hidden functionality"""


class ReconAgent:
    """Active reconnaissance: nmap, gobuster, ffuf, nikto, sslscan, wafw00f."""

    def __init__(self, provider: LLMProvider, tool_runner: ToolRunner):
        self.provider = provider
        self.tools = tool_runner

    async def run(self, target: str, session_id: str,
                  steps: list[str] | None = None) -> dict[str, Any]:
        logger.info("recon start: %s session=%s", target, session_id)
        findings = []
        assets = []

        pipeline_steps = steps or [
            "nmap-quick", "gobuster", "ffuf", "nikto", "sslscan", "wafw00f"
        ]

        step_map = {
            "nmap-quick": ("nmap", ["-sS", "-T4", "--top-ports", "1000", "-sV"]),
            "nmap-full": ("nmap", ["-p-", "-sV", "-sC", "-O", "--script", "vulners"]),
            "gobuster": ("gobuster", ["dir", "-w", "/usr/share/wordlists/dirb/common.txt", "-t", "50"]),
            "ffuf": ("ffuf", ["-w", "/usr/share/wordlists/dirb/common.txt", "-mc", "200,301,302,403", "-t", "50"]),
            "nikto": ("nikto", ["-h"]),
            "sslscan": ("sslscan", ["--no-failed"]),
            "wafw00f": ("wafw00f", []),
        }

        for step in pipeline_steps:
            spec = step_map.get(step)
            if not spec:
                continue

            tool, args = spec
            result = await self.tools.run(tool, args, target, session_id)

            if result.exit_code == 0 and result.output:
                # AI analysis of tool output for smart finding extraction
                analysis = await self.provider.structured_chat(
                    messages=[{"role": "user", "content": (
                        f"Analyze this {tool} output from scanning {target}. "
                        f"Extract findings with severity, CVE numbers if any, "
                        f"misconfigurations, interesting endpoints, and version info:\n\n"
                        f"{result.output[:4000]}"
                    )}],
                    system_prompt=RECON_SYSTEM,
                )
                findings.append({
                    "severity": "info", "title": f"{tool.upper()} Scan",
                    "description": analysis,
                    "evidence": result.output[:1000],
                    "tool": tool, "phase": "recon",
                })

            # Always collect ports/assets from structured parser
            from ..tools.parsers import get_parser
            parser = get_parser(tool)
            if parser:
                parsed = parser(result.output, target)
                findings.extend(parsed["findings"])
                assets.extend(parsed["assets"])

        # AI synthesis of all recon data
        combined = "\n".join(f.get("description", "") for f in findings)
        synthesis = await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Synthesize all recon findings for {target}. "
                f"Summarize attack surface, prioritize interesting findings, "
                f"suggest next steps for vulnerability analysis:\n\n{combined[:5000]}"
            )}],
            system_prompt=RECON_SYSTEM,
        )

        return {
            "agent": "recon",
            "findings": findings,
            "assets": assets,
            "summary": synthesis,
            "next_phase": "vuln-analysis",
        }
