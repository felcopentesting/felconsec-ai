"""Pre-Recon Agent — Shannon's first pipeline stage.
Passive reconnaissance: source analysis, subdomain enumeration, tech stack identification.
Does NOT make network requests — all passive."""
from __future__ import annotations

import logging
from typing import Any

from ..providers.base import LLMProvider
from ..tools.runner import ToolRunner

logger = logging.getLogger(__name__)

PRE_RECON_SYSTEM = """You are a Passive Reconnaissance Analyst. Your job:
1. Analyze the target domain/URL for public intel (no active scanning)
2. Identify DNS records, WHOIS data, subdomains
3. Determine tech stack from public info
4. Identify potential attack surface without touching the target
5. Output structured findings

CONSTRAINTS:
- Use ONLY passive tools: whois, dig
- Do NOT send any raw HTTP requests to the target
- Flag sensitive disclosures found in WHOIS or DNS
- Estimate the tech stack from whatweb fingerprinting"""


class PreReconAgent:
    """Passive recon phase: WHOIS, DNS, tech fingerprinting.
    Registers with AgentCoordinator and reports findings."""

    def __init__(self, provider: LLMProvider, tool_runner: ToolRunner):
        self.provider = provider
        self.tools = tool_runner

    async def run(self, target: str, session_id: str) -> dict[str, Any]:
        logger.info("pre_recon start: %s session=%s", target, session_id)
        findings = []
        assets = []

        # 1. WHOIS
        whois_result = await self.tools.run("whois", [], target, session_id)
        if whois_result.exit_code == 0 and whois_result.output:
            whois_summary = await self.provider.structured_chat(
                messages=[{"role": "user", "content": f"Analyze this WHOIS data for {target}:\n{whois_result.output[:3000]}\n\nList: registrar, org, country, CIDR ranges, any admin contacts exposed."}],
                system_prompt=PRE_RECON_SYSTEM,
            )
            findings.append({
                "severity": "info", "title": "WHOIS Analysis",
                "description": whois_summary,
                "tool": "whois", "phase": "pre-recon",
            })
            assets.append({"type": "whois", "value": target, "metadata": {"summary": whois_summary[:200]}})

        # 2. DNS
        dig_result = await self.tools.run("dig", ["ANY", "+noall", "+answer"], target, session_id)
        if dig_result.exit_code == 0 and dig_result.output:
            dns_summary = await self.provider.structured_chat(
                messages=[{"role": "user", "content": f"Analyze DNS records for {target}:\n{dig_result.output[:3000]}\n\nList: A/AAAA records, MX servers, TXT records (SPF, DKIM), NS servers, CNAMEs."}],
                system_prompt=PRE_RECON_SYSTEM,
            )
            findings.append({
                "severity": "info", "title": "DNS Analysis",
                "description": dns_summary,
                "tool": "dig", "phase": "pre-recon",
            })
            assets.append({"type": "dns", "value": target, "metadata": {"records": dig_result.output[:500]}})

        # 3. Tech fingerprint
        whatweb_result = await self.tools.run("whatweb", ["-a", "3"], target, session_id)
        if whatweb_result.exit_code == 0 and whatweb_result.output:
            findings.append({
                "severity": "info", "title": "Technology Stack",
                "description": whatweb_result.output[:1500],
                "tool": "whatweb", "phase": "pre-recon",
            })
            assets.append({"type": "technology", "value": target, "metadata": {"whatweb": whatweb_result.output[:500]}})

        # AI summary
        summary = await self.provider.structured_chat(
            messages=[{"role": "user", "content": f"Summarize pre-recon findings for {target}. What's the attack surface? What's immediately exposed?"}],
            system_prompt=PRE_RECON_SYSTEM,
        )

        return {
            "agent": "pre_recon",
            "findings": findings,
            "assets": assets,
            "summary": summary,
            "next_phase": "recon",
        }
