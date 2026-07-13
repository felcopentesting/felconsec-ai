"""Attack Chain Workflow — vulnerability chaining and exploitation path generation.
Takes validated findings and constructs multi-step exploit chains (XSS→CSRF→Account Takeover)."""
from __future__ import annotations

import logging
from typing import Any

from ..providers.base import LLMProvider

logger = logging.getLogger(__name__)

CHAIN_SYSTEM = """You are an Exploit Chain Architect. Your job:
1. Analyze validated findings for chaining opportunities
2. Build multi-step exploit chains: Step A → Step B → Impact
3. Identify missing intermediate vulnerabilities needed to complete a chain
4. Score each chain with CVSS 4.0 (considering privilege escalation)

EXAMPLE CHAINS:
- Reflected XSS (low) + Missing CSRF token (low) → Stored XSS (high)
- CORS misconfiguration (medium) + Subdomain takeover (high) → Account takeover (critical)
- SSRF (medium) + Cloud metadata accessible (medium) → AWS keys exfiltrated (critical)"""


class AttackChainWorkflow:
    """Builds and validates multi-step exploit chains from individual findings."""

    def __init__(self, provider: LLMProvider):
        self.provider = provider

    async def analyze_chains(self, target: str, findings: list[dict[str, Any]],
                             session_id: str) -> dict[str, Any]:
        """Analysis phase: identify possible chains from findings."""
        logger.info("chain analysis: target=%s findings=%d", target, len(findings))

        # Group findings by severity
        high_sev = [f for f in findings if f.get("severity") in ("critical", "high")]
        med_sev = [f for f in findings if f.get("severity") == "medium"]
        low_sev = [f for f in findings if f.get("severity") in ("low", "info")]

        findings_context = ""
        for f in findings[:15]:
            findings_context += f"[{f.get('severity','info')}] {f.get('title','')}\n  {f.get('description','')[:200]}\n"

        analysis = await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Analyze these findings from {target} for exploit chain opportunities.\n\n"
                f"High severity ({len(high_sev)}): {[f.get('title','') for f in high_sev]}\n"
                f"Medium severity ({len(med_sev)}): {[f.get('title','') for f in med_sev]}\n"
                f"Low severity ({len(low_sev)}): {[f.get('title','') for f in low_sev]}\n\n"
                f"Full contexts:\n{findings_context[:4000]}\n\n"
                f"Identify 3-5 chains where chaining low+medium findings creates high impact."
            )}],
            system_prompt=CHAIN_SYSTEM,
        )

        # AI generates specific chain descriptions
        chains = await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Based on analysis above, output exactly 5 exploit chains in JSON format:\n"
                f'[{{\"title\": "Chain name", "severity": "critical|high|medium", '
                f'"steps": ["Step 1: curl/sqlmap/nuclei command", "Step 2: ..."], '
                f'"impact": "What attacker achieves", "cvss": 9.1}}]'
                f"\n\nAnalysis:\n{analysis[:2000]}"
            )}],
            system_prompt="Output ONLY valid JSON array.",
        )

        # Try to parse JSON, return raw if not
        import json
        try:
            parsed_chains = json.loads(chains)
            if isinstance(parsed_chains, list):
                return {
                    "chains": parsed_chains,
                    "analysis": analysis,
                    "chain_count": len(parsed_chains),
                }
        except json.JSONDecodeError:
            pass

        return {"chains": [], "analysis": analysis, "chain_count": 0}

    async def generate_poc(self, chain: dict[str, Any], target: str) -> dict[str, Any]:
        """Generate a PoC script for a specific exploit chain."""
        poc = await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Generate a working PoC for this exploit chain against {target}:\n"
                f"Chain: {chain.get('title', 'Unknown')}\n"
                f"Steps: {json.dumps(chain.get('steps', []), indent=2)}\n"
                f"Impact: {chain.get('impact', '')}\n\n"
                f"Generate a Python3 script that automates these steps. "
                f"Use requests library. Include error handling and output."
            )}],
            system_prompt="Generate executable Python3 PoC code. Only the code, no explanation.",
        )

        return {
            "chain": chain,
            "target": target,
            "poc": poc,
        }
