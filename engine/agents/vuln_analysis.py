"""Vulnerability Analysis Agent — Shannon's parallel stage.
Runs specialized sub-agents for: injection, XSS, SSRF, auth, authz, SSRF, cache deception.
Parallel execution of focused vulnerability probes."""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from ..providers.base import LLMProvider
from ..tools.runner import ToolRunner

logger = logging.getLogger(__name__)

VULN_SYSTEM = """You are a Vulnerability Analysis Specialist. Your job:
1. Analyze recon data to identify vulnerability classes
2. Design targeted test cases for each class
3. Recommend specific tool commands with precise arguments
4. Classify findings with CVSS 4.0 scoring

VULNERABILITY CLASSES:
- Injection: SQLi, NoSQLi, Command Injection, SSTI, LDAP
- XSS: Reflected, Stored, DOM-based, mXSS
- SSRF: Blind, Semi-blind, Full
- Auth: Broken auth, MFA bypass, JWT issues, session reuse
- AuthZ: IDOR, privilege escalation, forced browsing
- SSRF: Internal port scan, cloud metadata, SSRF via other protocols
- Cache: Cache poisoning, cache deception
- Logic: Race conditions, business logic flaws, rate limiting"""


class VulnAnalysisAgent:
    """Orchestrates parallel vulnerability analysis agents.
    Each class gets a focused AI analysis pass with tool validation."""

    def __init__(self, provider: LLMProvider, tool_runner: ToolRunner):
        self.provider = provider
        self.tools = tool_runner

    async def run(self, target: str, session_id: str,
                  recon_data: dict[str, Any] | None = None) -> dict[str, Any]:
        logger.info("vuln_analysis start: %s session=%s", target, session_id)
        findings = []

        # Parallel analysis of vulnerability classes
        vuln_classes = [
            "SQL Injection & NoSQL Injection",
            "Cross-Site Scripting (XSS)",
            "Server-Side Request Forgery (SSRF)",
            "Authentication & Session Issues",
            "Authorization & IDOR",
            "Cache Attacks (Poisoning / Deception)",
            "Business Logic & Race Conditions",
        ]

        async def analyze_vuln_class(vuln_class: str) -> list[dict]:
            analysis = await self.provider.structured_chat(
                messages=[{"role": "user", "content": (
                    f"Given target {target}, analyze for {vuln_class} vulnerabilities.\n\n"
                    f"Recon data: {recon_data if recon_data else 'none yet'}\n\n"
                    f"Provide:\n"
                    f"1. Is this vulnerability class likely applicable?\n"
                    f"2. Specific test commands (nmap, curl, nuclei, sqlmap, etc.)\n"
                    f"3. Expected signs of vulnerability\n"
                    f"4. CVSS 4.0 impact scoring if confirmed"
                )}],
                system_prompt=VULN_SYSTEM,
            )

            # Run nuclei template scan if available for this class
            probe_results = []
            if vuln_class in ("SQL Injection & NoSQL Injection", "Cross-Site Scripting (XSS)"):
                nuclei_result = await self.tools.run("nuclei", ["-json", "-severity", "high,critical"], target, session_id)
                if nuclei_result.exit_code == 0 and nuclei_result.output:
                    from ..tools.parsers import parse_nuclei
                    parsed = parse_nuclei(nuclei_result.output, target)
                    probe_results = parsed["findings"]

            return [{
                "severity": "info",
                "title": vuln_class,
                "description": analysis,
                "tool": "ai_analysis",
                "phase": "vuln-analysis",
            }] + probe_results

        # Run 3 parallel at a time (Strix-style concurrency control)
        sem = asyncio.Semaphore(3)

        async def bounded_analyze(cls_name: str) -> list[dict]:
            async with sem:
                return await analyze_vuln_class(cls_name)

        tasks = [bounded_analyze(vc) for vc in vuln_classes]
        results = await asyncio.gather(*tasks)
        for r in results:
            findings.extend(r)

        # Nuclear option: run full nuclei scan if available
        nuclei_scan = await self.tools.run("nuclei", ["-json"], target, session_id)
        if nuclei_scan.exit_code == 0 and nuclei_scan.output:
            from ..tools.parsers import parse_nuclei
            parsed = parse_nuclei(nuclei_scan.output, target)
            findings.extend(parsed["findings"])

        # Priority sort
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        findings.sort(key=lambda f: severity_order.get(f["severity"], 5))

        summary = await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Synthesize all vulnerability analysis findings for {target}. "
                f"{len(findings)} potential issues found. "
                f"Which 3-5 are most critical and should be exploited first?\n\n"
                + "\n".join(f"[{f.get('severity','info')}] {f['title'][:80]}" for f in findings[:20])
            )}],
            system_prompt=VULN_SYSTEM,
        )

        return {
            "agent": "vuln_analysis",
            "findings": findings,
            "summary": summary,
            "next_phase": "exploitation",
        }
