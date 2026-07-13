"""AutoRecon Workflow — upgraded version of the existing 10-step Electron pipeline.
Runs sequentially through recon tools with AI-driven analysis between each step."""
from __future__ import annotations

import asyncio
import logging
from typing import Any

from ..core.schema import PipelinePhase
from ..agents import PreReconAgent, ReconAgent, VulnAnalysisAgent, ExploitAgent, ReportingAgent
from ..providers.base import LLMProvider
from ..tools.runner import ToolRunner

logger = logging.getLogger(__name__)

# The original Electron 10-step pipeline order
ORIGINAL_STEPS = [
    "whois", "dig", "whatweb",          # pre-recon
    "nmap-quick", "gobuster", "ffuf",   # recon scanning
    "nikto",                             # web vuln scan
    "sslscan", "wafw00f",                # security checks
]


class AutoReconWorkflow:
    """Upgraded Shannon-style pipeline that replaces the original 10-step Electron pipeline.
    
    Architecture:
    - PreReconAgent → ReconAgent → VulnAnalysisAgent → ExploitAgent → ReportingAgent
    - Each agent gets AI analysis via local LLM (Ollama/Hermes)
    - Results persisted to session database
    - Compatible with the original Electron IPC interface"""

    def __init__(self, provider: LLMProvider, tool_runner: ToolRunner):
        self.pre_recon = PreReconAgent(provider, tool_runner)
        self.recon = ReconAgent(provider, tool_runner)
        self.vuln_analysis = VulnAnalysisAgent(provider, tool_runner)
        self.exploit = ExploitAgent(provider, tool_runner)
        self.reporting = ReportingAgent(provider)

    async def run(self, target: str, session_id: str,
                  enable_exploitation: bool = False) -> dict[str, Any]:
        """Run the full pipeline. Returns comprehensive results dict."""
        logger.info("autorecon pipeline start: target=%s session=%s", target, session_id)

        # Phase 1: Passive pre-recon
        pre_recon_result = await self.pre_recon.run(target, session_id)

        # Phase 2: Active recon (parallel substeps preserved from original)
        recon_result = await self.recon.run(target, session_id, steps=ORIGINAL_STEPS)

        # Phase 3: Vulnerability analysis
        all_findings = recon_result.get("findings", []) + pre_recon_result.get("findings", [])
        vuln_result = await self.vuln_analysis.run(target, session_id, {"findings": all_findings})
        all_findings.extend(vuln_result.get("findings", []))

        # Phase 4: Exploitation (optional)
        exploit_result = {"exploited": [], "failed": [], "summary": "Skipped"}
        if enable_exploitation:
            exploit_result = await self.exploit.run(target, session_id, all_findings)

        # Phase 5: Reporting
        report_result = await self.reporting.run(target, session_id, all_findings, exploit_result)

        return {
            "target": target,
            "session_id": session_id,
            "phases": {
                "pre_recon": pre_recon_result,
                "recon": recon_result,
                "vuln_analysis": vuln_result,
                "exploitation": exploit_result,
                "reporting": report_result,
            },
            "summary": report_result.get("executive_summary", ""),
        }

    async def run_step(self, target: str, session_id: str, step_name: str) -> dict[str, Any]:
        """Run a single step (compatible with original Electron step-based execution)."""
        step_pipeline = ORIGINAL_STEPS
        if step_name == "whois":
            result = await self.pre_recon.run(target, session_id)
        elif step_name == "dig":
            result = await self.pre_recon.run(target, session_id)
        elif step_name == "whatweb":
            result = await self.pre_recon.run(target, session_id)
        elif step_name in step_pipeline:
            result = await self.recon.run(target, session_id, steps=[step_name])
        else:
            result = {"summary": f"Unknown step: {step_name}", "findings": []}
        return result
