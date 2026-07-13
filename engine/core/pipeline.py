"""Pipeline orchestrator — Shannon-style multi-phase pipeline.
Coordinates parallel agent execution, state transitions, and database persistence."""
from __future__ import annotations

import asyncio
import logging
import time
from typing import Any, Callable

from .schema import PentestPhase, PipelinePhase, PipelinePhaseLiteral
from .session import SessionManager
from ..tools.runner import ToolRunner
from ..tools.parsers import get_parser

logger = logging.getLogger(__name__)

PhaseTransition = Callable[[str, str], None]  # (session_id, new_phase) -> None


class PipelineEngine:
    """State-machine driven pipeline engine. Manages the 10-step AutoRecon
    and the 5-phase pentest lifecycle. Staged after Shannon's pre-recon → recon
    → vuln-analysis → exploitation → reporting model."""

    PHASES: list[PentestPhase] = ["pre-recon", "recon", "vuln-analysis", "exploitation", "reporting"]

    PIPELINE_STEPS = [
        # Phase 1: Asset Analysis
        {"id": "whois", "name": "WHOIS Lookup", "tool": "whois", "args": [],
         "phase": PipelinePhase.ASSET_ANALYSIS, "desc": "Domain registration and netblock info", "time": 15, "skip": False},
        {"id": "dig", "name": "DNS Enumeration", "tool": "dig", "args": ["ANY", "+noall", "+answer"],
         "phase": PipelinePhase.ASSET_ANALYSIS, "desc": "DNS records, subdomains, MX, TXT", "time": 20, "skip": False},
        {"id": "whatweb", "name": "Tech Fingerprint", "tool": "whatweb", "args": ["-a", "3"],
         "phase": PipelinePhase.ASSET_ANALYSIS, "desc": "Web technologies identification", "time": 30, "skip": True},
        # Phase 2: Interface Acquisition
        {"id": "nmap-quick", "name": "Nmap Quick Scan", "tool": "nmap",
         "args": ["-sS", "-T4", "--top-ports", "1000", "-sV"],
         "phase": PipelinePhase.INTERFACE_ACQUISITION, "desc": "Fast SYN scan top 1000 ports", "time": 120, "skip": False},
        {"id": "nmap-full", "name": "Nmap Full Scan", "tool": "nmap",
         "args": ["-p-", "-sV", "-sC", "-O", "--script", "vulners"],
         "phase": PipelinePhase.INTERFACE_ACQUISITION, "desc": "All ports + vuln scripts", "time": 300, "skip": True},
        {"id": "gobuster", "name": "Directory Enum", "tool": "gobuster",
         "args": ["dir", "-w", "/usr/share/wordlists/dirb/common.txt", "-t", "50"],
         "phase": PipelinePhase.INTERFACE_ACQUISITION, "desc": "Hidden directories and endpoints", "time": 180, "skip": True},
        {"id": "ffuf", "name": "API/Path Fuzzing", "tool": "ffuf",
         "args": ["-w", "/usr/share/wordlists/dirb/common.txt", "-mc", "200,301,302,403", "-t", "50"],
         "phase": PipelinePhase.INTERFACE_ACQUISITION, "desc": "Fuzzing hidden APIs and paths", "time": 180, "skip": True},
        # Phase 3: Risk Screening
        {"id": "nikto", "name": "Nikto Web Scan", "tool": "nikto", "args": ["-h"],
         "phase": PipelinePhase.RISK_SCREENING, "desc": "Web vulnerabilities scan", "time": 300, "skip": True},
        {"id": "sslscan", "name": "SSL/TLS Analysis", "tool": "sslscan", "args": ["--no-failed"],
         "phase": PipelinePhase.RISK_SCREENING, "desc": "SSL/TLS config weaknesses", "time": 60, "skip": True},
        {"id": "wafw00f", "name": "WAF Detection", "tool": "wafw00f", "args": [],
         "phase": PipelinePhase.RISK_SCREENING, "desc": "WAF identification", "time": 30, "skip": True},
    ]

    def __init__(self, session_mgr: SessionManager, tool_runner: ToolRunner,
                 provider=None, on_transition: PhaseTransition | None = None):
        self.sessions = session_mgr
        self.tools = tool_runner
        self.provider = provider
        self.on_transition = on_transition or (lambda sid, p: None)
        self._active: dict[str, dict[str, Any]] = {}  # session_id -> state

    # ── AutoRecon Pipeline ──────────────────────────────────

    async def start_autorecon(self, session_id: str, steps_override: list[str] | None = None) -> dict[str, Any]:
        """Run the standard 10-step reconnaissance pipeline."""
        session = self.sessions.get_session(session_id)
        if not session:
            return {"error": "Session not found"}

        state = {
            "phase": "asset_analysis",
            "current_step": 0,
            "completed": [],
            "skipped": [],
            "findings": [],
            "assets": [],
            "progress": 0,
            "running": True,
            "error": None,
        }
        self._active[session_id] = state

        steps = [s for s in self.PIPELINE_STEPS
                 if not steps_override or s["id"] in steps_override]

        try:
            for i, step in enumerate(steps):
                if not state["running"]:
                    break
                state["current_step"] = i
                logger.info("pipeline step %s: %s", session_id, step["name"])

                result = await self.tools.run(
                    tool=step["tool"], args=step["args"], target=session.target,
                    session_id=session_id,
                )

                parser = get_parser(step["tool"])
                parsed = parser(result.output, session.target) if parser else {"findings": [], "assets": []}

                state["completed"].append(step["id"])
                state["findings"].extend(parsed.get("findings", []))
                state["assets"].extend(parsed.get("assets", []))
                state["progress"] = int(((i + 1) / len(steps)) * 100)

                self.sessions.save_pipeline_state(session_id, state)

        except Exception as e:
            logger.exception("pipeline %s failed", session_id)
            state["error"] = str(e)
            state["running"] = False
            self.sessions.update_status(session_id, "error")

        state["running"] = False
        if not state["error"]:
            state["phase"] = "completed"
            self.sessions.update_phase(session_id, "recon")
        self._active[session_id] = state
        return state

    async def run_phase(self, target: str, session_id: str,
                        phase: PipelinePhase, agent_fn) -> dict[str, Any]:
        """Run a single agent phase with state tracking.
        Used by AutoReconWorkflow for the 5-phase pipeline lifecycle."""
        logger.info("pipeline phase %s: session=%s target=%s", phase.value if isinstance(phase, PipelinePhase) else phase, session_id, target)

        # Initialize or update phase state
        state = self._active.get(session_id) or {
            "phase": "idle", "current_step": 0, "completed": [],
            "findings": [], "assets": [], "progress": 0, "running": True,
        }
        state["phase"] = phase.value if isinstance(phase, PipelinePhase) else phase
        self._active[session_id] = state

        try:
            result = await agent_fn()
            state["findings"].extend(result.get("findings", []))
            return result
        except Exception as e:
            logger.exception("phase %s failed: %s", phase, e)
            state["error"] = str(e)
            return {"error": str(e), "findings": []}

    def get_pipeline_state(self, session_id: str) -> dict[str, Any] | None:
        return self._active.get(session_id)

    def stop_pipeline(self, session_id: str) -> None:
        if session_id in self._active:
            self._active[session_id]["running"] = False
            self._active[session_id]["phase"] = "idle"

    def skip_step(self, session_id: str, step_id: str) -> None:
        state = self._active.get(session_id)
        if state:
            state["skipped"].append(step_id)

    # ── 5-Phase Pentest Lifecycle ───────────────────────────

    def can_transition(self, session_id: str, from_phase: PentestPhase, to_phase: PentestPhase) -> bool:
        idx_from = self.PHASES.index(from_phase) if from_phase in self.PHASES else -1
        idx_to = self.PHASES.index(to_phase) if to_phase in self.PHASES else -1
        return idx_to == idx_from + 1  # must advance one phase at a time

    async def transition_phase(self, session_id: str, to_phase: PentestPhase) -> dict[str, Any]:
        session = self.sessions.get_session(session_id)
        if not session:
            return {"error": "Session not found"}
        if not self.can_transition(session_id, session.current_phase, to_phase):
            return {"error": f"Cannot transition from {session.current_phase} to {to_phase}"}
        self.sessions.update_phase(session_id, to_phase)
        self.on_transition(session_id, to_phase)
        return {"phase": to_phase, "success": True}

    # ── Cleanup ─────────────────────────────────────────────

    def cleanup(self, session_id: str) -> None:
        self._active.pop(session_id, None)
