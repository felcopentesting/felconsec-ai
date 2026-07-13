"""Agent registry — factory that creates agent instances."""
from __future__ import annotations

import logging
from typing import Any

from felconsec.agents.planner.agent import PlannerAgent
from felconsec.agents.recon.agent import ReconAgent
from felconsec.agents.attack_surface.agent import AttackSurfaceAgent
from felconsec.agents.fingerprint.agent import FingerprintAgent
from felconsec.agents.auth.agent import AuthAgent
from felconsec.agents.authorization.agent import AuthorizationAgent
from felconsec.agents.browser.agent import BrowserAgent
from felconsec.agents.api_agent.agent import APIAgent
from felconsec.agents.business_logic.agent import BusinessLogicAgent
from felconsec.agents.validation.agent import ValidationAgent
from felconsec.agents.report.agent import ReportAgent

logger = logging.getLogger(__name__)

# Agent type → class mapping
AGENT_CLASSES: dict[str, type] = {
    "planner": PlannerAgent,
    "recon": ReconAgent,
    "attack_surface": AttackSurfaceAgent,
    "fingerprint": FingerprintAgent,
    "auth": AuthAgent,
    "authorization": AuthorizationAgent,
    "browser": BrowserAgent,
    "api_agent": APIAgent,
    "business_logic": BusinessLogicAgent,
    "validation": ValidationAgent,
    "report": ReportAgent,
}


def get_agent_registry() -> dict[str, type]:
    """Return the agent class registry."""
    return dict(AGENT_CLASSES)


def list_agent_types() -> list[dict[str, Any]]:
    """List all available agent types with metadata."""
    agents = []
    for name, cls in AGENT_CLASSES.items():
        agents.append({
            "name": name,
            "class": cls.__name__,
            "description": getattr(cls, "__doc__", "").strip() if cls.__doc__ else "",
        })
    return agents
