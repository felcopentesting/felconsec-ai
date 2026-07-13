"""AgentRegistry — manages configured agents and their model assignments.

Each agent entry stores its model, provider, enabled state, and system
prompt.  The registry persists to ``~/.penkimi/agent_config.json`` and
can query ``MCPClient`` for available models when assigning models to
agents.

Agents managed:
  - ``browser_agent``   — headless browser automation (Playwright)
  - ``api_agent``       — REST/GraphQL API testing
  - ``code_agent``      — static analysis / Semgrep scanning
  - ``proxy_agent``     — HTTP intercept proxy (mitmproxy)
  - ``reporter_agent``  — findings aggregation and report generation
  - ``recon_agent``     — passive and active reconnaissance
  - ``exploit_agent``   — exploitation and post-exploitation
"""
from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

CONFIG_PATH = Path.home() / ".penkimi" / "agent_config.json"

# Default system prompts for each agent
_DEFAULT_PROMPTS: dict[str, str] = {
    "browser_agent": (
        "You are a browser automation specialist. Use Playwright to navigate, "
        "interact with, and extract data from web applications. Prioritize "
        "JavaScript-rendered content and single-page applications."
    ),
    "api_agent": (
        "You are an API security tester. Probe REST and GraphQL endpoints for "
        "authentication flaws, injection vulnerabilities, rate-limiting issues, "
        "and information disclosure."
    ),
    "code_agent": (
        "You are a static analysis expert. Run Semgrep rules against source code "
        "to find security vulnerabilities, hardcoded secrets, and logic flaws."
    ),
    "proxy_agent": (
        "You are an HTTP interception specialist. Capture, inspect, and modify "
        "traffic flowing through the proxy to test authentication, session "
        "management, and input validation."
    ),
    "reporter_agent": (
        "You are a technical report writer. Aggregate findings from all agents, "
        "correlate evidence, assess risk, and produce structured penetration "
        "test reports with executive summaries and remediation guidance."
    ),
    "recon_agent": (
        "You are a reconnaissance expert. Use passive (WHOIS, DNS, search engine) "
        "and active (Nmap, httpx, katana) techniques to map the target's attack "
        "surface. Discover subdomains, open ports, technologies, and hidden endpoints."
    ),
    "exploit_agent": (
        "You are an exploitation specialist. Chain vulnerabilities discovered by "
        "other agents to demonstrate impact. Use Metasploit, custom payloads, and "
        "manual techniques with explicit authorization only."
    ),
}

# Default agent configurations
_DEFAULT_AGENTS: list[dict[str, Any]] = [
    {"id": "browser_agent", "name": "BrowserAgent", "model": "ollama/llama3.1:8b",
     "provider": "ollama", "enabled": True,
     "system_prompt": _DEFAULT_PROMPTS["browser_agent"]},
    {"id": "api_agent", "name": "APIAgent", "model": "ollama/llama3.1:8b",
     "provider": "ollama", "enabled": True,
     "system_prompt": _DEFAULT_PROMPTS["api_agent"]},
    {"id": "code_agent", "name": "CodeAgent", "model": "ollama/qwen2.5:7b",
     "provider": "ollama", "enabled": True,
     "system_prompt": _DEFAULT_PROMPTS["code_agent"]},
    {"id": "proxy_agent", "name": "ProxyAgent", "model": "ollama/llama3.1:8b",
     "provider": "ollama", "enabled": False,
     "system_prompt": _DEFAULT_PROMPTS["proxy_agent"]},
    {"id": "reporter_agent", "name": "ReporterAgent", "model": "ollama/qwen2.5:7b",
     "provider": "ollama", "enabled": True,
     "system_prompt": _DEFAULT_PROMPTS["reporter_agent"]},
    {"id": "recon_agent", "name": "ReconAgent", "model": "ollama/llama3.1:8b",
     "provider": "ollama", "enabled": True,
     "system_prompt": _DEFAULT_PROMPTS["recon_agent"]},
    {"id": "exploit_agent", "name": "ExploitAgent", "model": "ollama/qwen2.5:7b",
     "provider": "ollama", "enabled": False,
     "system_prompt": _DEFAULT_PROMPTS["exploit_agent"]},
]


@dataclass
class AgentEntry:
    """A single agent configuration entry."""
    id: str
    name: str
    model: str
    provider: str
    enabled: bool = True
    system_prompt: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class AgentRegistry:
    """Manages PenKimi agents with their model assignments.

    Provides CRUD operations for agent config, persists to JSON, and
    can query ``MCPClient`` for available model lists to help with
    assignment decisions.

    Usage::

        registry = AgentRegistry()
        registry.load()
        all_configs = registry.get_all()
        models = registry.get_models_for_agent("recon_agent")
        registry.set_agent_model("recon_agent", "ollama/qwen2.5:7b", "ollama")
        registry.save()
    """

    def __init__(self, config_path: str | Path | None = None):
        self.config_path = Path(config_path) if config_path else CONFIG_PATH
        self._agents: list[dict[str, Any]] = []

        # Lazy import to avoid circular deps
        self._mcp_client = None

    @property
    def _mcp(self):
        """Lazy MCPClient accessor."""
        if self._mcp_client is None:
            from .client import MCPClient
            self._mcp_client = MCPClient()
        return self._mcp_client

    # ── Persistence ─────────────────────────────────────────────────

    def load(self) -> list[dict[str, Any]]:
        """Load agent config from ``~/.penkimi/agent_config.json``.

        If the file doesn't exist, initializes with default agents and
        writes it.
        """
        if self.config_path.exists():
            try:
                data = json.loads(self.config_path.read_text())
                self._agents = data.get("agents", [])
                logger.info("Loaded %d agents from %s", len(self._agents), self.config_path)
            except (json.JSONDecodeError, OSError) as e:
                logger.warning("Failed to load agent config, using defaults: %s", e)
                self._agents = list(_DEFAULT_AGENTS)
        else:
            logger.info("No agent config found at %s, initializing defaults", self.config_path)
            self._agents = list(_DEFAULT_AGENTS)
            self.save()

        return self.get_all()

    def save(self) -> bool:
        """Persist the current agent configuration to disk.

        Returns:
            True if saved successfully, False on error.
        """
        try:
            self.config_path.parent.mkdir(parents=True, exist_ok=True)
            data = {
                "version": "1.0",
                "agents": self._agents,
                "agent_defaults": {a["id"]: _DEFAULT_PROMPTS.get(a["id"], "")
                                   for a in _DEFAULT_AGENTS},
            }
            self.config_path.write_text(json.dumps(data, indent=2))
            logger.info("Saved %d agents to %s", len(self._agents), self.config_path)
            return True
        except OSError as e:
            logger.error("Failed to save agent config: %s", e)
            return False

    # ── Agent Queries ───────────────────────────────────────────────

    def get_all(self) -> list[dict[str, Any]]:
        """Return all agent configurations as a list of dicts."""
        return list(self._agents)

    def get_agent(self, agent_id: str) -> dict[str, Any] | None:
        """Get a single agent configuration by ID."""
        for agent in self._agents:
            if agent.get("id") == agent_id:
                return dict(agent)
        return None

    def add_agent(self, agent_id: str, name: str, model: str,
                  provider: str, enabled: bool = True,
                  system_prompt: str = "") -> bool:
        """Add a new agent to the registry.

        Returns:
            True if added, False if the agent already exists.
        """
        if self.get_agent(agent_id):
            logger.warning("Agent %s already exists", agent_id)
            return False

        entry = {
            "id": agent_id,
            "name": name,
            "model": model,
            "provider": provider,
            "enabled": enabled,
            "system_prompt": system_prompt or _DEFAULT_PROMPTS.get(agent_id, ""),
        }
        self._agents.append(entry)
        return True

    def remove_agent(self, agent_id: str) -> bool:
        """Remove an agent from the registry.

        Returns:
            True if removed, False if not found.
        """
        initial_len = len(self._agents)
        self._agents = [a for a in self._agents if a.get("id") != agent_id]
        return len(self._agents) < initial_len

    # ── Model Assignment ────────────────────────────────────────────

    async def get_models_for_agent(self, agent_id: str) -> list[dict[str, Any]]:
        """Return available models from MCP client for a specific agent.

        Falls back to local model list if MCP servers are unreachable.
        """
        try:
            models = await self._mcp.list_available_models()
            return models
        except Exception as e:
            logger.warning("MCP model fetch failed for agent %s: %s", agent_id, e)
            from .client import _FALLBACK_MODELS
            return list(_FALLBACK_MODELS)

    async def set_agent_model(self, agent_id: str, model_name: str, provider: str) -> bool:
        """Update an agent's model assignment and persist.

        Args:
            agent_id: The agent's identifier.
            model_name: Full model identifier (e.g., ``ollama/llama3.1:8b``).
            provider: Provider name (e.g., ``ollama``, ``hermes``, ``groq``).

        Returns:
            True if updated, False if agent not found.
        """
        for agent in self._agents:
            if agent.get("id") == agent_id:
                old_model = agent.get("model")
                agent["model"] = model_name
                agent["provider"] = provider
                logger.info("Agent %s: model %s -> %s (provider: %s)",
                            agent_id, old_model, model_name, provider)
                self.save()
                return True
        logger.warning("Cannot update model: agent %s not found", agent_id)
        return False

    def toggle_agent(self, agent_id: str, enabled: bool | None = None) -> bool | None:
        """Toggle an agent's enabled state.

        Returns the new enabled state, or None if agent not found.
        """
        for agent in self._agents:
            if agent.get("id") == agent_id:
                if enabled is not None:
                    agent["enabled"] = enabled
                else:
                    agent["enabled"] = not agent.get("enabled", True)
                logger.info("Agent %s enabled=%s", agent_id, agent["enabled"])
                self.save()
                return agent["enabled"]
        return None

    # ── Dashboard API ───────────────────────────────────────────────

    def to_dashboard_dict(self) -> dict[str, Any]:
        """Return a full snapshot for the dashboard API — agent configs,
        enabled counts, and model assignments.

        This is the primary method consumed by the web dashboard.
        """
        enabled_agents = [a for a in self._agents if a.get("enabled", False)]
        disabled_agents = [a for a in self._agents if not a.get("enabled", False)]
        models_in_use = {a.get("model") for a in self._agents if a.get("enabled")}
        providers_in_use = {a.get("provider") for a in self._agents if a.get("enabled")}

        return {
            "total_agents": len(self._agents),
            "enabled_count": len(enabled_agents),
            "disabled_count": len(disabled_agents),
            "agents": self._agents,
            "enabled_agents": enabled_agents,
            "disabled_agents": disabled_agents,
            "models_in_use": sorted(models_in_use),
            "providers_in_use": sorted(providers_in_use),
            "config_path": str(self.config_path),
        }

    # ── Reset ───────────────────────────────────────────────────────

    def reset_to_defaults(self):
        """Reset all agents to factory defaults."""
        self._agents = list(_DEFAULT_AGENTS)
        self.save()
        logger.info("Agent registry reset to defaults")
