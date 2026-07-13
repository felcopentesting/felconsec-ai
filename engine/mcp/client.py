"""MCPClient — connects to OpenCode and Hermes Agent MCP servers.

Discovers available LLM models and agent configurations from:
1. **OpenCode CLI** via stdio MCP transport (subprocess)
2. **Hermes Agent** via HTTP MCP transport (HTTPS SSE)
3. **Local config fallback** — ``~/.penkimi/mcp_config.json`` when remote
   servers are unreachable

Usage::

    client = MCPClient()
    models = await client.list_available_models()
    agents = await client.list_available_agents()
    cfg = await client.get_model_config("ollama/llama3.1:8b")
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
from pathlib import Path
from typing import Any

from .schema import MCPRequest, MCPResponse

logger = logging.getLogger(__name__)

# Default paths and URLs
OPENCODE_MCP_CMD = os.environ.get("OPENCODE_MCP_CMD", "opencode mcp")
HERMES_MCP_URL = os.environ.get("HERMES_MCP_URL", "http://localhost:8642/mcp")
LOCAL_CONFIG_PATH = os.path.expanduser("~/.penkimi/mcp_config.json")

# Local fallback model registry
_FALLBACK_MODELS: list[dict[str, Any]] = [
    {"name": "ollama/llama3.1:8b", "provider": "ollama", "url": "http://localhost:11434/v1", "params": {"temperature": 0.3, "max_tokens": 4096}},
    {"name": "ollama/qwen2.5:7b", "provider": "ollama", "url": "http://localhost:11434/v1", "params": {"temperature": 0.3, "max_tokens": 4096}},
    {"name": "ollama/phi3:mini", "provider": "ollama", "url": "http://localhost:11434/v1", "params": {"temperature": 0.3, "max_tokens": 4096}},
    {"name": "hermes/hermes-3-llama-3.1:8b", "provider": "hermes", "url": "http://localhost:8642/v1", "params": {"temperature": 0.3, "max_tokens": 4096}},
    {"name": "groq/llama3-70b-8192", "provider": "groq", "url": "https://api.groq.com/openai/v1", "params": {"temperature": 0.3, "max_tokens": 8192}},
]

_FALLBACK_AGENTS: list[dict[str, Any]] = [
    {"id": "browser_agent", "name": "BrowserAgent", "model": "ollama/llama3.1:8b", "provider": "ollama", "enabled": True},
    {"id": "api_agent", "name": "APIAgent", "model": "ollama/llama3.1:8b", "provider": "ollama", "enabled": True},
    {"id": "code_agent", "name": "CodeAgent", "model": "ollama/qwen2.5:7b", "provider": "ollama", "enabled": True},
    {"id": "proxy_agent", "name": "ProxyAgent", "model": "ollama/llama3.1:8b", "provider": "ollama", "enabled": False},
    {"id": "reporter_agent", "name": "ReporterAgent", "model": "ollama/qwen2.5:7b", "provider": "ollama", "enabled": True},
    {"id": "recon_agent", "name": "ReconAgent", "model": "ollama/llama3.1:8b", "provider": "ollama", "enabled": True},
    {"id": "exploit_agent", "name": "ExploitAgent", "model": "ollama/qwen2.5:7b", "provider": "ollama", "enabled": False},
]


class MCPClient:
    """MCP client that can connect to OpenCode or Hermes Agent MCP servers.

    Supports two transport modes:
    - **stdio**: spawns a subprocess (OpenCode CLI) with JSON-RPC over stdin/stdout
    - **HTTP**: connects to a remote MCP server via SSE + POST messages

    Falls back to a local config file (``~/.penkimi/mcp_config.json``) when
    remote servers are unreachable, so the dashboard always has data.
    """

    def __init__(self):
        self._proc: subprocess.Popen | None = None
        self._proc_lock = asyncio.Lock()
        self._http_client: Any | None = None  # httpx.AsyncClient
        self._connected = False
        self._mode: str | None = None  # "stdio" | "http"
        self._server_url: str = ""
        self._api_key: str = ""
        self._initialized = False

        # Cache for model/agent lists
        self._models_cache: list[dict[str, Any]] = []
        self._agents_cache: list[dict[str, Any]] = []
        self._cache_expiry: float = 0.0
        self._cache_ttl = 30.0  # seconds

    # ── Connection Management ───────────────────────────────────────

    async def connect_stdio(self, command: str | None = None) -> bool:
        """Launch a subprocess in MCP stdio mode (e.g., OpenCode CLI).

        Args:
            command: Shell command to launch (default: ``OPENCODE_MCP_CMD`` env var).

        Returns:
            True if the subprocess started and responded to initialize.
        """
        cmd = command or OPENCODE_MCP_CMD
        if not cmd:
            logger.warning("No MCP stdio command configured — use OPENCODE_MCP_CMD env var")
            return False

        async with self._proc_lock:
            if self._proc is not None:
                await self._close_proc()

            try:
                self._proc = await asyncio.create_subprocess_shell(
                    cmd,
                    stdin=asyncio.subprocess.PIPE,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                )
            except Exception as e:
                logger.error("Failed to launch MCP stdio: %s", e)
                self._proc = None
                return False

        self._mode = "stdio"

        # Send initialize
        init_req = MCPRequest(method="initialize", params={
            "protocolVersion": "2025-03-26",
            "capabilities": {"tools": {}, "resources": {}},
            "clientInfo": {"name": "penkimi-mcp-client", "version": "1.0.0"},
        }, id=1)

        try:
            resp = await self._stdio_send(init_req)
            if resp and not resp.is_error():
                self._initialized = True
                self._connected = True
                logger.info("MCP stdio connected: %s", cmd)
                return True
            else:
                err = resp.error if resp else "no response"
                logger.warning("MCP stdio initialize failed: %s", err)
                await self._close_proc()
                return False
        except Exception as e:
            logger.error("MCP stdio error: %s", e)
            await self._close_proc()
            return False

    async def _stdio_send(self, request: MCPRequest, timeout: float = 15.0) -> MCPResponse | None:
        """Send a JSON-RPC request via stdio and read the response line."""
        if not self._proc or not self._proc.stdin or not self._proc.stdout:
            return None

        payload = request.to_json()
        logger.debug("MCP stdio >>> %s", payload)

        try:
            # Write request + newline delimiter
            self._proc.stdin.write((payload + "\n").encode("utf-8"))
            await self._proc.stdin.drain()

            # Read response (one JSON line)
            line = await asyncio.wait_for(
                self._proc.stdout.readline(),
                timeout=timeout,
            )
            raw = line.decode("utf-8").strip()
            if not raw:
                return None

            logger.debug("MCP stdio <<< %s", raw[:200])
            return MCPResponse.from_json(raw)

        except asyncio.TimeoutError:
            logger.warning("MCP stdio read timeout after %ss", timeout)
            return None
        except Exception as e:
            logger.error("MCP stdio communication error: %s", e)
            return None

    async def connect_http(self, url: str | None = None, api_key: str = "") -> bool:
        """Connect to a remote MCP server via HTTP SSE transport.

        Args:
            url: MCP server URL (e.g., ``http://localhost:8642/mcp``).
            api_key: Optional Bearer token for authenticated servers.

        Returns:
            True if the handshake succeeded.
        """
        import httpx

        self._server_url = (url or HERMES_MCP_URL).rstrip("/")
        self._api_key = api_key

        # Create an HTTP client session
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"

        try:
            self._http_client = httpx.AsyncClient(
                headers=headers,
                timeout=httpx.Timeout(15.0, read=30.0),
            )
            self._mode = "http"

            # Initialize via direct RPC (no SSE needed for discovery)
            init_req = MCPRequest(method="initialize", params={
                "protocolVersion": "2025-03-26",
                "capabilities": {"tools": {}, "resources": {}},
                "clientInfo": {"name": "penkimi-mcp-client", "version": "1.0.0"},
            }, id=1)

            resp = await self._http_rpc(init_req)
            if resp and not resp.is_error():
                self._initialized = True
                self._connected = True
                logger.info("MCP HTTP connected: %s", self._server_url)
                return True
            else:
                err = resp.error if resp else "no response"
                logger.warning("MCP HTTP initialize failed: %s", err)
                await self.disconnect()
                return False

        except Exception as e:
            logger.error("MCP HTTP connection failed: %s", e)
            await self.disconnect()
            return False

    async def _http_rpc(self, request: MCPRequest, timeout: float = 30.0) -> MCPResponse | None:
        """Send a JSON-RPC request via direct HTTP POST to /mcp/rpc."""
        if not self._http_client:
            return None

        try:
            url = f"{self._server_url}/rpc"
            payload = request.to_json()
            resp = await self._http_client.post(url, content=payload, timeout=timeout)
            resp.raise_for_status()
            data = resp.json()
            # The direct /rpc endpoint returns result or error directly
            if "error" in data:
                from .schema import MCPError
                return MCPResponse(
                    id=request.id,
                    error=MCPError(data["error"]["code"], data["error"]["message"]),
                )
            return MCPResponse(id=request.id, result=data)
        except httpx.HTTPStatusError as e:
            logger.warning("MCP HTTP error %s: %s", e.response.status_code, e.response.text[:200])
            return None
        except Exception as e:
            logger.error("MCP HTTP RPC error: %s", e)
            return None

    async def disconnect(self):
        """Disconnect from the current MCP server."""
        if self._http_client:
            try:
                await self._http_client.aclose()
            except Exception:
                pass
            self._http_client = None
        await self._close_proc()
        self._connected = False
        self._initialized = False
        self._mode = None

    async def _close_proc(self):
        """Gracefully shut down the stdio subprocess."""
        async with self._proc_lock:
            if self._proc:
                try:
                    if self._proc.stdin:
                        self._proc.stdin.close()
                    if self._proc.stdout:
                        self._proc.stdout.close()
                    self._proc.terminate()
                    await asyncio.wait_for(self._proc.wait(), timeout=5.0)
                except Exception:
                    try:
                        self._proc.kill()
                    except Exception:
                        pass
                finally:
                    self._proc = None

    # ── Model Discovery ─────────────────────────────────────────────

    async def list_available_models(self, force_refresh: bool = False) -> list[dict[str, Any]]:
        """Return all models discoverable from connected MCP providers.

        Tries HTTP first, then stdio, then local fallback config.
        Results are cached for ``_cache_ttl`` seconds.
        """
        if not force_refresh and self._models_cache and asyncio.get_event_loop().time() < self._cache_expiry:
            return list(self._models_cache)

        models: list[dict[str, Any]] = []

        # Try HTTP MCP (Hermes)
        if self._mode == "http" and self._connected:
            models = await self._fetch_models_http()
        # Try stdio MCP (OpenCode)
        elif self._mode == "stdio" and self._connected:
            models = await self._fetch_models_stdio()
        # Try local config
        if not models:
            models = self._load_local_config().get("models", [])
        if not models:
            models = list(_FALLBACK_MODELS)

        self._models_cache = models
        self._cache_expiry = asyncio.get_event_loop().time() + self._cache_ttl
        return list(models)

    async def _fetch_models_http(self) -> list[dict[str, Any]]:
        """Fetch model list via HTTP MCP ``completions/complete``."""
        req = MCPRequest(method="completions/complete", params={
            "argument": {"name": "model", "value": ""},
        }, id=2)
        resp = await self._http_rpc(req)
        if resp and resp.result:
            values = resp.result.get("completion", {}).get("values", [])
            return [{"name": v, "provider": "mcp", "url": self._server_url}
                    for v in values]
        return []

    async def _fetch_models_stdio(self) -> list[dict[str, Any]]:
        """Fetch model list via stdio MCP ``completions/complete``."""
        req = MCPRequest(method="completions/complete", params={
            "argument": {"name": "model", "value": ""},
        }, id=2)
        resp = await self._stdio_send(req)
        if resp and resp.result:
            values = resp.result.get("completion", {}).get("values", [])
            return [{"name": v, "provider": "mcp", "url": "stdio://opencode"}
                    for v in values]
        return []

    async def get_model_config(self, model_name: str) -> dict[str, Any] | None:
        """Get provider URL, API key placeholder, and params for a model.

        Args:
            model_name: Full model identifier (e.g., ``ollama/llama3.1:8b``).

        Returns:
            ``{"name": ..., "provider": ..., "url": ..., "api_key": "...", "params": {...}}``
            or ``None`` if not found.
        """
        # Check local config first
        local_config = self._load_local_config()
        for m in local_config.get("models", []):
            if m.get("name") == model_name:
                return {
                    **m,
                    "api_key": m.get("api_key", os.environ.get(f"{m['provider'].upper()}_API_KEY", "")),
                }

        # Check fallback
        for m in _FALLBACK_MODELS:
            if m["name"] == model_name:
                env_key = f"{m['provider'].upper()}_API_KEY"
                return {**m, "api_key": os.environ.get(env_key, "")}

        # Try to discover from connected server
        models = await self.list_available_models()
        for m in models:
            if m.get("name") == model_name:
                return {**m, "api_key": ""}

        return None

    # ── Agent Discovery ─────────────────────────────────────────────

    async def list_available_agents(self, force_refresh: bool = False) -> list[dict[str, Any]]:
        """Return available agent configurations from MCP server or local config.

        Tries HTTP first, then stdio, then local config fallback.
        """
        if not force_refresh and self._agents_cache and asyncio.get_event_loop().time() < self._cache_expiry:
            return list(self._agents_cache)

        agents: list[dict[str, Any]] = []

        # Local config takes priority for agent definitions since agents
        # are specific to PenKimi, not the remote server
        local_config = self._load_local_config()
        agents = local_config.get("agents", [])

        # Enrich with model info from connected MCP if possible
        models = await self.list_available_models()

        if not agents:
            agents = list(_FALLBACK_AGENTS)

        # Add available_models to each agent entry
        for agent in agents:
            agent["available_models"] = models
            agent["model_options"] = [m["name"] for m in models]

        self._agents_cache = agents
        return list(agents)

    # ── Local Config ────────────────────────────────────────────────

    def _save_local_config(self, config: dict[str, Any]):
        """Persist MCP config to ``~/.penkimi/mcp_config.json``."""
        path = Path(LOCAL_CONFIG_PATH)
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(config, indent=2))
        except Exception as e:
            logger.warning("Failed to save MCP config: %s", e)

    def _load_local_config(self) -> dict[str, Any]:
        """Load MCP config from disk."""
        path = Path(LOCAL_CONFIG_PATH)
        if path.exists():
            try:
                return json.loads(path.read_text())
            except Exception as e:
                logger.warning("Failed to load MCP config: %s", e)
        return {"models": [], "agents": [], "servers": []}

    # ── Convenience ─────────────────────────────────────────────────

    def is_connected(self) -> bool:
        """Whether the client has an active MCP connection."""
        return self._connected

    async def ping(self) -> bool:
        """Ping the connected MCP server to check liveness."""
        req = MCPRequest(method="ping", params={}, id=0)
        try:
            if self._mode == "http" and self._http_client:
                resp = await self._http_rpc(req)
            elif self._mode == "stdio" and self._proc:
                resp = await self._stdio_send(req)
            else:
                return False
            return resp is not None and not resp.is_error()
        except Exception:
            return False
