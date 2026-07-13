"""Hermes gateway provider — communicates with the local Hermes agent via its REST API.
This bridges the penkimi engine into Hermes' tool system and multi-provider routing."""
from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from .base import LLMProvider

logger = logging.getLogger(__name__)

HERMES_GATEWAY = "http://localhost:8642"
HERMES_API = "http://localhost:8642/v1/chat/completions"  # OpenAI-compatible endpoint


class HermesGatewayProvider(LLMProvider):
    """Wraps the local Hermes gateway as an LLM provider.
    Hermes routes to whatever provider the user has configured (Ollama, OpenRouter, etc.)."""

    def __init__(self, base_url: str = HERMES_GATEWAY, timeout: float = 180.0):
        self.base_url = base_url.rstrip("/")
        self.chat_url = f"{self.base_url}/v1/chat/completions"
        self.timeout = timeout
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(timeout))
        self._default_model = "ollama/llama3.1:8b"

    @property
    def name(self) -> str:
        return "hermes_gateway"

    async def is_available(self) -> bool:
        try:
            r = await self._client.get(f"{self.base_url}/health", timeout=5)
            return r.status_code in (200, 404)  # 404 means server is up
        except Exception:
            return False

    async def list_models(self) -> list[dict[str, Any]]:
        try:
            r = await self._client.get(f"{self.base_url}/v1/models", timeout=10)
            r.raise_for_status()
            data = r.json()
            models = data.get("data", data if isinstance(data, list) else [])
            if isinstance(models, list):
                return [{"name": m.get("id", m.get("name", "unknown")),
                         "model": m.get("id", "unknown"), "size": 0} for m in models]
            return []
        except Exception as e:
            logger.warning("hermes list_models failed: %s", e)
            return []

    async def chat(self, messages: list[dict[str, str]], model: str | None = None, **kwargs) -> str:
        model = model or self._default_model
        payload = {
            "model": model,
            "messages": messages,
            "temperature": kwargs.get("temperature", 0.3),
            "max_tokens": kwargs.get("max_tokens", 4096),
            "stream": False,
        }
        try:
            r = await self._client.post(self.chat_url, json=payload)
            r.raise_for_status()
            data = r.json()
            choice = data.get("choices", [{}])[0]
            return choice.get("message", {}).get("content", "")
        except httpx.TimeoutException:
            return "[Hermes gateway timed out]"
        except Exception as e:
            logger.error("hermes chat error: %s", e)
            return f"[Hermes error: {e}]"

    async def run_tool(self, tool_call: dict[str, Any]) -> dict[str, Any]:
        """Directly invoke a Hermes tool via the gateway API."""
        try:
            r = await self._client.post(
                f"{self.base_url}/api/tools/execute",
                json=tool_call,
                timeout=300,
            )
            r.raise_for_status()
            return r.json()
        except Exception as e:
            logger.error("hermes run_tool error: %s", e)
            return {"error": str(e), "exit_code": -1, "output": ""}

    async def close(self) -> None:
        await self._client.aclose()
