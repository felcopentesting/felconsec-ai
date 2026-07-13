"""Ollama provider — local LLM inference via Ollama API.
Used as the primary provider since no external API keys are available."""
from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from .base import LLMProvider

logger = logging.getLogger(__name__)

OLLAMA_BASE = "http://localhost:11434"
DEFAULT_MODEL = "llama3.1:8b"


class OllamaProvider(LLMProvider):
    """Connects to a local Ollama instance for fully offline LLM inference."""

    def __init__(self, base_url: str = OLLAMA_BASE, model: str = DEFAULT_MODEL, timeout: float = 120.0):
        self.base_url = base_url.rstrip("/")
        self.default_model = model
        self.timeout = timeout
        self._client = httpx.AsyncClient(timeout=httpx.Timeout(timeout))

    @property
    def name(self) -> str:
        return "ollama"

    async def is_available(self) -> bool:
        try:
            r = await self._client.get(f"{self.base_url}/api/tags", timeout=5)
            return r.status_code == 200
        except Exception:
            return False

    async def list_models(self) -> list[dict[str, Any]]:
        try:
            r = await self._client.get(f"{self.base_url}/api/tags", timeout=10)
            r.raise_for_status()
            data = r.json()
            return [
                {"name": m["name"], "model": m["name"], "size": m.get("size", 0),
                 "parameter_size": m.get("details", {}).get("parameter_size", ""),
                 "quantization_level": m.get("details", {}).get("quantization_level", "")}
                for m in data.get("models", [])
            ]
        except Exception as e:
            logger.warning("ollama list_models failed: %s", e)
            return []

    async def chat(self, messages: list[dict[str, str]], model: str | None = None, **kwargs) -> str:
        model = model or self.default_model
        payload = {
            "model": model,
            "messages": messages,
            "options": {
                "temperature": kwargs.get("temperature", 0.3),
                "num_predict": kwargs.get("max_tokens", 4096),
            },
            "stream": False,
        }
        try:
            r = await self._client.post(f"{self.base_url}/api/chat", json=payload)
            r.raise_for_status()
            data = r.json()
            return data.get("message", {}).get("content", "")
        except httpx.TimeoutException:
            return "[Ollama timed out]"
        except Exception as e:
            logger.error("ollama chat error: %s", e)
            return f"[Ollama error: {e}]"

    async def close(self) -> None:
        await self._client.aclose()
