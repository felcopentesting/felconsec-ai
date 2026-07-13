"""Hermes LLM provider — primary reasoning engine."""
from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from typing import Any

from felconsec.core.errors import LLMError
from felconsec.core.interfaces.llm import ILLMProvider, LLMConfig, LLMMessage, LLMResponse
from felconsec.llm.interfaces import BaseLLMProvider

logger = logging.getLogger(__name__)


class HermesProvider(BaseLLMProvider):
    """Hermes Agent as reasoning engine.

    Hermes NEVER scans. Hermes ONLY reasons, decides, and plans.
    Hermes NEVER fabricates findings. Hermes NEVER reports without validation.
    """

    name: str = "hermes"
    model: str = "big-pickle"

    async def chat(
        self,
        messages: list[LLMMessage],
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        """Send chat completion to Hermes API (OpenAI-compatible)."""
        try:
            session = await self._get_session()
            payload = {
                "model": self._config.model or "big-pickle",
                "messages": [
                    {"role": m.role, "content": m.content}
                    for m in messages
                ],
                "temperature": temperature or self._config.temperature,
                "max_tokens": max_tokens or self._config.max_tokens,
            }

            headers = {"Content-Type": "application/json"}
            if self._config.api_key:
                headers["Authorization"] = f"Bearer {self._config.api_key}"

            r = await session.post(
                f"{self._config.api_url.rstrip('/')}/v1/chat/completions",
                json=payload,
                headers=headers,
                timeout=self._config.timeout,
            )
            r.raise_for_status()
            data = r.json()

            choice = data["choices"][0]
            return LLMResponse(
                content=choice["message"]["content"],
                finish_reason=choice.get("finish_reason", "stop"),
                usage=data.get("usage", {}),
                model=data.get("model", self._config.model),
            )

        except Exception as e:
            logger.exception("Hermes chat failed")
            raise LLMError(f"Hermes provider error: {e}", cause=e) from e

    async def stream_chat(
        self,
        messages: list[LLMMessage],
        temperature: float | None = None,
    ) -> AsyncIterator[str]:
        """Stream tokens from Hermes."""
        try:
            session = await self._get_session()
            payload = {
                "model": self._config.model or "big-pickle",
                "messages": [
                    {"role": m.role, "content": m.content}
                    for m in messages
                ],
                "temperature": temperature or self._config.temperature,
                "stream": True,
            }

            headers = {"Content-Type": "application/json"}
            if self._config.api_key:
                headers["Authorization"] = f"Bearer {self._config.api_key}"

            async with session.stream(
                "POST",
                f"{self._config.api_url.rstrip('/')}/v1/chat/completions",
                json=payload,
                headers=headers,
                timeout=self._config.timeout,
            ) as r:
                r.raise_for_status()
                async for line in r.aiter_lines():
                    if line.startswith("data: "):
                        chunk = line[6:].strip()
                        if chunk == "[DONE]":
                            break
                        if chunk:
                            try:
                                data = json.loads(chunk)
                                delta = data["choices"][0].get("delta", {})
                                if "content" in delta:
                                    yield delta["content"]
                            except (json.JSONDecodeError, KeyError):
                                continue

        except Exception as e:
            logger.exception("Hermes stream failed")
            raise LLMError(f"Hermes stream error: {e}", cause=e) from e

    async def embed(self, texts: list[str]) -> list[list[float]]:
        """Get embeddings (not supported by default Hermes config)."""
        raise LLMError("Embeddings not supported by Hermes provider. Use OpenAI provider for embeddings.")

    async def is_available(self) -> bool:
        try:
            session = await self._get_session()
            r = await session.get(
                f"{self._config.api_url.rstrip('/')}/v1/models",
                timeout=5,
            )
            return r.status_code == 200
        except Exception:
            return False
