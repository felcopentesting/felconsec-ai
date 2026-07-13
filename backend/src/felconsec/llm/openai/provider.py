"""OpenAI-compatible LLM provider."""
from __future__ import annotations

import json
import logging
from collections.abc import AsyncIterator
from typing import Any

from felconsec.core.errors import LLMError
from felconsec.core.interfaces.llm import ILLMProvider, LLMConfig, LLMMessage, LLMResponse
from felconsec.llm.interfaces import BaseLLMProvider

logger = logging.getLogger(__name__)


class OpenAIProvider(BaseLLMProvider):
    """OpenAI-compatible API provider."""

    name: str = "openai"
    model: str = "gpt-4o"

    async def chat(
        self,
        messages: list[LLMMessage],
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        try:
            session = await self._get_session()
            payload = {
                "model": self._config.model or "gpt-4o",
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

            url = self._config.api_url or "https://api.openai.com/v1"
            r = await session.post(
                f"{url.rstrip('/')}/chat/completions",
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
            logger.exception("OpenAI chat failed")
            raise LLMError(f"OpenAI provider error: {e}", cause=e) from e

    async def stream_chat(
        self,
        messages: list[LLMMessage],
        temperature: float | None = None,
    ) -> AsyncIterator[str]:
        try:
            session = await self._get_session()
            payload = {
                "model": self._config.model or "gpt-4o",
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

            url = self._config.api_url or "https://api.openai.com/v1"
            async with session.stream(
                "POST",
                f"{url.rstrip('/')}/chat/completions",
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
            logger.exception("OpenAI stream failed")
            raise LLMError(f"OpenAI stream error: {e}", cause=e) from e

    async def embed(self, texts: list[str]) -> list[list[float]]:
        try:
            session = await self._get_session()
            payload = {
                "model": "text-embedding-3-small",
                "input": texts,
            }
            headers = {"Content-Type": "application/json"}
            if self._config.api_key:
                headers["Authorization"] = f"Bearer {self._config.api_key}"

            url = self._config.api_url or "https://api.openai.com/v1"
            r = await session.post(
                f"{url.rstrip('/')}/embeddings",
                json=payload,
                headers=headers,
                timeout=30,
            )
            r.raise_for_status()
            data = r.json()

            return [item["embedding"] for item in data["data"]]
        except Exception as e:
            logger.exception("OpenAI embed failed")
            raise LLMError(f"OpenAI embedding error: {e}", cause=e) from e

    async def is_available(self) -> bool:
        try:
            session = await self._get_session()
            url = self._config.api_url or "https://api.openai.com/v1"
            headers = {}
            if self._config.api_key:
                headers["Authorization"] = f"Bearer {self._config.api_key}"
            r = await session.get(f"{url.rstrip('/')}/models", headers=headers, timeout=5)
            return r.status_code == 200
        except Exception:
            return False
