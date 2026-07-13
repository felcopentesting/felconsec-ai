"""Abstract LLM provider interface — unified chat interface for all backends."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any


class LLMProvider(ABC):
    """Base class for LLM providers. Implementations: OllamaProvider, HermesGatewayProvider."""

    @abstractmethod
    async def chat(self, messages: list[dict[str, str]], **kwargs) -> str:
        """Send a chat completion request and return the response text."""
        ...

    @abstractmethod
    async def list_models(self) -> list[dict[str, Any]]:
        """Return available models: [{"name": ..., "model": ..., "size": ...}]"""
        ...

    @abstractmethod
    async def is_available(self) -> bool:
        """Health check — can the provider accept requests?"""
        ...

    @property
    @abstractmethod
    def name(self) -> str:
        """Provider name string."""
        ...

    async def structured_chat(self, messages: list[dict[str, str]],
                              system_prompt: str = "", **kwargs) -> str:
        """Chat with a system prompt prepended."""
        full_messages = messages
        if system_prompt:
            full_messages = [{"role": "system", "content": system_prompt}] + list(messages)
        return await self.chat(full_messages, **kwargs)
