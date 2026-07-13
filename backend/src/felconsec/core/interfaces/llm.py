"""LLM provider interface — Hermes, OpenAI, and any future provider."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


@dataclass
class LLMMessage:
    role: str  # system | user | assistant | tool
    content: str
    tool_calls: list[dict[str, Any]] | None = None
    tool_call_id: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMResponse:
    content: str
    finish_reason: str = "stop"
    usage: dict[str, int] = field(default_factory=dict)
    model: str = ""
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class LLMConfig:
    """Configuration for an LLM provider."""
    provider: str = "hermes"
    model: str = ""
    api_key: str = ""
    api_url: str = ""
    temperature: float = 0.2
    max_tokens: int = 8192
    timeout: int = 120
    params: dict[str, Any] = field(default_factory=dict)


class ILLMProvider(Protocol):
    """Contract every LLM integration fulfills."""

    @property
    def name(self) -> str:
        ...

    @property
    def model(self) -> str:
        ...

    @property
    def config(self) -> LLMConfig:
        ...

    async def chat(
        self,
        messages: list[LLMMessage],
        temperature: float | None = None,
        max_tokens: int | None = None,
    ) -> LLMResponse:
        """Send a chat completion request."""
        ...

    async def stream_chat(
        self,
        messages: list[LLMMessage],
        temperature: float | None = None,
    ) -> AsyncIterator[str]:
        """Stream a chat completion response token by token."""
        ...

    async def embed(self, texts: list[str]) -> list[list[float]]:
        """Generate embeddings for a list of texts."""
        ...

    async def is_available(self) -> bool:
        """Check if the provider endpoint is reachable."""
        ...


from typing import AsyncIterator  # noqa: E402
