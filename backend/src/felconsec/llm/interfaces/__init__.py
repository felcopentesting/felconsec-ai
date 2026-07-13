"""Base LLM provider and factory."""
from __future__ import annotations

import logging
from typing import Any

from felconsec.core import config
from felconsec.core.di.container import Container, container
from felconsec.core.errors import LLMError
from felconsec.core.interfaces.llm import (
    ILLMProvider,
    LLMConfig,
    LLMMessage,
    LLMResponse,
)

logger = logging.getLogger(__name__)


class BaseLLMProvider:
    """Base for all LLM providers."""

    name: str = "base"
    model: str = ""

    def __init__(self, llm_config: LLMConfig | None = None) -> None:
        cfg = llm_config or LLMConfig()
        self._config = cfg
        self.model = cfg.model
        self._http_session: Any | None = None

    @property
    def config(self) -> LLMConfig:
        return self._config

    async def _get_session(self) -> Any:
        """Lazy-initialize HTTP session."""
        if self._http_session is None:
            import httpx
            self._http_session = httpx.AsyncClient(timeout=self._config.timeout)
        return self._http_session

    async def close(self) -> None:
        if self._http_session:
            await self._http_session.aclose()
            self._http_session = None

    async def is_available(self) -> bool:
        try:
            session = await self._get_session()
            r = await session.head(self._config.api_url, timeout=5)
            return r.status_code < 500
        except Exception:
            return False


LLMProviderRegistry: dict[str, type] = {}


def register_provider(name: str, provider_cls: type) -> None:
    LLMProviderRegistry[name] = provider_cls


def create_provider(name: str = "", llm_config: LLMConfig | None = None) -> ILLMProvider:
    """Factory: create LLM provider by name."""
    name = name or config.llm.default_provider
    cls = LLMProviderRegistry.get(name)
    if not cls:
        raise LLMError(f"Unknown LLM provider: {name}. Available: {list(LLMProviderRegistry.keys())}")

    cfg = llm_config or LLMConfig(
        provider=name,
        api_url=getattr(config.llm, f"{name}_api_url", ""),
        api_key=getattr(config.llm, f"{name}_api_key", ""),
        model=getattr(config.llm, f"{name}_model", ""),
        temperature=config.llm.temperature,
        max_tokens=config.llm.max_tokens,
        timeout=config.llm.timeout,
    )
    return cls(llm_config=cfg)
