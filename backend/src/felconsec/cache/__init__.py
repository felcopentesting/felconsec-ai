"""Cache abstraction — Redis backend with in-memory fallback."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)


class CacheService:
    """Distributed cache with Redis backend, falls back to in-memory."""

    def __init__(self, redis_client: Any | None = None) -> None:
        self._redis = redis_client
        self._local: dict[str, tuple[Any, float]] = {}
        self._default_ttl = 300  # 5 minutes

    @property
    def available(self) -> bool:
        return self._redis is not None

    async def get(self, key: str) -> Any | None:
        if self._redis:
            try:
                val = await self._redis.get(key)
                return json.loads(val) if val else None
            except Exception:
                pass
        # Fallback
        entry = self._local.get(key)
        if entry and (entry[1] == 0 or time.time() < entry[1]):
            return entry[0]
        if entry:
            del self._local[key]
        return None

    async def set(self, key: str, value: Any, ttl: int | None = None) -> None:
        ttl = ttl or self._default_ttl
        if self._redis:
            try:
                await self._redis.set(key, json.dumps(value), ex=ttl)
                return
            except Exception:
                pass
        # Fallback
        self._local[key] = (value, time.time() + ttl)

    async def delete(self, key: str) -> bool:
        if self._redis:
            try:
                await self._redis.delete(key)
            except Exception:
                pass
        return self._local.pop(key, None) is not None

    async def exists(self, key: str) -> bool:
        if self._redis:
            try:
                return bool(await self._redis.exists(key))
            except Exception:
                pass
        return key in self._local

    async def clear(self) -> None:
        if self._redis:
            try:
                await self._redis.flushdb()
            except Exception:
                pass
        self._local.clear()

    async def get_or_set(
        self, key: str, factory: Callable, ttl: int | None = None
    ) -> Any:
        cached = await self.get(key)
        if cached is not None:
            return cached
        value = await factory() if asyncio.iscoroutinefunction(factory) else factory()
        await self.set(key, value, ttl)
        return value
