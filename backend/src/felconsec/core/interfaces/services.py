"""Memory, plugin, event bus, repository, cache, storage, pipeline interfaces."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol, AsyncIterator
from uuid import UUID, uuid4
from datetime import datetime, timezone


# ── Memory ──────────────────────────────────────────────────────────────────

@dataclass
class MemoryEntry:
    id: str = field(default_factory=lambda: uuid4().hex)
    agent: str = ""
    session_id: str = ""
    target_id: str = ""
    memory_type: str = "conversation"  # conversation | recon | target | finding | prompt
    content: str = ""
    embedding: list[float] | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())


class IMemoryStore(Protocol):
    """Long-term memory stored in PostgreSQL."""

    async def save(self, entry: MemoryEntry) -> str: ...
    async def get(self, entry_id: str) -> MemoryEntry | None: ...
    async def search(
        self, query: str, memory_type: str = "", agent: str = "", limit: int = 20
    ) -> list[MemoryEntry]: ...
    async def list_by_session(self, session_id: str, limit: int = 100) -> list[MemoryEntry]: ...
    async def delete(self, entry_id: str) -> bool: ...


class IVectorStore(Protocol):
    """Vector storage in Qdrant."""

    async def upsert(self, collection: str, entry_id: str, vector: list[float], payload: dict) -> bool: ...
    async def search(
        self, collection: str, vector: list[float], limit: int = 10
    ) -> list[dict[str, Any]]: ...
    async def delete(self, collection: str, entry_id: str) -> bool: ...
    async def create_collection(self, name: str, vector_size: int = 768) -> bool: ...


# ── Plugin ──────────────────────────────────────────────────────────────────

class IPlugin(Protocol):
    """Contract every plugin fulfills."""

    @property
    def name(self) -> str: ...
    @property
    def version(self) -> str: ...
    @property
    def description(self) -> str: ...

    async def initialize(self, container: Any) -> None:
        """Called after loading. Register services, hooks, etc."""
        ...

    async def shutdown(self) -> None:
        """Clean up resources on shutdown."""
        ...


# ── Event Bus ───────────────────────────────────────────────────────────────

@dataclass
class DomainEvent:
    id: str = field(default_factory=lambda: uuid4().hex)
    type: str = ""
    source: str = ""
    timestamp: str = field(default_factory=lambda: datetime.now(timezone.utc).isoformat())
    data: dict[str, Any] = field(default_factory=dict)


class IEventBus(Protocol):
    """Async event bus (RabbitMQ abstraction)."""

    async def publish(self, event: DomainEvent) -> None: ...
    async def subscribe(self, event_type: str, handler: Any) -> None: ...
    async def unsubscribe(self, event_type: str, handler: Any) -> None: ...
    async def start_consumer(self) -> None: ...
    async def stop_consumer(self) -> None: ...


# ── Repository ──────────────────────────────────────────────────────────────

class IRepository(Protocol):
    """Generic CRUD repository pattern."""

    async def create(self, model: Any) -> Any: ...
    async def get(self, id_: UUID | str) -> Any | None: ...
    async def update(self, model: Any) -> Any: ...
    async def delete(self, id_: UUID | str, soft: bool = True) -> bool: ...
    async def list(self, limit: int = 100, offset: int = 0) -> list[Any]: ...
    async def count(self, filters: dict | None = None) -> int: ...


# ── Cache ───────────────────────────────────────────────────────────────────

class ICache(Protocol):
    """Distributed cache (Redis)."""

    async def get(self, key: str) -> str | None: ...
    async def set(self, key: str, value: str, ttl: int = 300) -> None: ...
    async def delete(self, key: str) -> bool: ...
    async def exists(self, key: str) -> bool: ...
    async def expire(self, key: str, ttl: int) -> bool: ...


# ── Storage ─────────────────────────────────────────────────────────────────

class IStorage(Protocol):
    """Object storage (MinIO)."""

    async def upload(self, bucket: str, key: str, data: bytes, content_type: str = "") -> str: ...
    async def download(self, bucket: str, key: str) -> bytes | None: ...
    async def delete(self, bucket: str, key: str) -> bool: ...
    async def list(self, bucket: str, prefix: str = "") -> list[str]: ...
    async def ensure_bucket(self, name: str) -> bool: ...
