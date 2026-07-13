"""Memory system — PostgreSQL long-term + Qdrant vectors."""
from __future__ import annotations

import json
import logging
import uuid
from collections.abc import AsyncIterator
from datetime import datetime, timezone
from typing import Any

from felconsec.core.interfaces.services import IMemoryStore, IVectorStore, MemoryEntry

logger = logging.getLogger(__name__)


class PostgresMemoryStore(IMemoryStore):
    """PostgreSQL-backed memory store."""

    def __init__(self, pool) -> None:
        self._pool = pool

    async def store(self, entry: MemoryEntry) -> str:
        entry_id = entry.id or uuid.uuid4().hex[:16]
        async with self._pool.acquire() as conn:
            await conn.execute(
                """
                INSERT INTO memory_entries (id, agent_type, session_id, target, key, content, metadata, created_at)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
                ON CONFLICT (id) DO UPDATE SET content = $6, metadata = $7
                """,
                entry_id, entry.agent_type, entry.session_id, entry.target,
                entry.key, entry.content, json.dumps(entry.metadata),
                datetime.now(timezone.utc),
            )
        return entry_id

    async def query(
        self,
        agent_type: str | None = None,
        session_id: str | None = None,
        target: str | None = None,
        key: str | None = None,
        limit: int = 50,
    ) -> list[MemoryEntry]:
        clauses = []
        params = []
        idx = 1

        if agent_type:
            clauses.append(f"agent_type = ${idx}")
            params.append(agent_type)
            idx += 1
        if session_id:
            clauses.append(f"session_id = ${idx}")
            params.append(session_id)
            idx += 1
        if target:
            clauses.append(f"target = ${idx}")
            params.append(target)
            idx += 1
        if key:
            clauses.append(f"key = ${idx}")
            params.append(key)
            idx += 1

        where = " AND ".join(clauses) if clauses else "TRUE"
        query = f"SELECT * FROM memory_entries WHERE {where} ORDER BY created_at DESC LIMIT ${idx}"
        params.append(limit)

        async with self._pool.acquire() as conn:
            rows = await conn.fetch(query, *params)
            return [
                MemoryEntry(
                    id=r["id"], agent_type=r["agent_type"],
                    session_id=r["session_id"], target=r["target"],
                    key=r["key"], content=r["content"],
                    metadata=json.loads(r["metadata"]) if r.get("metadata") else {},
                )
                for r in rows
            ]

    async def delete(self, entry_id: str) -> bool:
        async with self._pool.acquire() as conn:
            result = await conn.execute("DELETE FROM memory_entries WHERE id = $1", entry_id)
            return result != "DELETE 0"

    async def clear_session(self, session_id: str) -> int:
        async with self._pool.acquire() as conn:
            result = await conn.execute("DELETE FROM memory_entries WHERE session_id = $1", session_id)
            return int(result.split()[-1]) if result != "DELETE 0" else 0


class QdrantVectorStore(IVectorStore):
    """Qdrant vector store for embeddings-based retrieval."""

    def __init__(self, client, collection_name: str = "findings") -> None:
        self._client = client
        self._collection_name = collection_name

    async def ensure_collection(self, vector_size: int = 1536) -> None:
        try:
            collections = await self._client.get_collections()
            names = [c.name for c in collections.collections]
            if self._collection_name not in names:
                await self._client.create_collection(
                    collection_name=self._collection_name,
                    vectors_config={"size": vector_size, "distance": "Cosine"},
                )
                logger.info("Created Qdrant collection: %s", self._collection_name)
        except Exception as e:
            logger.warning("Qdrant collection setup: %s", e)

    async def store_embedding(
        self, point_id: str, vector: list[float], payload: dict[str, Any]
    ) -> None:
        from qdrant_client.models import PointStruct
        await self._client.upsert(
            collection_name=self._collection_name,
            points=[PointStruct(id=point_id, vector=vector, payload=payload)],
        )

    async def search_similar(
        self, vector: list[float], limit: int = 10, score_threshold: float = 0.0
    ) -> list[dict[str, Any]]:
        hits = await self._client.search(
            collection_name=self._collection_name,
            query_vector=vector,
            limit=limit,
            score_threshold=score_threshold,
        )
        return [
            {"id": h.id, "score": h.score, "payload": h.payload}
            for h in hits
        ]

    async def delete_points(self, point_ids: list[str]) -> None:
        await self._client.delete(
            collection_name=self._collection_name,
            points_selector=point_ids,
        )


class InMemoryMemoryStore(IMemoryStore):
    """Fallback in-memory store — used when PostgreSQL is unavailable."""

    def __init__(self) -> None:
        self._entries: dict[str, MemoryEntry] = {}

    async def store(self, entry: MemoryEntry) -> str:
        entry_id = entry.id or uuid.uuid4().hex[:16]
        entry.id = entry_id
        self._entries[entry_id] = entry
        return entry_id

    async def query(
        self,
        agent_type: str | None = None,
        session_id: str | None = None,
        target: str | None = None,
        key: str | None = None,
        limit: int = 50,
    ) -> list[MemoryEntry]:
        results = list(self._entries.values())
        if agent_type:
            results = [e for e in results if e.agent_type == agent_type]
        if session_id:
            results = [e for e in results if e.session_id == session_id]
        if target:
            results = [e for e in results if e.target == target]
        if key:
            results = [e for e in results if e.key == key]
        return results[:limit]

    async def delete(self, entry_id: str) -> bool:
        return self._entries.pop(entry_id, None) is not None

    async def clear_session(self, session_id: str) -> int:
        count = 0
        for eid, entry in list(self._entries.items()):
            if entry.session_id == session_id:
                del self._entries[eid]
                count += 1
        return count
