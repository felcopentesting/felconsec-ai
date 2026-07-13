"""Object storage — MinIO S3-compatible backend with local fallback."""
from __future__ import annotations

import io
import logging
import os
import shutil
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


class StorageService:
    """Object storage abstraction — MinIO or local filesystem fallback."""

    def __init__(
        self,
        minio_client: Any | None = None,
        bucket: str = "felconsec",
        local_path: str = "/tmp/felconsec_storage",
    ) -> None:
        self._client = minio_client
        self._bucket = bucket
        self._local_path = Path(local_path)
        self._local_path.mkdir(parents=True, exist_ok=True)

    @property
    def available(self) -> bool:
        return self._client is not None

    async def ensure_bucket(self) -> None:
        if self._client:
            try:
                if not await self._client.bucket_exists(self._bucket):
                    await self._client.make_bucket(self._bucket)
            except Exception:
                pass

    async def upload(
        self, key: str, data: bytes | str, content_type: str = "application/octet-stream"
    ) -> str:
        key = key or uuid.uuid4().hex
        if self._client:
            try:
                if isinstance(data, str):
                    data = data.encode()
                await self._client.put_object(
                    self._bucket, key, io.BytesIO(data), len(data),
                    content_type=content_type,
                )
                return key
            except Exception as e:
                logger.warning("MinIO upload failed, using local fallback: %s", e)

        # Local fallback
        dest = self._local_path / key
        dest.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            dest.write_text(data)
        else:
            dest.write_bytes(data)
        return str(dest)

    async def download(self, key: str) -> bytes | None:
        if self._client:
            try:
                response = await self._client.get_object(self._bucket, key)
                data = await response.read()
                return data
            except Exception:
                pass

        # Local fallback
        dest = self._local_path / key
        if dest.exists():
            return dest.read_bytes()
        return None

    async def delete(self, key: str) -> bool:
        if self._client:
            try:
                await self._client.remove_object(self._bucket, key)
                return True
            except Exception:
                pass
        dest = self._local_path / key
        if dest.exists():
            dest.unlink()
            return True
        return False

    async def list(self, prefix: str = "") -> list[str]:
        if self._client:
            try:
                objects = await self._client.list_objects(self._bucket, prefix=prefix)
                return [o.object_name for o in objects]
            except Exception:
                pass
        # Local fallback
        prefix_path = self._local_path / prefix
        return [str(p.relative_to(self._local_path)) for p in prefix_path.rglob("*") if p.is_file()]
