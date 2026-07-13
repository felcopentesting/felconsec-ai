"""Message queue — RabbitMQ abstraction with in-memory fallback."""
from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)


class QueueService:
    """Async message queue — RabbitMQ with in-memory fallback."""

    def __init__(self, connection: Any | None = None) -> None:
        self._connection = connection
        self._channel: Any = None
        self._local_queues: dict[str, list[dict]] = {}
        self._consumers: dict[str, list[Callable]] = {}
        self._running = False

    @property
    def available(self) -> bool:
        return self._connection is not None

    async def connect(self) -> None:
        if self._connection:
            try:
                self._channel = await self._connection.channel()
                logger.info("Connected to RabbitMQ")
            except Exception as e:
                logger.warning("RabbitMQ connection failed: %s", e)
                self._connection = None

    async def publish(
        self, queue: str, message: dict[str, Any], routing_key: str | None = None
    ) -> None:
        body = json.dumps(message).encode()
        if self._channel:
            try:
                await self._channel.default_exchange.publish(
                    aio_pika.Message(body=body),
                    routing_key=routing_key or queue,
                )
                return
            except Exception as e:
                logger.warning("RabbitMQ publish failed: %s", e)

        # In-memory fallback
        if queue not in self._local_queues:
            self._local_queues[queue] = []
        self._local_queues[queue].append(message)

    async def consume(
        self, queue: str, callback: Callable, auto_ack: bool = True
    ) -> None:
        if self._channel:
            try:
                async def handler(msg):
                    async with msg.process() if not auto_ack else msg:
                        data = json.loads(msg.body.decode())
                        await callback(data)

                await self._channel.set_qos(prefetch_count=10)
                queue_obj = await self._channel.declare_queue(queue, durable=True)
                await queue_obj.consume(handler)
                return
            except Exception as e:
                logger.warning("RabbitMQ consume failed: %s", e)

        # In-memory fallback
        if queue not in self._consumers:
            self._consumers[queue] = []
        self._consumers[queue].append(callback)

        # Process existing messages
        if queue in self._local_queues:
            for msg in self._local_queues[queue]:
                await callback(msg)

    async def purge(self, queue: str) -> None:
        if self._channel:
            try:
                queue_obj = await self._channel.declare_queue(queue, durable=True)
                await queue_obj.purge()
                return
            except Exception:
                pass
        self._local_queues[queue] = []

    async def close(self) -> None:
        self._running = False
        if self._channel:
            await self._channel.close()
