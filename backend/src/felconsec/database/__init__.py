"""Async database engine and session management."""
from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from sqlalchemy.ext.asyncio import (
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from felconsec.core import config
from felconsec.core.errors import DatabaseError


class DatabaseManager:
    """Manages async SQLAlchemy engine and sessions."""

    def __init__(self) -> None:
        self._engine = None
        self._session_factory = None

    async def initialize(self) -> None:
        """Create engine and session factory."""
        try:
            self._engine = create_async_engine(
                config.database.dsn,
                pool_size=config.database.pool_size,
                max_overflow=config.database.max_overflow,
                echo=config.api.debug,
                pool_pre_ping=True,
            )
            self._session_factory = async_sessionmaker(
                self._engine,
                class_=AsyncSession,
                expire_on_commit=False,
            )
        except Exception as e:
            raise DatabaseError("Failed to initialize database", cause=e) from e

    async def dispose(self) -> None:
        if self._engine:
            await self._engine.dispose()

    @asynccontextmanager
    async def session(self) -> AsyncIterator[AsyncSession]:
        """Get a database session (context manager)."""
        if not self._session_factory:
            raise DatabaseError("Database not initialized. Call initialize() first.")
        async with self._session_factory() as session:
            try:
                yield session
                await session.commit()
            except Exception:
                await session.rollback()
                raise

    async def create_tables(self) -> None:
        """Create all tables (dev/provisioning use only)."""
        from felconsec.database.models.models import Base
        async with self._engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    async def health(self) -> bool:
        """Check database connectivity."""
        try:
            async with self.session() as session:
                await session.execute(text("SELECT 1"))
                return True
        except Exception:
            return False


from sqlalchemy import text  # noqa: E402

db = DatabaseManager()
