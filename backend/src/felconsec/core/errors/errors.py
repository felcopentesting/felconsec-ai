"""Structured error types — no silent failures."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any
from uuid import uuid4


class FelconsecError(Exception):
    """Base for all platform errors."""
    code: str = "INTERNAL_ERROR"
    status_code: int = 500

    def __init__(
        self,
        message: str = "",
        details: dict[str, Any] | None = None,
        cause: Exception | None = None,
    ):
        self.message = message or self.__doc__ or "An unexpected error occurred"
        self.details = details or {}
        self.cause = cause
        self.error_id = uuid4().hex[:12]
        self.timestamp = datetime.now(timezone.utc).isoformat()
        super().__init__(self.message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "error_id": self.error_id,
            "code": self.code,
            "message": self.message,
            "status_code": self.status_code,
            "details": self.details,
            "timestamp": self.timestamp,
        }


class ConfigurationError(FelconsecError):
    code = "CONFIG_ERROR"
    status_code = 500


class ValidationError(FelconsecError):
    code = "VALIDATION_ERROR"
    status_code = 400


class AuthenticationError(FelconsecError):
    code = "AUTH_ERROR"
    status_code = 401


class AuthorizationError(FelconsecError):
    code = "FORBIDDEN"
    status_code = 403


class NotFoundError(FelconsecError):
    code = "NOT_FOUND"
    status_code = 404


class ConflictError(FelconsecError):
    code = "CONFLICT"
    status_code = 409


class RateLimitError(FelconsecError):
    code = "RATE_LIMITED"
    status_code = 429


class ToolExecutionError(FelconsecError):
    code = "TOOL_ERROR"
    status_code = 500


class AgentExecutionError(FelconsecError):
    code = "AGENT_ERROR"
    status_code = 500


class LLMError(FelconsecError):
    code = "LLM_ERROR"
    status_code = 502


class PipelineError(FelconsecError):
    code = "PIPELINE_ERROR"
    status_code = 500


class PluginError(FelconsecError):
    code = "PLUGIN_ERROR"
    status_code = 500


class DatabaseError(FelconsecError):
    code = "DB_ERROR"
    status_code = 500


class CacheError(FelconsecError):
    code = "CACHE_ERROR"
    status_code = 500


class QueueError(FelconsecError):
    code = "QUEUE_ERROR"
    status_code = 500


class StorageError(FelconsecError):
    code = "STORAGE_ERROR"
    status_code = 500


class MemoryError(FelconsecError):
    code = "MEMORY_ERROR"
    status_code = 500


class IntegrationError(FelconsecError):
    """Third-party integration failure (not our bug)."""
    code = "INTEGRATION_ERROR"
    status_code = 502
