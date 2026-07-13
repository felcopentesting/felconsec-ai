"""Config system — no hardcoded values, environment-first."""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from felconsec.core.errors import ConfigurationError


def _env(name: str, default: str = "") -> str:
    return os.environ.get(name, default)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, str(default)))
    except (ValueError, TypeError):
        return default


@dataclass
class PostgresConfig:
    host: str = field(default_factory=lambda: _env("PGHOST", "localhost"))
    port: int = field(default_factory=lambda: _env_int("PGPORT", 5432))
    database: str = field(default_factory=lambda: _env("PGDATABASE", "felconsec"))
    user: str = field(default_factory=lambda: _env("PGUSER", "felconsec"))
    password: str = field(default_factory=lambda: _env("PGPASSWORD", "felconsec"))
    pool_size: int = field(default_factory=lambda: _env_int("PGPOOL_SIZE", 20))
    max_overflow: int = field(default_factory=lambda: _env_int("PGMAX_OVERFLOW", 10))

    @property
    def dsn(self) -> str:
        return f"postgresql+asyncpg://{self.user}:{self.password}@{self.host}:{self.port}/{self.database}"

    @property
    def sync_dsn(self) -> str:
        return f"postgresql://{self.user}:{self.password}@{self.host}:{self.port}/{self.database}"


@dataclass
class RedisConfig:
    host: str = field(default_factory=lambda: _env("REDIS_HOST", "localhost"))
    port: int = field(default_factory=lambda: _env_int("REDIS_PORT", 6379))
    password: str = field(default_factory=lambda: _env("REDIS_PASSWORD", ""))
    db: int = field(default_factory=lambda: _env_int("REDIS_DB", 0))

    @property
    def dsn(self) -> str:
        if self.password:
            return f"redis://:{self.password}@{self.host}:{self.port}/{self.db}"
        return f"redis://{self.host}:{self.port}/{self.db}"


@dataclass
class RabbitMQConfig:
    host: str = field(default_factory=lambda: _env("RABBITMQ_HOST", "localhost"))
    port: int = field(default_factory=lambda: _env_int("RABBITMQ_PORT", 5672))
    user: str = field(default_factory=lambda: _env("RABBITMQ_USER", "felconsec"))
    password: str = field(default_factory=lambda: _env("RABBITMQ_PASSWORD", "felconsec"))
    vhost: str = field(default_factory=lambda: _env("RABBITMQ_VHOST", "/"))

    @property
    def dsn(self) -> str:
        return f"amqp://{self.user}:{self.password}@{self.host}:{self.port}/{self.vhost}"


@dataclass
class MinIOConfig:
    endpoint: str = field(default_factory=lambda: _env("MINIO_ENDPOINT", "localhost:9000"))
    access_key: str = field(default_factory=lambda: _env("MINIO_ACCESS_KEY", "felconsec"))
    secret_key: str = field(default_factory=lambda: _env("MINIO_SECRET_KEY", "felconsec"))
    secure: bool = field(default_factory=lambda: _env("MINIO_SECURE", "false").lower() == "true")
    reports_bucket: str = field(default_factory=lambda: _env("MINIO_REPORTS_BUCKET", "reports"))
    evidence_bucket: str = field(default_factory=lambda: _env("MINIO_EVIDENCE_BUCKET", "evidence"))


@dataclass
class QdrantConfig:
    host: str = field(default_factory=lambda: _env("QDRANT_HOST", "localhost"))
    port: int = field(default_factory=lambda: _env_int("QDRANT_PORT", 6333))
    prefer_grpc: bool = field(default_factory=lambda: _env("QDRANT_GRPC", "false").lower() == "true")
    vector_size: int = field(default_factory=lambda: _env_int("QDRANT_VECTOR_SIZE", 768))


@dataclass
class AuthConfig:
    secret_key: str = field(default_factory=lambda: _env("JWT_SECRET", "change-me-in-production"))
    algorithm: str = "HS256"
    access_token_ttl: int = field(default_factory=lambda: _env_int("JWT_ACCESS_TTL", 30))  # minutes
    refresh_token_ttl: int = field(default_factory=lambda: _env_int("JWT_REFRESH_TTL", 7))  # days


@dataclass
class APIConfig:
    host: str = field(default_factory=lambda: _env("API_HOST", "0.0.0.0"))
    port: int = field(default_factory=lambda: _env_int("API_PORT", 8643))
    cors_origins: list[str] = field(default_factory=lambda: _env("CORS_ORIGINS", "*").split(","))
    debug: bool = field(default_factory=lambda: _env("DEBUG", "false").lower() == "true")
    workers: int = field(default_factory=lambda: _env_int("API_WORKERS", 4))
    rate_limit: int = field(default_factory=lambda: _env_int("RATE_LIMIT", 100))  # per minute


@dataclass
class LLMConfig:
    default_provider: str = field(default_factory=lambda: _env("LLM_PROVIDER", "hermes"))
    hermes_api_url: str = field(default_factory=lambda: _env("HERMES_API_URL", "http://localhost:8080"))
    hermes_api_key: str = field(default_factory=lambda: _env("HERMES_API_KEY", ""))
    openai_api_url: str = field(default_factory=lambda: _env("OPENAI_API_URL", ""))
    openai_api_key: str = field(default_factory=lambda: _env("OPENAI_API_KEY", ""))
    openai_model: str = field(default_factory=lambda: _env("OPENAI_MODEL", "gpt-4o"))
    temperature: float = field(default_factory=lambda: float(_env("LLM_TEMPERATURE", "0.2")))
    max_tokens: int = field(default_factory=lambda: _env_int("LLM_MAX_TOKENS", 8192))
    timeout: int = field(default_factory=lambda: _env_int("LLM_TIMEOUT", 120))


@dataclass
class ScanConfig:
    default_timeout: int = field(default_factory=lambda: _env_int("SCAN_TIMEOUT", 600))
    max_concurrent_tools: int = field(default_factory=lambda: _env_int("MAX_CONCURRENT_TOOLS", 5))
    tool_output_limit: int = field(default_factory=lambda: _env_int("TOOL_OUTPUT_LIMIT", 10_000_000))
    evidence_dir: Path = field(default_factory=lambda: Path(_env("EVIDENCE_DIR", "/data/evidence")))
    workspace_dir: Path = field(default_factory=lambda: Path(_env("WORKSPACE_DIR", "/data/workspace")))


@dataclass
class AppConfig:
    app_name: str = "FelconSec AI"
    version: str = "1.0.0"
    environment: str = field(default_factory=lambda: _env("ENVIRONMENT", "development"))
    log_level: str = field(default_factory=lambda: _env("LOG_LEVEL", "INFO"))
    data_dir: Path = field(default_factory=lambda: Path(_env("DATA_DIR", "/data")))

    # Sub-configs
    database: PostgresConfig = field(default_factory=PostgresConfig)
    redis: RedisConfig = field(default_factory=RedisConfig)
    rabbitmq: RabbitMQConfig = field(default_factory=RabbitMQConfig)
    minio: MinIOConfig = field(default_factory=MinIOConfig)
    qdrant: QdrantConfig = field(default_factory=QdrantConfig)
    auth: AuthConfig = field(default_factory=AuthConfig)
    api: APIConfig = field(default_factory=APIConfig)
    llm: LLMConfig = field(default_factory=LLMConfig)
    scan: ScanConfig = field(default_factory=ScanConfig)

    def validate(self) -> None:
        """Validate config on startup."""
        if self.environment == "production":
            if self.auth.secret_key == "change-me-in-production":
                raise ConfigurationError("JWT_SECRET must be changed in production")
            if self.database.password == "felconsec":
                raise ConfigurationError("Database password must be changed in production")


config = AppConfig()
