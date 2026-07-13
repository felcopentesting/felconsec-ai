"""API middleware — auth, rate limiting, request logging, CORS."""
from __future__ import annotations

import logging
import time
from collections.abc import Callable
from typing import Any

from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from starlette.middleware.base import BaseHTTPMiddleware

from felconsec.api.auth.service import decode_token
from felconsec.core import config
from felconsec.core.errors import (
    AuthenticationError, AuthorizationError, FelconsecError,
    RateLimitError,
)

logger = logging.getLogger(__name__)


class AuthMiddleware(BaseHTTPMiddleware):
    """JWT authentication middleware.

    Skips auth for: /auth/*, /health, /docs, /openapi.json, /redoc
    """

    PUBLIC_PATHS = {"/auth", "/health", "/docs", "/openapi.json", "/redoc", "/"}

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        path = request.url.path

        # Skip auth for public paths
        if any(path.startswith(p) for p in self.PUBLIC_PATHS):
            return await call_next(request)

        # Extract token
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return JSONResponse(
                status_code=401,
                content={"code": "AUTH_ERROR", "message": "Missing or invalid Authorization header"},
            )

        token = auth_header[7:]

        try:
            payload = decode_token(token)
            request.state.user = payload.get("sub", "")
            request.state.role = payload.get("role", "viewer")
            request.state.token_payload = payload
        except AuthenticationError as e:
            return JSONResponse(status_code=401, content=e.to_dict())

        return await call_next(request)


class RateLimitMiddleware(BaseHTTPMiddleware):
    """Simple in-memory rate limiter (swappable with Redis)."""

    def __init__(self, app: FastAPI, requests_per_minute: int = 100) -> None:
        super().__init__(app)
        self._requests_per_minute = requests_per_minute
        self._buckets: dict[str, list[float]] = {}

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        client_ip = request.client.host if request.client else "unknown"
        now = time.monotonic()

        # Clean old entries
        bucket = self._buckets.setdefault(client_ip, [])
        self._buckets[client_ip] = [t for t in bucket if now - t < 60]

        if len(self._buckets[client_ip]) >= self._requests_per_minute:
            return JSONResponse(
                status_code=429,
                content={"code": "RATE_LIMITED", "message": "Rate limit exceeded. Try again in 60s."},
            )

        self._buckets[client_ip].append(now)
        return await call_next(request)


class RequestLoggingMiddleware(BaseHTTPMiddleware):
    """Logs all requests with duration."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        start = time.monotonic()
        response = await call_next(request)
        duration = (time.monotonic() - start) * 1000
        logger.info(
            "%s %s -> %d (%.1fms)",
            request.method, request.url.path, response.status_code, duration,
        )
        return response


class ErrorHandlingMiddleware(BaseHTTPMiddleware):
    """Catches all exceptions and returns structured JSON errors."""

    async def dispatch(self, request: Request, call_next: Callable) -> Response:
        try:
            return await call_next(request)
        except FelconsecError as e:
            return JSONResponse(status_code=e.status_code, content=e.to_dict())
        except Exception as e:
            logger.exception("Unhandled exception")
            return JSONResponse(
                status_code=500,
                content={
                    "code": "INTERNAL_ERROR",
                    "message": "An unexpected error occurred",
                    "error_id": "",
                },
            )


def setup_middleware(app: FastAPI) -> None:
    """Register all middleware in order."""
    # Error handling must be outermost (first registered)
    app.add_middleware(ErrorHandlingMiddleware)
    app.add_middleware(RequestLoggingMiddleware)
    app.add_middleware(RateLimitMiddleware, requests_per_minute=config.api.rate_limit)
    app.add_middleware(AuthMiddleware)
