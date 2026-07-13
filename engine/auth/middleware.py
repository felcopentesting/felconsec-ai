"""FastAPI auth dependencies — inject user from JWT into route handlers."""
from __future__ import annotations

import os
from typing import Callable

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from .models import UserPayload
from .service import AuthService

# ── Bearer scheme ────────────────────────────────────────────────────
_bearer = HTTPBearer(auto_error=False)

# ── Singleton AuthService ───────────────────────────────────────────
_auth_service: AuthService | None = None


def get_auth_service() -> AuthService:
    """Lazy-init AuthService singleton (shares DB with session manager)."""
    global _auth_service
    if _auth_service is None:
        _auth_service = AuthService()
    return _auth_service


# ── Core dependency ──────────────────────────────────────────────────
async def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
) -> UserPayload:
    """Extract and validate the JWT from the Authorization header.

    Raises 401 on missing/invalid token.
    """
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )

    token = credentials.credentials
    try:
        payload = get_auth_service().verify_token(token)
    except jwt.ExpiredSignatureError:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    except (jwt.InvalidTokenError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid token: {exc}",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return UserPayload(**payload)


# ── Role guard factory ──────────────────────────────────────────────
def require_role(role: str) -> Callable:
    """Return a dependency that enforces a specific role.

    Usage::

        @router.get("/admin-only")
        async def admin_panel(user: UserPayload = Depends(require_role("admin"))):
            ...
    """

    async def _check_role(user: UserPayload = Depends(get_current_user)) -> UserPayload:
        if user.role != role and user.role != "admin":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Role '{role}' required. Current role: {user.role}",
            )
        return user

    return _check_role
