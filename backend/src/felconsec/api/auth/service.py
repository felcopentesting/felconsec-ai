"""Auth service — JWT creation, verification, password hashing."""
from __future__ import annotations

import hashlib
import hmac
import logging
import secrets
import time
from datetime import datetime, timezone
from typing import Any

import jwt as pyjwt

from felconsec.core import config
from felconsec.core.errors import AuthenticationError, AuthorizationError

logger = logging.getLogger(__name__)


def hash_password(password: str) -> str:
    """Hash password with PBKDF2-SHA256 and random salt."""
    salt = secrets.token_hex(16)
    pwd_hash = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
    return f"{salt}:{pwd_hash.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """Verify password against stored hash."""
    try:
        salt, pwd_hash = stored.split(":", 1)
        computed = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 100_000)
        return hmac.compare_digest(computed.hex(), pwd_hash)
    except (ValueError, AttributeError):
        return False


def create_access_token(user_id: str, role: str = "operator") -> str:
    """Create JWT access token."""
    now = int(time.time())
    payload = {
        "sub": user_id,
        "role": role,
        "iat": now,
        "exp": now + config.auth.access_token_ttl * 60,
        "type": "access",
    }
    return pyjwt.encode(payload, config.auth.secret_key, algorithm=config.auth.algorithm)


def create_refresh_token(user_id: str) -> str:
    """Create JWT refresh token."""
    now = int(time.time())
    payload = {
        "sub": user_id,
        "iat": now,
        "exp": now + config.auth.refresh_token_ttl * 86400,
        "type": "refresh",
    }
    return pyjwt.encode(payload, config.auth.secret_key, algorithm=config.auth.algorithm)


def decode_token(token: str) -> dict[str, Any]:
    """Decode and validate JWT token. Raises AuthenticationError on failure."""
    try:
        payload = pyjwt.decode(
            token,
            config.auth.secret_key,
            algorithms=[config.auth.algorithm],
        )
        return payload
    except pyjwt.ExpiredSignatureError:
        raise AuthenticationError("Token expired")
    except pyjwt.InvalidTokenError as e:
        raise AuthenticationError(f"Invalid token: {e}")


def verify_role(payload: dict[str, Any], required_role: str) -> None:
    """Verify user has required role. Raises AuthorizationError."""
    role = payload.get("role", "")
    role_hierarchy = {"admin": 3, "operator": 2, "viewer": 1}
    required = role_hierarchy.get(required_role, 0)
    actual = role_hierarchy.get(role, 0)
    if actual < required:
        raise AuthorizationError(f"Role '{role}' insufficient. Required: '{required_role}'")
