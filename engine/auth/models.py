"""Pydantic models for auth requests and responses."""
from __future__ import annotations

from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    password: str = Field(..., min_length=6, max_length=128)


class LoginRequest(BaseModel):
    username: str
    password: str


class TokenRefreshRequest(BaseModel):
    refresh_token: str


class TokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int = 1800  # 30 minutes


class UserResponse(BaseModel):
    id: str
    username: str
    role: str
    created_at: int


class UserPayload(BaseModel):
    """Decoded JWT payload for a user."""
    sub: str  # user id
    username: str
    role: str
    exp: int
    iat: int
    type: str  # "access" or "refresh"
