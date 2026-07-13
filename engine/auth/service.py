"""JWT auth service — SQLite-backed user management with bcrypt + PyJWT."""
from __future__ import annotations

import os
import sqlite3
import time
import uuid
from pathlib import Path
from typing import Any

import bcrypt
import jwt

# ── Constants ────────────────────────────────────────────────────────
DEFAULT_DB = Path(__file__).parent.parent / "penkimi.db"
SECRET_KEY = os.environ.get("PENKIMI_JWT_SECRET", "penkimi-dev-secret-change-in-prod")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE = 60 * 30  # 30 minutes
REFRESH_TOKEN_EXPIRE = 60 * 60 * 24 * 7  # 7 days
DEFAULT_ADMIN_USER = "admin"
DEFAULT_ADMIN_PASS = "admin"


class AuthService:
    """JWT authentication backed by SQLite. Shares the same DB file as SessionManager."""

    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(
            db_path or os.environ.get("PENKIMI_DB", str(DEFAULT_DB))
        )
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    # ── DB Setup ─────────────────────────────────────────────────────

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(str(self.db_path))
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self) -> None:
        with self._conn() as conn:
            conn.execute("""
                CREATE TABLE IF NOT EXISTS users (
                    id TEXT PRIMARY KEY,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'operator',
                    created_at INTEGER NOT NULL
                );
            """)

        # Seed default admin on first run
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id FROM users WHERE username = ?", (DEFAULT_ADMIN_USER,)
            ).fetchone()
            if not row:
                self._create_user(conn, DEFAULT_ADMIN_USER, DEFAULT_ADMIN_PASS, "admin")

    # ── Password Hashing ─────────────────────────────────────────────

    @staticmethod
    def _hash_password(password: str) -> str:
        return bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    @staticmethod
    def _verify_password(password: str, password_hash: str) -> bool:
        return bcrypt.checkpw(password.encode(), password_hash.encode())

    # ── JWT Helpers ──────────────────────────────────────────────────

    @staticmethod
    def _create_token(
        payload: dict[str, Any], secret: str = SECRET_KEY, expires_in: int = ACCESS_TOKEN_EXPIRE
    ) -> str:
        now = int(time.time())
        claims = {**payload, "iat": now, "exp": now + expires_in}
        return jwt.encode(claims, secret, algorithm=ALGORITHM)

    @staticmethod
    def decode_token(token: str, secret: str = SECRET_KEY) -> dict[str, Any]:
        """Decode and validate a JWT. Raises jwt.InvalidTokenError on failure."""
        return jwt.decode(token, secret, algorithms=[ALGORITHM])

    # ── User CRUD ────────────────────────────────────────────────────

    def _create_user(
        self, conn: sqlite3.Connection, username: str, password: str, role: str = "operator"
    ) -> str:
        user_id = uuid.uuid4().hex[:12]
        now = int(time.time())
        password_hash = self._hash_password(password)
        conn.execute(
            "INSERT INTO users (id, username, password_hash, role, created_at) VALUES (?,?,?,?,?)",
            (user_id, username, password_hash, role, now),
        )
        return user_id

    def _get_user(self, username: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id, username, password_hash, role, created_at FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        if not row:
            return None
        return dict(row)

    def _get_user_by_id(self, user_id: str) -> dict[str, Any] | None:
        with self._conn() as conn:
            row = conn.execute(
                "SELECT id, username, password_hash, role, created_at FROM users WHERE id = ?",
                (user_id,),
            ).fetchone()
        if not row:
            return None
        return dict(row)

    # ── Public API ───────────────────────────────────────────────────

    def register(self, username: str, password: str, role: str = "operator") -> str:
        """Register a new user. Returns user_id. Raises ValueError on duplicate."""
        with self._conn() as conn:
            existing = conn.execute(
                "SELECT id FROM users WHERE username = ?", (username,)
            ).fetchone()
            if existing:
                raise ValueError(f"Username '{username}' already exists")
            return self._create_user(conn, username, password, role)

    def login(self, username: str, password: str) -> dict[str, Any]:
        """Authenticate and return tokens + user info. Raises PermissionError on failure."""
        user = self._get_user(username)
        if not user or not self._verify_password(password, user["password_hash"]):
            raise PermissionError("Invalid username or password")

        user_payload = {"sub": user["id"], "username": user["username"], "role": user["role"]}
        access_token = self._create_token(
            {**user_payload, "type": "access"}, expires_in=ACCESS_TOKEN_EXPIRE
        )
        refresh_token = self._create_token(
            {**user_payload, "type": "refresh"}, expires_in=REFRESH_TOKEN_EXPIRE
        )

        return {
            "access_token": access_token,
            "refresh_token": refresh_token,
            "token_type": "bearer",
            "expires_in": ACCESS_TOKEN_EXPIRE,
            "user": {
                "id": user["id"],
                "username": user["username"],
                "role": user["role"],
                "created_at": user["created_at"],
            },
        }

    def verify_token(self, token: str) -> dict[str, Any]:
        """Decode and validate an access token. Raises jwt.InvalidTokenError."""
        payload = self.decode_token(token)
        if payload.get("type") != "access":
            raise ValueError("Not an access token")
        # Confirm user still exists
        user = self._get_user_by_id(payload["sub"])
        if not user:
            raise ValueError("User no longer exists")
        return {
            "sub": user["id"],
            "username": user["username"],
            "role": user["role"],
            "exp": payload["exp"],
            "iat": payload["iat"],
        }

    def refresh(self, refresh_token: str) -> dict[str, str]:
        """Issue a new access token from a valid refresh token."""
        payload = self.decode_token(refresh_token)
        if payload.get("type") != "refresh":
            raise ValueError("Not a refresh token")

        user = self._get_user_by_id(payload["sub"])
        if not user:
            raise ValueError("User no longer exists")

        user_payload = {"sub": user["id"], "username": user["username"], "role": user["role"]}
        new_access = self._create_token(
            {**user_payload, "type": "access"}, expires_in=ACCESS_TOKEN_EXPIRE
        )
        return {"access_token": new_access, "token_type": "bearer", "expires_in": ACCESS_TOKEN_EXPIRE}
