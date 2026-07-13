"""Session management — SQLite-backed, Shannon-style config persistence.
Supports create/resume/list with full state serialization."""
from __future__ import annotations

import sqlite3
import json
import time
import uuid
from pathlib import Path
from typing import Any

from .schema import Session, Finding, PentestPhase

DEFAULT_DB = Path(__file__).parent.parent / "penkimi.db"


class SessionManager:
    """Manages scan sessions with SQLite persistence."""

    def __init__(self, db_path: str | Path | None = None):
        self.db_path = Path(db_path or DEFAULT_DB)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @staticmethod
    def generate_id() -> str:
        return uuid.uuid4().hex[:12]

    def _init_db(self) -> None:
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.executescript("""
                CREATE TABLE IF NOT EXISTS sessions (
                    id TEXT PRIMARY KEY,
                    target TEXT NOT NULL,
                    model TEXT NOT NULL DEFAULT 'llama3.1:8b',
                    status TEXT NOT NULL DEFAULT 'active',
                    current_phase TEXT NOT NULL DEFAULT 'pre-recon',
                    created_at INTEGER NOT NULL,
                    updated_at INTEGER NOT NULL,
                    config TEXT NOT NULL DEFAULT '{}'
                );
                CREATE TABLE IF NOT EXISTS findings (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    title TEXT NOT NULL,
                    description TEXT,
                    evidence TEXT,
                    tool TEXT,
                    cwe TEXT DEFAULT '',
                    cvss REAL DEFAULT 0.0,
                    phase TEXT DEFAULT 'recon',
                    remediation TEXT DEFAULT '',
                    created_at INTEGER NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(id)
                );
                CREATE TABLE IF NOT EXISTS assets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    metadata TEXT DEFAULT '{}',
                    FOREIGN KEY (session_id) REFERENCES sessions(id)
                );
                CREATE TABLE IF NOT EXISTS credentials (
                    id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    service TEXT,
                    username TEXT,
                    password TEXT,
                    hash TEXT,
                    source TEXT,
                    created_at INTEGER NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(id)
                );
                CREATE TABLE IF NOT EXISTS pipeline_state (
                    session_id TEXT PRIMARY KEY,
                    state_json TEXT NOT NULL,
                    FOREIGN KEY (session_id) REFERENCES sessions(id)
                );
                CREATE TABLE IF NOT EXISTS agent_graph (
                    session_id TEXT NOT NULL,
                    agent_id TEXT NOT NULL,
                    name TEXT,
                    parent_id TEXT,
                    status TEXT DEFAULT 'running',
                    task TEXT DEFAULT '',
                    skills TEXT DEFAULT '[]',
                    PRIMARY KEY (session_id, agent_id),
                    FOREIGN KEY (session_id) REFERENCES sessions(id)
                );
            """)

    # ── Session CRUD ────────────────────────────────────────

    def create_session(self, target: str, model: str = "llama3.1:8b",
                       session_id: str | None = None,
                       config: dict[str, Any] | None = None) -> Session:
        now = int(time.time() * 1000)
        sid = session_id or uuid.uuid4().hex[:12]
        session = Session(
            id=sid,
            target=target,
            model=model,
            status="active",
            current_phase="pre-recon",
            created_at=now,
            updated_at=now,
            config=config or {},
        )
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute(
                "INSERT INTO sessions (id, target, model, status, current_phase, created_at, updated_at, config) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (sid, target, model, "active", "pre-recon", now, now, json.dumps(config or {})),
            )
        return session

    def get_session(self, session_id: str) -> Session | None:
        with sqlite3.connect(str(self.db_path)) as conn:
            row = conn.execute("SELECT * FROM sessions WHERE id = ?", (session_id,)).fetchone()
        if not row:
            return None
        return Session(
            id=row[0], target=row[1], model=row[2], status=row[3],
            current_phase=row[4], created_at=row[5], updated_at=row[6],
            config=json.loads(row[7]),
        )

    def list_sessions(self) -> list[dict[str, Any]]:
        with sqlite3.connect(str(self.db_path)) as conn:
            rows = conn.execute(
                "SELECT id, target, model, status, current_phase, created_at, updated_at FROM sessions ORDER BY updated_at DESC"
            ).fetchall()
        return [{"id": r[0], "target": r[1], "model": r[2], "status": r[3],
                  "current_phase": r[4], "created_at": r[5], "updated_at": r[6]} for r in rows]

    def update_phase(self, session_id: str, phase: PentestPhase) -> None:
        now = int(time.time() * 1000)
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("UPDATE sessions SET current_phase = ?, updated_at = ? WHERE id = ?",
                         (phase, now, session_id))

    def update_status(self, session_id: str, status: str) -> None:
        now = int(time.time() * 1000)
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("UPDATE sessions SET status = ?, updated_at = ? WHERE id = ?",
                         (status, now, session_id))

    # ── Findings ────────────────────────────────────────────

    def add_finding(self, session_id: str, severity: str, title: str,
                    description: str = "", evidence: str = "", tool: str = "",
                    cwe: str = "", cvss: float = 0.0, phase: str = "recon",
                    remediation: str = "") -> Finding:
        fid = uuid.uuid4().hex[:12]
        now = int(time.time() * 1000)
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute(
                "INSERT INTO findings (id, session_id, severity, title, description, evidence, "
                "tool, cwe, cvss, phase, remediation, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (fid, session_id, severity, title, description, evidence, tool, cwe, cvss, phase, remediation, now),
            )
        return Finding(id=fid, session_id=session_id, severity=severity, title=title,
                       description=description, evidence=evidence, tool=tool, cwe=cwe, cvss=cvss, phase=phase, remediation=remediation)

    def get_findings(self, session_id: str) -> list[Finding]:
        with sqlite3.connect(str(self.db_path)) as conn:
            rows = conn.execute(
                "SELECT id, session_id, severity, title, description, evidence, tool, cwe, cvss, phase, remediation "
                "FROM findings WHERE session_id = ? ORDER BY created_at DESC", (session_id,)
            ).fetchall()
        return [Finding(id=r[0], session_id=r[1], severity=r[2], title=r[3],
                        description=r[4] or "", evidence=r[5] or "", tool=r[6] or "",
                        cwe=r[7] or "", cvss=r[8], phase=r[9], remediation=r[10] or "") for r in rows]

    # ── Pipeline State ──────────────────────────────────────

    def save_pipeline_state(self, session_id: str, state: dict[str, Any]) -> None:
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO pipeline_state (session_id, state_json) VALUES (?, ?)",
                (session_id, json.dumps(state, default=str)),
            )

    def load_pipeline_state(self, session_id: str) -> dict[str, Any] | None:
        with sqlite3.connect(str(self.db_path)) as conn:
            row = conn.execute("SELECT state_json FROM pipeline_state WHERE session_id = ?",
                               (session_id,)).fetchone()
        return json.loads(row[0]) if row else None

    # ── Agent Graph Persistence ─────────────────────────────

    def save_agent_graph(self, session_id: str, agents: list[dict[str, Any]]) -> None:
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute("DELETE FROM agent_graph WHERE session_id = ?", (session_id,))
            for a in agents:
                conn.execute(
                    "INSERT INTO agent_graph (session_id, agent_id, name, parent_id, status, task, skills) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (session_id, a["agent_id"], a.get("name", ""), a.get("parent_id"),
                     a.get("status", "running"), a.get("task", ""), json.dumps(a.get("skills", []))),
                )

    def load_agent_graph(self, session_id: str) -> list[dict[str, Any]]:
        with sqlite3.connect(str(self.db_path)) as conn:
            rows = conn.execute(
                "SELECT agent_id, name, parent_id, status, task, skills FROM agent_graph WHERE session_id = ?",
                (session_id,)
            ).fetchall()
        return [{"agent_id": r[0], "name": r[1], "parent_id": r[2], "status": r[3],
                 "task": r[4], "skills": json.loads(r[5])} for r in rows]

    # ── Credentials ─────────────────────────────────────────

    def add_credential(self, session_id: str, service: str = "",
                       username: str = "", password: str = "", hash: str = "",
                       source: str = "") -> dict[str, Any]:
        cid = uuid.uuid4().hex[:12]
        now = int(time.time() * 1000)
        with sqlite3.connect(str(self.db_path)) as conn:
            conn.execute(
                "INSERT INTO credentials (id, session_id, service, username, password, hash, source, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (cid, session_id, service, username, password, hash, source, now),
            )
        return {"id": cid, "session_id": session_id, "service": service,
                "username": username, "source": source}

    def get_credentials(self, session_id: str) -> list[dict[str, Any]]:
        with sqlite3.connect(str(self.db_path)) as conn:
            rows = conn.execute(
                "SELECT id, session_id, service, username, password, hash, source, created_at "
                "FROM credentials WHERE session_id = ? ORDER BY created_at DESC", (session_id,)
            ).fetchall()
        return [{"id": r[0], "session_id": r[1], "service": r[2], "username": r[3],
                 "source": r[5]} for r in rows]

    # ── Cleanup ─────────────────────────────────────────────

    def delete_session(self, session_id: str) -> None:
        with sqlite3.connect(str(self.db_path)) as conn:
            for table in ("findings", "assets", "credentials", "pipeline_state", "agent_graph"):
                conn.execute(f"DELETE FROM {table} WHERE session_id = ?", (session_id,))
            conn.execute("DELETE FROM sessions WHERE id = ?", (session_id,))
