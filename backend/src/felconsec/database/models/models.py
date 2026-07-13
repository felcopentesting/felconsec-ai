"""SQLAlchemy ORM models — normalized, UUID PKs, soft delete, audit logs."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import (
    Column, String, Text, Integer, Float, Boolean, DateTime, ForeignKey,
    Enum as SAEnum, JSON, Index, UniqueConstraint, LargeBinary, Numeric,
)
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship

from felconsec.core.di.container import container
from felconsec.core.interfaces.tool import Finding


class Base(DeclarativeBase):
    """Base for all models."""

    __abstract__ = True

    id: Mapped[str] = mapped_column(
        String(32), primary_key=True,
        default=lambda: uuid.uuid4().hex[:16],
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        onupdate=lambda: datetime.now(timezone.utc),
    )
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    def soft_delete(self) -> None:
        self.deleted_at = datetime.now(timezone.utc)

    def to_dict(self) -> dict:
        return {
            c.name: (
                c.value if hasattr(c, "value")
                else str(getattr(self, c.name)) if isinstance(getattr(self, c.name), datetime)
                else getattr(self, c.name)
            )
            for c in self.__table__.columns
        }


# ── Target ─────────────────────────────────────────────────────────────────

class Target(Base):
    __tablename__ = "targets"
    __table_args__ = (
        Index("idx_target_domain", "domain"),
        Index("idx_target_status", "status"),
    )

    domain: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    organization: Mapped[str | None] = mapped_column(String(256), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="pending")  # pending | scanning | completed | failed
    tags: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    extra_data: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    source: Mapped[str | None] = mapped_column(String(64), nullable=True)

    sessions = relationship("ScanSession", back_populates="target")


# ── Scan Session ──────────────────────────────────────────────────────────

class ScanSession(Base):
    __tablename__ = "scan_sessions"
    __table_args__ = (
        Index("idx_session_target", "target_id"),
        Index("idx_session_status", "status"),
        Index("idx_session_created", "created_at"),
    )

    target_id: Mapped[str] = mapped_column(ForeignKey("targets.id"), nullable=False)
    workflow_type: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="pending")
    progress: Mapped[float] = mapped_column(Float, default=0.0)
    started_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    parameters: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)

    target = relationship("Target", back_populates="sessions")
    agents = relationship("AgentRun", back_populates="session")
    findings_rel = relationship("FindingModel", back_populates="session")
    events = relationship("EventLog", back_populates="session")


# ── Agent Run ──────────────────────────────────────────────────────────────

class AgentRun(Base):
    __tablename__ = "agent_runs"
    __table_args__ = (
        Index("idx_agent_run_session", "session_id"),
        Index("idx_agent_run_type", "agent_type"),
    )

    session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    agent_type: Mapped[str] = mapped_column(String(64), nullable=False)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="pending")
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    duration_ms: Mapped[int | None] = mapped_column(Integer, nullable=True)
    summary: Mapped[str | None] = mapped_column(Text, nullable=True)
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    plan: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    output: Mapped[str | None] = mapped_column(Text, nullable=True)

    session = relationship("ScanSession", back_populates="agents")
    findings_rel = relationship("FindingModel", back_populates="agent_run")


# ── Finding ────────────────────────────────────────────────────────────────

class FindingModel(Base):
    __tablename__ = "findings"
    __table_args__ = (
        Index("idx_finding_session", "session_id"),
        Index("idx_finding_severity", "severity"),
        Index("idx_finding_cve", "cve_id"),
    )

    session_id: Mapped[str] = mapped_column(ForeignKey("scan_sessions.id"), nullable=False)
    agent_run_id: Mapped[str | None] = mapped_column(ForeignKey("agent_runs.id"), nullable=True)
    target_id: Mapped[str | None] = mapped_column(ForeignKey("targets.id"), nullable=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    description: Mapped[str | None] = mapped_column(Text, nullable=True)
    severity: Mapped[str] = mapped_column(String(16), default="info")
    cvss_score: Mapped[float] = mapped_column(Float, default=0.0)
    cvss_vector: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cwe_id: Mapped[str | None] = mapped_column(String(16), nullable=True)
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    evidence: Mapped[str | None] = mapped_column(Text, nullable=True)
    reproduction: Mapped[str | None] = mapped_column(Text, nullable=True)
    impact: Mapped[str | None] = mapped_column(Text, nullable=True)
    likelihood: Mapped[str | None] = mapped_column(String(16), nullable=True)
    patch: Mapped[str | None] = mapped_column(Text, nullable=True)
    references: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    tool_name: Mapped[str | None] = mapped_column(String(64), nullable=True)
    endpoint: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    parameter: Mapped[str | None] = mapped_column(String(256), nullable=True)
    payload: Mapped[str | None] = mapped_column(Text, nullable=True)
    validated: Mapped[bool] = mapped_column(Boolean, default=False)
    validated_by: Mapped[str | None] = mapped_column(String(128), nullable=True)
    extra_data: Mapped[dict | None] = mapped_column(JSON, nullable=True)

    session = relationship("ScanSession", back_populates="findings_rel")
    agent_run = relationship("AgentRun", back_populates="findings_rel")

    def to_finding(self) -> Finding:
        return Finding(
            id=self.id,
            title=self.title or "",
            description=self.description or "",
            severity=self.severity,
            cvss=self.cvss_score,
            cwe=self.cwe_id or "",
            evidence=self.evidence or "",
            reproduction=self.reproduction or "",
            impact=self.impact or "",
            likelihood=self.likelihood or "",
            patch=self.patch or "",
            references=self.references or [],
            tool_name=self.tool_name or "",
            target=self.endpoint or "",
            extra_data=self.extra_data or {},
        )


# ── Event Log ──────────────────────────────────────────────────────────────

class EventLog(Base):
    __tablename__ = "event_logs"
    __table_args__ = (
        Index("idx_event_log_session", "session_id"),
        Index("idx_event_log_type", "event_type"),
        Index("idx_event_log_created", "created_at"),
    )

    session_id: Mapped[str | None] = mapped_column(ForeignKey("scan_sessions.id"), nullable=True)
    event_type: Mapped[str] = mapped_column(String(64), nullable=False)
    source: Mapped[str | None] = mapped_column(String(64), nullable=True)
    data: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    level: Mapped[str] = mapped_column(String(16), default="INFO")

    session = relationship("ScanSession", back_populates="events")


# ── Agent Config ───────────────────────────────────────────────────────────

class AgentConfigModel(Base):
    __tablename__ = "agent_configs"

    agent_type: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    provider: Mapped[str | None] = mapped_column(String(64), nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    system_prompt: Mapped[str | None] = mapped_column(Text, nullable=True)
    parameters: Mapped[dict | None] = mapped_column(JSON, nullable=True)


# ── User ───────────────────────────────────────────────────────────────────

class User(Base):
    __tablename__ = "users"

    username: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    email: Mapped[str | None] = mapped_column(String(256), nullable=True, unique=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="operator")  # admin | operator | viewer
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_login: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    permissions: Mapped[dict | None] = mapped_column(JSON, nullable=True)


# ── API Key ────────────────────────────────────────────────────────────────

class APIKey(Base):
    __tablename__ = "api_keys"

    key_hash: Mapped[str] = mapped_column(String(128), nullable=False, unique=True)
    name: Mapped[str] = mapped_column(String(128), nullable=False)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), nullable=False)
    role: Mapped[str] = mapped_column(String(32), default="operator")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ── Audit Log ──────────────────────────────────────────────────────────────

class AuditLog(Base):
    __tablename__ = "audit_logs"
    __table_args__ = (
        Index("idx_audit_user", "user_id"),
        Index("idx_audit_action", "action"),
        Index("idx_audit_created", "created_at"),
    )

    user_id: Mapped[str | None] = mapped_column(ForeignKey("users.id"), nullable=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_type: Mapped[str] = mapped_column(String(64), nullable=False)
    resource_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    details: Mapped[dict | None] = mapped_column(JSON, nullable=True)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    user_agent: Mapped[str | None] = mapped_column(String(512), nullable=True)
    success: Mapped[bool] = mapped_column(Boolean, default=True)
