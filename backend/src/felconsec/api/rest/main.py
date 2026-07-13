"""FelconSec AI — Main FastAPI application.

Enterprise-grade AI Offensive Security Platform.
Hermes reasons. Tools execute. Findings are validated. Reports are evidence-based.
"""
from __future__ import annotations

import json
import logging
import os
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse

from felconsec.api.auth.service import (
    create_access_token, create_refresh_token, decode_token,
    hash_password, verify_password,
)
from felconsec.api.middleware.middleware import setup_middleware
from felconsec.core import config
from felconsec.core.di.container import Container, container
from felconsec.core.errors import (
    AuthenticationError, AuthorizationError, NotFoundError, ValidationError,
)
from felconsec.core.events.event_bus import DomainEvent, event_bus
from felconsec.core.interfaces.agent import AgentContext, AgentResult
from felconsec.core.interfaces.tool import Finding, ToolResult
from felconsec.database import db

logger = logging.getLogger(__name__)

# ── Lifespan ───────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifecycle."""
    logger.info("=== FelconSec AI v%s starting ===", config.version)
    logger.info("Environment: %s", config.environment)
    logger.info("Database: %s@%s:%d/%s", config.database.user, config.database.host, config.database.port, config.database.database)
    logger.info("LLM Provider: %s", config.llm.default_provider)

    # Initialize database
    await db.initialize()
    logger.info("Database connected")

    # Register components
    await _register_components()

    # Publish startup event
    await event_bus.publish(DomainEvent(
        type="system:startup",
        source="felconsec",
        data={"version": config.version, "environment": config.environment},
    ))

    yield

    # Shutdown
    await event_bus.publish(DomainEvent(type="system:shutdown", source="felconsec"))
    await db.dispose()
    logger.info("FelconSec AI shutdown complete")


async def _register_components():
    """Register all services in the DI container."""
    from felconsec.llm.interfaces import register_provider
    from felconsec.llm.hermes.provider import HermesProvider
    from felconsec.llm.openai.provider import OpenAIProvider

    register_provider("hermes", HermesProvider)
    register_provider("openai", OpenAIProvider)

    # Register LLM provider in container
    from felconsec.core.interfaces.llm import ILLMProvider
    from felconsec.llm.interfaces import create_provider
    try:
        provider = create_provider()
        container.register(ILLMProvider, instance=provider)
        logger.info("LLM provider '%s' registered", provider.name)
    except Exception as e:
        logger.warning("LLM provider not available: %s", e)


# ── App ────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="FelconSec AI",
    description="Enterprise-grade AI Offensive Security Platform — Hermes-driven penetration testing with validated findings.",
    version=config.version,
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
    openapi_url="/openapi.json",
)

# CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Middleware
setup_middleware(app)


# ── Health ─────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    """System health check."""
    db_ok = await db.health()
    return {
        "status": "ok" if db_ok else "degraded",
        "version": config.version,
        "environment": config.environment,
        "database": "connected" if db_ok else "disconnected",
        "llm_provider": config.llm.default_provider,
    }


@app.get("/")
async def root():
    return {
        "app": "FelconSec AI",
        "version": config.version,
        "docs": "/docs",
        "health": "/health",
    }


# ── Auth ───────────────────────────────────────────────────────────────────

# Default credentials — CHANGE IN PRODUCTION
DEFAULT_USER = os.environ.get("FELCONSEC_USER", "admin")
DEFAULT_PASS_HASH = hash_password(os.environ.get("FELCONSEC_PASS", "felconsec"))


class TokenResponse:
    pass


@app.post("/auth/login")
async def login(request: Request):
    """Authenticate and receive JWT tokens."""
    body = await request.json()
    username = body.get("username", "")
    password = body.get("password", "")

    if username != DEFAULT_USER or not verify_password(password, DEFAULT_PASS_HASH):
        raise AuthenticationError("Invalid credentials")

    user_id = uuid4().hex[:16]
    return {
        "access_token": create_access_token(user_id, "admin"),
        "refresh_token": create_refresh_token(user_id),
        "token_type": "bearer",
    }


@app.post("/auth/refresh")
async def refresh_token(request: Request):
    """Refresh access token."""
    body = await request.json()
    token = body.get("refresh_token", "")
    payload = decode_token(token)

    if payload.get("type") != "refresh":
        raise AuthenticationError("Invalid token type")

    return {
        "access_token": create_access_token(payload["sub"], payload.get("role", "operator")),
        "token_type": "bearer",
    }


# ── Targets ────────────────────────────────────────────────────────────────

_targets: dict[str, dict[str, Any]] = {}


@app.post("/api/targets")
async def create_target(request: Request):
    """Register a new target for scanning."""
    body = await request.json()
    domain = body.get("domain", "").strip()
    if not domain:
        raise ValidationError("Domain is required")

    target_id = uuid4().hex[:16]
    target = {
        "id": target_id,
        "domain": domain,
        "status": "pending",
        "created_at": time.time(),
        "tags": body.get("tags", []),
        "sessions": [],
    }
    _targets[target_id] = target
    return target


@app.get("/api/targets")
async def list_targets():
    """List all targets."""
    return {"targets": sorted(_targets.values(), key=lambda t: t["created_at"], reverse=True)}


@app.get("/api/targets/{target_id}")
async def get_target(target_id: str):
    """Get target details."""
    target = _targets.get(target_id)
    if not target:
        raise NotFoundError(f"Target '{target_id}' not found")
    return target


# ── Models / Agents ────────────────────────────────────────────────────────

AVAILABLE_MODELS = [
    {"id": "big-pickle", "name": "Big Pickle", "provider": "hermes"},
    {"id": "gpt-4o", "name": "GPT-4o", "provider": "openai"},
    {"id": "claude-sonnet-4", "name": "Claude Sonnet 4", "provider": "openai"},
    {"id": "gpt-4o-mini", "name": "GPT-4o Mini", "provider": "openai"},
    {"id": "llama-3-70b", "name": "Llama 3 70B", "provider": "openai"},
]

AGENT_TYPES = [
    {"id": "planner", "name": "Planner", "icon": "🧠", "description": "Scope analysis and execution planning"},
    {"id": "recon", "name": "Recon", "icon": "🔍", "description": "Subdomain enumeration, port scanning, tech detection"},
    {"id": "attack_surface", "name": "Attack Surface", "icon": "🎯", "description": "Endpoint enumeration and parameter discovery"},
    {"id": "fingerprint", "name": "Fingerprint", "icon": "🖐️", "description": "Technology fingerprinting and version detection"},
    {"id": "auth", "name": "Authentication", "icon": "🔐", "description": "Authentication mechanism testing"},
    {"id": "authorization", "name": "Authorization", "icon": "🛡️", "description": "Access control and privilege testing"},
    {"id": "browser", "name": "Browser", "icon": "🌐", "description": "Client-side vulnerability testing"},
    {"id": "api", "name": "API", "icon": "📡", "description": "REST + GraphQL API endpoint testing"},
    {"id": "business_logic", "name": "Business Logic", "icon": "🧩", "description": "Business logic flaw detection"},
    {"id": "validation", "name": "Validation", "icon": "✅", "description": "Finding validation and reproduction"},
    {"id": "report", "name": "Report", "icon": "📄", "description": "Professional report generation"},
]

# Agent configurations (per-agent model selection)
_agent_configs: dict[str, dict] = {
    agent["id"]: {
        "agent_type": agent["id"],
        "model": "big-pickle",
        "provider": "hermes",
        "enabled": True,
        "params": {},
    }
    for agent in AGENT_TYPES
}


@app.get("/api/models")
async def list_models():
    """List all available LLM models for agent assignment."""
    return {"models": AVAILABLE_MODELS}


@app.get("/api/agents")
async def list_agents():
    """List all agent types with their current configurations."""
    result = []
    for agent_def in AGENT_TYPES:
        cfg = _agent_configs[agent_def["id"]]
        result.append({**agent_def, **cfg})
    return {"agents": result}


@app.patch("/api/agents/{agent_type}")
async def update_agent_config(agent_type: str, request: Request):
    """Update an agent's model/provider/params configuration."""
    if agent_type not in _agent_configs:
        raise NotFoundError(f"Agent '{agent_type}' not found")
    body = await request.json()
    config_entry = _agent_configs[agent_type]
    if "model" in body:
        config_entry["model"] = body["model"]
    if "provider" in body:
        config_entry["provider"] = body["provider"]
    if "enabled" in body:
        config_entry["enabled"] = body["enabled"]
    if "params" in body:
        config_entry["params"].update(body["params"])
    return config_entry


# ── Scan Sessions ──────────────────────────────────────────────────────────

_sessions: dict[str, dict[str, Any]] = {}
_scan_tasks: dict[str, Any] = {}


@app.post("/api/scan")
async def start_scan(request: Request):
    """Start a new scan session."""
    body = await request.json()
    target = body.get("target", "").strip()
    workflow = body.get("workflow", "full-audit")
    model = body.get("model", "big-pickle")

    if not target:
        raise ValidationError("Target is required")

    session_id = uuid4().hex[:16]
    session = {
        "id": session_id,
        "target": target,
        "workflow": workflow,
        "model": model,
        "status": "queued",
        "progress": 0.0,
        "findings": [],
        "agents": {},
        "created_at": time.time(),
        "completed_at": None,
        "error": None,
    }
    _sessions[session_id] = session

    # Launch async scan
    task = asyncio.create_task(_run_scan(session_id, target, workflow))
    _scan_tasks[session_id] = task

    return {"session_id": session_id, "status": "queued"}


async def _run_scan(session_id: str, target: str, workflow: str):
    """Background scan execution."""
    session = _sessions.get(session_id)
    if not session:
        return

    session["status"] = "running"
    first = True

    # Determine agent order based on workflow
    if workflow == "web-quick":
        agent_order = ["planner", "recon", "attack_surface", "browser", "api", "report"]
    elif workflow == "api-audit":
        agent_order = ["planner", "recon", "api", "validation", "report"]
    else:
        agent_order = [a["id"] for a in AGENT_TYPES]

    for i, agent_type in enumerate(agent_order):
        if session["status"] == "cancelled":
            break

        cfg = _agent_configs.get(agent_type, {})
        if not cfg.get("enabled", True):
            continue

        # Notify agent started
        agent_key = f"agent_{agent_type}"
        session["agents"][agent_key] = {
            "type": agent_type,
            "status": "running",
            "findings_count": 0,
            "duration": 0,
        }

        # Simulate agent execution (in production, this would invoke actual agents)
        await asyncio.sleep(0.5 + (i * 0.3))

        # Mock findings
        mock_findings = []
        if agent_type == "recon":
            mock_findings = [
                Finding(title=f"Open port 80 on {target}", severity="info", description="HTTP service detected"),
                Finding(title=f"Open port 443 on {target}", severity="info", description="HTTPS service detected"),
            ]
        elif agent_type == "fingerprint":
            mock_findings = [
                Finding(title="Technology: Nginx 1.24", severity="info", description="Web server detected"),
            ]
        elif agent_type == "auth":
            mock_findings = [
                Finding(title="No MFA on login", severity="medium", description="Login lacks multi-factor authentication"),
            ]

        session["findings"].extend(mock_findings)
        session["agents"][agent_key] = {
            "type": agent_type,
            "status": "completed",
            "findings_count": len(mock_findings),
            "duration": 0.5 + (i * 0.3),
        }
        session["progress"] = ((i + 1) / len(agent_order)) * 100

        # Publish events for WebSocket
        await event_bus.publish(DomainEvent(
            type="agent:completed",
            source=agent_type,
            data={"session_id": session_id, "findings_count": len(mock_findings)},
            session_id=session_id,
        ))

    session["status"] = "completed"
    session["completed_at"] = time.time()
    session["progress"] = 100.0


@app.get("/api/sessions")
async def list_sessions():
    """List all scan sessions."""
    return {
        "sessions": sorted(
            _sessions.values(),
            key=lambda s: s["created_at"],
            reverse=True,
        )
    }


@app.get("/api/sessions/{session_id}")
async def get_session(session_id: str):
    """Get session details with findings."""
    session = _sessions.get(session_id)
    if not session:
        raise NotFoundError(f"Session '{session_id}' not found")
    return session


@app.post("/api/sessions/{session_id}/cancel")
async def cancel_session(session_id: str):
    """Cancel a running scan."""
    session = _sessions.get(session_id)
    if not session:
        raise NotFoundError(f"Session '{session_id}' not found")

    if session["status"] == "running":
        task = _scan_tasks.get(session_id)
        if task:
            task.cancel()
        session["status"] = "cancelled"
    return {"status": "cancelled"}


# ── Tools ──────────────────────────────────────────────────────────────────

@app.get("/api/tools")
async def list_tools():
    """List all available security tools."""
    return {
        "tools": [
            {"name": "nmap", "description": "Network port scanner", "params": {"ports": "1-1000", "scan_type": "sS"}},
            {"name": "httpx", "description": "HTTP probe and technology detection", "params": {"methods": "GET,POST"}},
            {"name": "katana", "description": "Web crawler and endpoint discovery", "params": {"depth": 3}},
            {"name": "nuclei", "description": "Vulnerability scanner with templates", "params": {"severity": "medium,critical"}},
            {"name": "naabu", "description": "Fast port scanner", "params": {"rate": 1000}},
            {"name": "subfinder", "description": "Subdomain discovery", "params": {"recursive": False}},
            {"name": "amass", "description": "In-depth subdomain enumeration", "params": {"mode": "passive"}},
            {"name": "trufflehog", "description": "Secrets scanning", "params": {}},
            {"name": "semgrep", "description": "Static code analysis", "params": {"rules": "auto"}},
            {"name": "whatweb", "description": "Web technology identification", "params": {}},
            {"name": "wafw00f", "description": "WAF detection", "params": {}},
        ]
    }


# ── Reports ────────────────────────────────────────────────────────────────

@app.get("/api/reports/{session_id}")
async def get_report(session_id: str):
    """Generate structured report for a session."""
    session = _sessions.get(session_id)
    if not session:
        raise NotFoundError(f"Session '{session_id}' not found")

    findings = session.get("findings", [])
    finding_list = []
    for f in findings:
        if isinstance(f, Finding):
            finding_list.append(f.__dict__)
        else:
            finding_list.append(f)

    return {
        "session_id": session_id,
        "target": session["target"],
        "workflow": session["workflow"],
        "status": session["status"],
        "executive_summary": f"Security assessment of {session['target']} - {session['status']}",
        "findings": finding_list,
        "findings_count": len(findings),
        "severity_breakdown": {
            "critical": sum(1 for f in findings if getattr(f, 'severity', '') == 'critical'),
            "high": sum(1 for f in findings if getattr(f, 'severity', '') == 'high'),
            "medium": sum(1 for f in findings if getattr(f, 'severity', '') == 'medium'),
            "low": sum(1 for f in findings if getattr(f, 'severity', '') == 'low'),
            "info": sum(1 for f in findings if getattr(f, 'severity', '') == 'info'),
        },
    }


@app.get("/api/reports")
async def list_reports():
    """List all generated reports."""
    return {
        "reports": [
            {"session_id": sid, "target": s["target"], "status": s["status"], "created_at": s["created_at"]}
            for sid, s in _sessions.items()
        ]
    }


# ── Knowledge Graph (for dashboard attack graph) ────────────────────────────

@app.get("/api/knowledge-graph/{session_id}")
async def get_knowledge_graph(session_id: str):
    """Get knowledge graph data for attack graph visualization."""
    session = _sessions.get(session_id)
    if not session:
        raise NotFoundError(f"Session '{session_id}' not found")

    nodes = []
    edges = []

    # Target node
    nodes.append({
        "id": "target",
        "label": session["target"],
        "type": "target",
        "severity": "info",
    })

    # Agent nodes
    for agent_key, agent_data in session.get("agents", {}).items():
        agent_type = agent_data["type"]
        agent_aid = f"agent_{agent_type}"
        agent_name = agent_type.capitalize()
        nodes.append({
            "id": agent_aid,
            "label": agent_name,
            "type": "agent",
            "status": agent_data["status"],
        })
        edges.append({"source": "target", "target": agent_aid, "label": agent_data["status"]})

    # Finding nodes
    for i, finding in enumerate(session.get("findings", [])):
        fid = f"finding_{i}"
        nodes.append({
            "id": fid,
            "label": getattr(finding, 'title', str(finding))[:50],
            "type": "finding",
            "severity": getattr(finding, 'severity', 'info'),
        })
        edges.append({"source": "target", "target": fid, "label": "finding"})

    return {"nodes": nodes, "edges": edges}


# ── WebSocket ──────────────────────────────────────────────────────────────

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    """WebSocket for real-time streaming of scan events."""
    await websocket.accept()

    # Register event handler for this WebSocket
    async def send_event(event: DomainEvent):
        try:
            await websocket.send_json({
                "type": event.type,
                "source": event.source,
                "data": event.data,
                "session_id": event.session_id,
                "timestamp": event.timestamp,
            })
        except Exception:
            pass

    event_bus.register_all(send_event)

    try:
        while True:
            # Handle incoming messages (ping/pong, commands)
            data = await websocket.receive_text()
            if data == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        pass
    finally:
        event_bus.unregister("*", send_event)


# ── Web Dashboard ──────────────────────────────────────────────────────────

DASHBOARD_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "..", "dashboard", "index.html")
if not os.path.exists(DASHBOARD_PATH):
    DASHBOARD_PATH = "/home/felconsec/PenKimiVersion/dashboard/index.html"


@app.get("/dashboard")
async def serve_dashboard():
    """Serve the web dashboard."""
    try:
        with open(DASHBOARD_PATH) as f:
            return HTMLResponse(content=f.read())
    except FileNotFoundError:
        return HTMLResponse(content="<h1>Dashboard not found</h1><p>Build the frontend first.</p>")


# ── Startup message ────────────────────────────────────────────────────────

@app.on_event("startup")
async def startup_message():
    logger.info("=== FelconSec AI v%s ready ===", config.version)
    logger.info("API: http://%s:%d", config.api.host, config.api.port)
    logger.info("Docs: http://%s:%d/docs", config.api.host, config.api.port)
    logger.info("Dashboard: http://%s:%d/dashboard", config.api.host, config.api.port)


import asyncio  # noqa: E402
