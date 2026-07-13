"""PenKimi Engine — FastAPI backend for the Pentest Triad system.
Bridges Shannon's multi-agent pipeline, Strix's agent graph coordination,
and the existing auto-recon pipeline with local Hermes/Ollama providers.

NEW: JWT Auth, WebSocket real-time streaming, standalone web dashboard.
"""

from __future__ import annotations

import asyncio
import logging
import os
import json
import time
from contextlib import asynccontextmanager
from typing import Any

import uvicorn
from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from .core.schema import PentestPhase, Session, Finding, ToolResult, PipelineConfig
from .core.session import SessionManager
from .core.pipeline import PipelineEngine
from .providers.ollama import OllamaProvider
from .providers.hermes import HermesGatewayProvider
from .tools.runner import ToolRunner
from .tools.httpx_runner import HttpxRunner
from .tools.katana_runner import KatanaRunner
from .tools.playwright_runner import PlaywrightRunner
from .tools.semgrep_runner import SemgrepRunner
from .workflows.autorecon import AutoReconWorkflow
from .workflows.attack_chains import AttackChainWorkflow

# MCP + Orchestrator modules
from .mcp import Router as MCPRouter
from .orchestrator import (
    OrchestratorAgent,
    CoordinatorAgent,
    AgentConfig,
    AgentType,
    BUILTIN_WORKFLOWS,
)

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("penkimi")

# ── Globals ────────────────────────────────────────────────────────
session_manager: SessionManager | None = None
pipeline: PipelineEngine | None = None
autorecon: AutoReconWorkflow | None = None
attack_chains: AttackChainWorkflow | None = None
auth_service = None  # AuthService (lazy import)
orchestrator: OrchestratorAgent | None = None  # Multi-agent orchestrator

# Tool runners
httpx_runner: HttpxRunner | None = None
katana_runner: KatanaRunner | None = None
playwright_runner: PlaywrightRunner | None = None
semgrep_runner: SemgrepRunner | None = None

# WebSocket connections: session_id -> set of websocket connections
ws_connections: dict[str, set[WebSocket]] = {}


def _sm():
    """Get session_manager or raise 503."""
    if session_manager is None:
        raise HTTPException(503, "Engine not initialized")
    return session_manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    global session_manager, pipeline, autorecon, attack_chains
    global httpx_runner, katana_runner, playwright_runner, semgrep_runner
    logger.info("penkimi engine starting")

    # Import auth service
    try:
        from .auth.service import AuthService
        db_path = os.environ.get(
            "PENKIMI_DB",
            os.path.join(os.path.dirname(__file__), "..", "penkimi.db")
        )
        auth_service_inst = AuthService(db_path=db_path)
        # Make it importable from app state
        app.state.auth = auth_service_inst
    except Exception as e:
        logger.warning("auth service failed to init: %s", e)

    # Detect available providers
    ollama_provider = OllamaProvider()
    hermes_provider = HermesGatewayProvider()

    ollama_ok = hermes_ok = False
    try:
        ollama_ok = await ollama_provider.is_available()
    except Exception:
        pass
    try:
        hermes_ok = await hermes_provider.is_available()
    except Exception:
        pass

    # Prefer Ollama (local, no API key), fallback to Hermes gateway
    if ollama_ok:
        provider = ollama_provider
        logger.info("using Ollama provider (local)")
    elif hermes_ok:
        provider = hermes_provider
        logger.info("using Hermes gateway provider")
    else:
        logger.warning("NO LLM PROVIDER AVAILABLE — engine will run tools without AI analysis")
        provider = ollama_provider  # Will return error messages on chat

    tool_runner = ToolRunner(require_approval=True)
    session_manager = SessionManager(
        db_path=os.environ.get(
            "PENKIMI_DB",
            os.path.join(os.path.dirname(__file__), "..", "penkimi.db")
        )
    )

    pipeline = PipelineEngine(session_manager, tool_runner, provider=provider)
    autorecon = AutoReconWorkflow(provider, tool_runner)
    attack_chains = AttackChainWorkflow(provider)

    # Initialize multi-agent orchestrator (MCP + OrchestratorAgent)
    try:
        coordinator = CoordinatorAgent(provider=provider, default_model=provider.name if provider else "qwen2.5:14b")
        orchest = OrchestratorAgent(coordinator=coordinator)
        global orchestrator
        orchestrator = orchest
        logger.info("orchestrator initialized with %d builtin workflows", len(BUILTIN_WORKFLOWS))
    except Exception as e:
        logger.warning("orchestrator failed to init (non-fatal): %s", e)

    # Initialize tool runners
    httpx_runner = HttpxRunner()
    katana_runner = KatanaRunner()
    try:
        playwright_runner = PlaywrightRunner(headless=True)
    except Exception:
        logger.warning("playwright not available")
    semgrep_runner = SemgrepRunner()

    yield

    # Cleanup
    await ollama_provider.close()
    if hermes_ok:
        await hermes_provider.close()
    if playwright_runner:
        try:
            await playwright_runner.close()
        except Exception:
            pass
    logger.info("penkimi engine stopped")


app = FastAPI(
    title="PenKimi Engine",
    version="2.0.0",
    description="Local pentest orchestration engine with auth, WebSocket, and multi-agent pipeline",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── MCP Router (Model Context Protocol for OpenCode/Hermes) ──────
app.include_router(
    MCPRouter(require_auth=False),
    prefix="/mcp",
    tags=["MCP"],
)


# ── Pydantic Models ─────────────────────────────────────────────────

class ScanRequest(BaseModel):
    target: str
    session_id: str = ""
    enable_exploitation: bool = False
    workflow: str = "autorecon"  # "autorecon" | "attack-chains" | "deep"


class SingleStepRequest(BaseModel):
    target: str
    step: str
    session_id: str = ""


class SessionAction(BaseModel):
    session_id: str
    action: str  # "start" | "pause" | "resume" | "cancel"


class LLMChatRequest(BaseModel):
    messages: list[dict[str, str]]
    model: str = ""
    system_prompt: str = ""
    temperature: float = 0.3


class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    username: str
    password: str
    role: str = "operator"


class ToolRequest(BaseModel):
    tool: str
    target: str
    args: list[str] = []
    session_id: str = ""


# ── Orchestrator / Workflow Models ────────────────────────────────

class WorkflowRequest(BaseModel):
    """Request to start a multi-agent workflow."""
    workflow_type: str = "web-quick"  # from BUILTIN_WORKFLOWS
    target: str
    session_id: str = ""
    agent_overrides: dict[str, dict[str, Any]] = Field(default_factory=dict)


class WorkflowCancelRequest(BaseModel):
    session_id: str


class AgentOverride(BaseModel):
    """Per-agent model/provider override."""
    model: str = ""
    provider: str = ""
    temperature: float | None = None


# ── Helpers ─────────────────────────────────────────────────────────

async def _run_sync(fn, *args, **kwargs):
    """Run a synchronous function in a thread pool."""
    loop = asyncio.get_running_loop()
    return await loop.run_in_executor(None, lambda: fn(*args, **kwargs))


async def _broadcast_ws(session_id: str, event_type: str, data: dict):
    """Send WebSocket event to all connections for a session."""
    if session_id not in ws_connections:
        return
    message = json.dumps({"event": event_type, "timestamp": time.time(), "data": data})
    dead = set()
    for ws in ws_connections[session_id]:
        try:
            await ws.send_text(message)
        except Exception:
            dead.add(ws)
    ws_connections[session_id] -= dead


# ── Auth Endpoints ─────────────────────────────────────────────────

@app.post("/auth/login")
async def login(req: LoginRequest):
    """Authenticate and get JWT tokens."""
    auth = getattr(app.state, "auth", None)
    if not auth:
        raise HTTPException(503, "Auth service not available")
    try:
        result = auth.login(req.username, req.password)
        return result
    except ValueError as e:
        raise HTTPException(401, str(e))


@app.post("/auth/register")
async def register(req: RegisterRequest):
    """Register a new user."""
    auth = getattr(app.state, "auth", None)
    if not auth:
        raise HTTPException(503, "Auth service not available")
    try:
        user_id = auth.register(req.username, req.password, req.role)
        return {"user_id": user_id, "username": req.username, "role": req.role}
    except ValueError as e:
        raise HTTPException(400, str(e))


@app.post("/auth/refresh")
async def refresh_token(body: dict):
    """Refresh an access token."""
    auth = getattr(app.state, "auth", None)
    if not auth:
        raise HTTPException(503, "Auth service not available")
    try:
        result = auth.refresh(body.get("refresh_token", ""))
        return result
    except ValueError as e:
        raise HTTPException(401, str(e))


@app.get("/auth/me")
async def get_current_user(token: str = Query(...)):
    """Get current user from token."""
    auth = getattr(app.state, "auth", None)
    if not auth:
        raise HTTPException(503, "Auth service not available")
    try:
        user = auth.verify_token(token)
        return user
    except ValueError as e:
        raise HTTPException(401, str(e))


# ── WebSocket Endpoint ──────────────────────────────────────────────

@app.websocket("/ws/{session_id}")
async def websocket_endpoint(websocket: WebSocket, session_id: str, token: str = Query("")):
    """WebSocket for real-time scan updates and tool output."""
    # Optional auth check
    auth = getattr(app.state, "auth", None)
    if auth and token:
        try:
            auth.verify_token(token)
        except Exception:
            await websocket.close(code=4001, reason="Invalid token")
            return

    await websocket.accept()

    # Register connection
    if session_id not in ws_connections:
        ws_connections[session_id] = set()
    ws_connections[session_id].add(websocket)

    # Send connection ack
    sm = _sm()
    session = await _run_sync(sm.get_session, session_id)
    await websocket.send_json({
        "event": "connection_ack",
        "session_id": session_id,
        "session": session,
        "timestamp": time.time(),
    })

    try:
        while True:
            data = await websocket.receive_json()
            msg_type = data.get("type", "")

            if msg_type == "ping":
                await websocket.send_json({"event": "pong", "timestamp": time.time()})

            elif msg_type == "tool:execute":
                tool = data.get("tool", "")
                args = data.get("args", [])
                target = data.get("target", "")
                if pipeline and pipeline.tools:
                    await _broadcast_ws(session_id, "tool:start", {"tool": tool, "args": args})
                    result = await pipeline.tools.run(tool, args, target, session_id)
                    await _broadcast_ws(session_id, "tool:complete", {
                        "tool": tool,
                        "output": result.output[:5000],
                        "exit_code": result.exit_code,
                        "duration": result.duration,
                    })

            elif msg_type == "scan:start":
                target = data.get("target", "")
                if autorecon:
                    await _broadcast_ws(session_id, "scan:started", {"target": target})
                    try:
                        result = await autorecon.run(target, session_id)
                        await _broadcast_ws(session_id, "scan:complete", result)
                    except Exception as e:
                        await _broadcast_ws(session_id, "scan:error", {"error": str(e)})

            elif msg_type == "scan:stop":
                await _broadcast_ws(session_id, "scan:stopped", {})

            elif msg_type == "chat:send":
                message = data.get("message", "")
                if pipeline and pipeline.provider:
                    response = await pipeline.provider.structured_chat(
                        messages=[{"role": "user", "content": message}],
                        system_prompt=data.get("system_prompt", ""),
                    )
                    await websocket.send_json({
                        "event": "chat:response",
                        "content": response,
                        "timestamp": time.time(),
                    })

    except WebSocketDisconnect:
        ws_connections.get(session_id, set()).discard(websocket)
        if not ws_connections.get(session_id):
            ws_connections.pop(session_id, None)
    except Exception as e:
        logger.error("websocket error: %s", e)
        ws_connections.get(session_id, set()).discard(websocket)


# ── API Endpoints ──────────────────────────────────────────────────

@app.get("/health")
async def health():
    """Engine health check."""
    provider_status = "unknown"
    if pipeline and pipeline.provider:
        try:
            available = await pipeline.provider.is_available()
            provider_status = "available" if available else "unavailable"
        except Exception:
            provider_status = "error"

    sm = _sm()
    sessions = await _run_sync(sm.list_sessions)

    # Check tool availability
    tools_available = {}
    for name, cmd in [
        ("nmap", "nmap"), ("httpx", "httpx"), ("katana", "katana"),
        ("nuclei", "nuclei"), ("semgrep", "semgrep"), ("nikto", "nikto"),
        ("gobuster", "gobuster"), ("ffuf", "ffuf"), ("whatweb", "whatweb"),
        ("wafw00f", "wafw00f"), ("sqlmap", "sqlmap"), ("sslscan", "sslscan"),
    ]:
        try:
            proc = await asyncio.create_subprocess_exec(
                "which", cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            await proc.communicate()
            tools_available[name] = proc.returncode == 0
        except Exception:
            tools_available[name] = False

    return {
        "status": "ok",
        "version": "2.0.0",
        "provider": pipeline.provider.name if pipeline and pipeline.provider else "none",
        "provider_status": provider_status,
        "sessions": len(sessions),
        "tools": tools_available,
        "auth_enabled": getattr(app.state, "auth", None) is not None,
        "websocket_active": sum(len(v) for v in ws_connections.values()),
    }


@app.get("/models")
async def list_models():
    """List available LLM models."""
    if not pipeline or not pipeline.provider:
        return {"models": []}
    models = await pipeline.provider.list_models()
    return {"models": models}


@app.post("/scan")
async def start_scan(req: ScanRequest):
    """Start a full pipeline scan."""
    if not autorecon:
        raise HTTPException(503, "Engine not initialized")
    sm = _sm()

    session_id = req.session_id
    if not session_id:
        session_id = sm.generate_id()

    await _run_sync(
        sm.create_session,
        target=req.target,
        session_id=session_id,
        config={"workflow": req.workflow, "enable_exploitation": req.enable_exploitation},
    )

    # Broadcast scan start
    await _broadcast_ws(session_id, "scan:started", {"target": req.target, "workflow": req.workflow})

    try:
        if req.workflow == "attack-chains":
            result = await attack_chains.analyze_chains(req.target, [], session_id)
        else:
            result = await autorecon.run(req.target, session_id, req.enable_exploitation)

        await _run_sync(sm.update_status, session_id, "completed")
        await _broadcast_ws(session_id, "scan:complete", {"session_id": session_id, "status": "completed"})
        return {"session_id": session_id, "status": "completed", "result": result}

    except Exception as e:
        logger.exception("scan failed: %s", e)
        await _run_sync(sm.update_status, session_id, "failed")
        await _broadcast_ws(session_id, "scan:error", {"error": str(e)})
        raise HTTPException(500, f"Scan failed: {e}")


@app.post("/scan/step")
async def run_step(req: SingleStepRequest):
    """Run a single pipeline step."""
    if not autorecon:
        raise HTTPException(503, "Engine not initialized")
    if not req.session_id:
        raise HTTPException(400, "session_id required")
    sm = _sm()

    await _run_sync(sm.update_status, req.session_id, "running")
    await _broadcast_ws(req.session_id, "tool:start", {"step": req.step})

    try:
        result = await autorecon.run_step(req.target, req.session_id, req.step)
        await _broadcast_ws(req.session_id, "tool:complete", {"step": req.step, "result": result})
        return {"session_id": req.session_id, "step": req.step, "result": result}
    except Exception as e:
        logger.exception("step failed: %s", e)
        await _broadcast_ws(req.session_id, "scan:error", {"error": str(e)})
        raise HTTPException(500, f"Step failed: {e}")


@app.get("/sessions")
async def list_sessions():
    """List all sessions."""
    sm = _sm()
    sessions = await _run_sync(sm.list_sessions)
    return {"sessions": sessions}


@app.get("/sessions/{session_id}")
async def get_session(session_id: str):
    """Get session details."""
    sm = _sm()
    session = await _run_sync(sm.get_session, session_id)
    if not session:
        raise HTTPException(404, f"Session {session_id} not found")
    return {"session": session}


@app.post("/sessions/{session_id}/action")
async def session_action(session_id: str, action: SessionAction):
    """Pause, resume, or cancel a session."""
    sm = _sm()
    if action.action not in ("pause", "resume", "cancel"):
        raise HTTPException(400, f"Invalid action: {action.action}")
    await _run_sync(sm.update_status, session_id, action.action)
    return {"session_id": session_id, "status": action.action}


@app.post("/findings")
async def add_finding(finding: dict):
    """Add a finding to the database."""
    sm = _sm()
    result = await _run_sync(
        sm.add_finding,
        session_id=finding.get("session_id", ""),
        severity=finding.get("severity", "info"),
        title=finding.get("title", ""),
        description=finding.get("description", ""),
        evidence=finding.get("evidence", ""),
        tool=finding.get("tool", ""),
        cwe=finding.get("cwe", ""),
        cvss=float(finding.get("cvss", 0.0)),
        phase=finding.get("phase", "recon"),
        remediation=finding.get("remediation", ""),
    )
    return {"status": "ok", "finding": result}


@app.get("/findings/{session_id}")
async def get_findings(session_id: str):
    """Get all findings for a session."""
    sm = _sm()
    findings = await _run_sync(sm.get_findings, session_id)
    return {"findings": findings}


@app.post("/chat")
async def llm_chat(req: LLMChatRequest):
    """Direct LLM chat — used for AI features."""
    if not pipeline or not pipeline.provider:
        raise HTTPException(503, "No LLM provider available")
    response = await pipeline.provider.structured_chat(
        messages=req.messages,
        system_prompt=req.system_prompt,
        temperature=req.temperature,
    )
    return {"response": response}


@app.post("/tool/run")
async def run_tool(cmd: dict):
    """Execute a pentest tool and return results."""
    if not pipeline or not pipeline.tools:
        raise HTTPException(503, "Engine not initialized")
    result = await pipeline.tools.run(
        cmd.get("tool", "curl"),
        cmd.get("args", []),
        cmd.get("target", ""),
        cmd.get("session_id", ""),
    )
    return {
        "output": result.output,
        "exitCode": result.exit_code,
        "duration": result.duration,
    }


# ── Advanced Tool Endpoints ────────────────────────────────────────

@app.post("/tools/httpx/probe")
async def httpx_probe(req: ToolRequest):
    """Probe target with httpx (async HTTP client)."""
    if not httpx_runner:
        raise HTTPException(503, "httpx runner not available")
    result = await httpx_runner.probe(req.target)
    return {
        "output": result.output,
        "exit_code": result.exit_code,
        "duration": result.duration,
        "findings": result.parsed_findings,
        "assets": result.parsed_assets,
    }


@app.post("/tools/httpx/cors")
async def httpx_cors(req: ToolRequest):
    """Test CORS configuration."""
    if not httpx_runner:
        raise HTTPException(503, "httpx runner not available")
    result = await httpx_runner.test_cors(req.target)
    return {
        "output": result.output,
        "exit_code": result.exit_code,
        "duration": result.duration,
        "findings": result.parsed_findings,
    }


@app.post("/tools/httpx/ssrf")
async def httpx_ssrf(req: ToolRequest):
    """Test for SSRF vulnerabilities."""
    if not httpx_runner:
        raise HTTPException(503, "httpx runner not available")
    result = await httpx_runner.test_ssrf(req.target)
    return {
        "output": result.output,
        "exit_code": result.exit_code,
        "duration": result.duration,
        "findings": result.parsed_findings,
    }


@app.post("/tools/katana/crawl")
async def katana_crawl(req: ToolRequest):
    """Crawl target with katana."""
    if not katana_runner:
        raise HTTPException(503, "katana runner not available")
    depth = int(req.args[0]) if req.args else 3
    result = await katana_runner.crawl(req.target, depth=depth)
    return {
        "output": result.output,
        "exit_code": result.exit_code,
        "duration": result.duration,
        "findings": result.parsed_findings,
        "assets": result.parsed_assets,
    }


@app.post("/tools/katana/endpoints")
async def katana_endpoints(req: ToolRequest):
    """Extract API endpoints with katana."""
    if not katana_runner:
        raise HTTPException(503, "katana runner not available")
    result = await katana_runner.extract_endpoints(req.target)
    return {
        "output": result.output,
        "exit_code": result.exit_code,
        "duration": result.duration,
        "assets": result.parsed_assets,
    }


@app.post("/tools/playwright/screenshot")
async def playwright_screenshot(req: ToolRequest):
    """Take screenshot of target."""
    if not playwright_runner:
        raise HTTPException(503, "playwright not available")
    result = await playwright_runner.screenshot(req.target)
    return {
        "output": result.output,
        "exit_code": result.exit_code,
        "duration": result.duration,
        "screenshots": result.screenshots,
    }


@app.post("/tools/playwright/cookies")
async def playwright_cookies(req: ToolRequest):
    """Extract cookies from target."""
    if not playwright_runner:
        raise HTTPException(503, "playwright not available")
    result = await playwright_runner.get_cookies(req.target)
    return {
        "output": result.output,
        "exit_code": result.exit_code,
        "duration": result.duration,
        "cookies": result.cookies,
    }


@app.post("/tools/playwright/js")
async def playwright_js(req: ToolRequest):
    """Execute JavaScript on target."""
    if not playwright_runner:
        raise HTTPException(503, "playwright not available")
    script = req.args[0] if req.args else "document.title"
    result = await playwright_runner.execute_js(req.target, script)
    return {
        "output": result.output,
        "exit_code": result.exit_code,
        "duration": result.duration,
    }


@app.post("/tools/playwright/intercept")
async def playwright_intercept(req: ToolRequest):
    """Intercept network requests from target."""
    if not playwright_runner:
        raise HTTPException(503, "playwright not available")
    result = await playwright_runner.intercept_requests(req.target)
    return {
        "output": result.output,
        "exit_code": result.exit_code,
        "duration": result.duration,
        "assets": result.parsed_assets,
    }


@app.post("/tools/semgrep/scan")
async def semgrep_scan(req: ToolRequest):
    """Run semgrep SAST scan."""
    if not semgrep_runner:
        raise HTTPException(503, "semgrep not available")
    rules = req.args[0] if req.args else "auto"
    result = await semgrep_runner.scan(req.target, rules=rules)
    return {
        "output": result.output[:10000],
        "exit_code": result.exit_code,
        "duration": result.duration,
        "findings": result.parsed_findings,
    }


@app.post("/tools/semgrep/custom")
async def semgrep_custom(req: ToolRequest):
    """Run semgrep with custom web vuln rules."""
    if not semgrep_runner:
        raise HTTPException(503, "semgrep not available")
    rule_file = req.args[0] if req.args else None
    result = await semgrep_runner.scan_custom(req.target, rule_file=rule_file)
    return {
        "output": result.output[:10000],
        "exit_code": result.exit_code,
        "duration": result.duration,
        "findings": result.parsed_findings,
    }


@app.post("/tools/semgrep/secrets")
async def semgrep_secrets(req: ToolRequest):
    """Scan for hardcoded secrets."""
    if not semgrep_runner:
        raise HTTPException(503, "semgrep not available")
    result = await semgrep_runner.scan_secrets(req.target)
    return {
        "output": result.output[:10000],
        "exit_code": result.exit_code,
        "duration": result.duration,
        "findings": result.parsed_findings,
    }


# ── Orchestrator Multi-Agent Workflow Endpoints ───────────────────


@app.get("/orchestrator/workflows")
async def list_workflows():
    """List available multi-agent workflow types."""
    if not orchestrator:
        raise HTTPException(503, "Orchestrator not initialized")
    return {"workflows": orchestrator.list_workflows()}


@app.post("/orchestrator/workflow")
async def start_workflow(req: WorkflowRequest):
    """Start a multi-agent DAG workflow with selectable models per agent."""
    if not orchestrator:
        raise HTTPException(503, "Orchestrator not initialized")

    # Convert agent_overrides to AgentConfig objects
    agent_configs = None
    if req.agent_overrides:
        agent_configs = {}
        for agent_name, overrides in req.agent_overrides.items():
            agent_configs[agent_name] = AgentConfig(
                model=overrides.get("model", ""),
                provider=overrides.get("provider", ""),
                temperature=overrides.get("temperature", 0.3),
            )

    # Create session in session manager
    sm = _sm()
    session_id = req.session_id or sm.generate_id()
    await _run_sync(
        sm.create_session,
        target=req.target,
        session_id=session_id,
        config={"workflow": req.workflow_type, "source": "orchestrator"},
    )

    # Broadcast workflow start via WebSocket
    await _broadcast_ws(session_id, "orchestrator:start", {
        "workflow_type": req.workflow_type,
        "target": req.target,
        "session_id": session_id,
    })

    # Execute workflow as background task, stream events to WebSocket
    async def _run_workflow():
        try:
            async for event in orchestrator.stream_workflow(
                workflow_type=req.workflow_type,
                target=req.target,
                session_id=session_id,
                agent_configs=agent_configs,
            ):
                await _broadcast_ws(session_id, "orchestrator:event", event)

                # Check for terminal events
                if event.get("type") in ("workflow:error", "workflow:complete"):
                    await _run_sync(
                        sm.update_status,
                        session_id,
                        "completed" if event["type"] == "workflow:complete" else "failed",
                    )
                    break

            logger.info("workflow %s complete for session %s", req.workflow_type, session_id)
        except Exception as e:
            logger.exception("workflow failed for session %s: %s", session_id, e)
            await _broadcast_ws(session_id, "orchestrator:error", {"error": str(e)})

    asyncio.create_task(_run_workflow())

    return {
        "session_id": session_id,
        "status": "started",
        "workflow_type": req.workflow_type,
        "target": req.target,
    }


@app.get("/orchestrator/workflow/{session_id}")
async def get_workflow_state(session_id: str):
    """Get the current state and findings for a workflow session."""
    if not orchestrator:
        raise HTTPException(503, "Orchestrator not initialized")

    state = orchestrator.get_state(session_id)
    if not state:
        # Fall back to session manager
        sm = _sm()
        session = await _run_sync(sm.get_session, session_id)
        if not session:
            raise HTTPException(404, f"Workflow session {session_id} not found")
        return {"session": session, "state": None, "findings": []}

    # Build cleaned dict
    findings = state.findings if hasattr(state, "findings") else {}
    total_steps = len(state.completed_steps) if hasattr(state, "completed_steps") else 0
    return {
        "session_id": session_id,
        "status": state.status,
        "step_index": getattr(state, "step_index", 0),
        "completed_steps": getattr(state, "completed_steps", []),
        "findings": findings,
    }


@app.post("/orchestrator/workflow/cancel")
async def cancel_workflow(req: WorkflowCancelRequest):
    """Cancel a running workflow."""
    if not orchestrator:
        raise HTTPException(503, "Orchestrator not initialized")
    orchestrator.cancel_workflow(req.session_id)
    await _broadcast_ws(req.session_id, "orchestrator:stopped", {})
    return {"session_id": req.session_id, "status": "cancelled"}


@app.get("/orchestrator/agents")
async def list_agents():
    """List available agent types and their default configurations."""
    agent_info = {}
    for agent_type in AgentType:
        agent_info[agent_type.value] = {
            "name": agent_type.value,
            "description": agent_type.name,
            "default_config": {
                "model": "",
                "provider": "",
                "temperature": 0.3,
            },
        }
    return {"agents": agent_info, "builtin_workflows": list(BUILTIN_WORKFLOWS.keys())}


# ── Dashboard Static Files ─────────────────────────────────────────

dashboard_dir = os.path.join(os.path.dirname(__file__), "..", "dashboard")
if os.path.isdir(dashboard_dir):
    app.mount("/dashboard", StaticFiles(directory=dashboard_dir, html=True), name="dashboard")


# ── Main ────────────────────────────────────────────────────────────

def main():
    host = os.environ.get("PENKIMI_HOST", "0.0.0.0")
    port = int(os.environ.get("PENKIMI_PORT", "8643"))
    logger.info("starting penkimi engine on %s:%s", host, port)
    uvicorn.run("engine.main:app", host=host, port=port, reload=False, log_level="info")


if __name__ == "__main__":
    main()
