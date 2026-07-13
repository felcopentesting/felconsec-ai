# PenKimi — Autonomous Pentest Orchestration Engine

**PenKimi** is a professional-grade, autonomous penetration testing orchestration engine. It coordinates multi-agent workflows, integrates with OpenCode and Hermes Agent CLIs via MCP (Model Context Protocol), streams live tool execution to a web dashboard, and supports per-agent model selection across multiple LLM providers.

## Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                   WEB DASHBOARD (:8643)                      │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────┐  │
│  │ Agent Config  │  │ Execution    │  │ Live Terminal    │  │
│  │ Panel         │  │ Timeline     │  │ Output Viewer    │  │
│  │ - per-agent   │  │ - workflow   │  │ - ANSI color     │  │
│  │   model sel   │  │   progress   │  │ - stdout/stderr  │  │
│  │ - provider    │  │ - tool cards │  │ - real-time      │  │
│  │ - enable/     │  │ - findings   │  │   streaming      │  │
│  │   disable     │  │   counter    │  │   from WS        │  │
│  └──────┬───────┘  └──────┬───────┘  └────────┬─────────┘  │
│         │                │                    │            │
└─────────┼────────────────┼────────────────────┼────────────┘
          │  REST API      │  WebSocket (SSE)   │
          ▼                ▼                    ▼
┌─────────────────────────────────────────────────────────────┐
│                   FASTAPI BACKEND (engine/)                  │
│                                                              │
│  ┌─────────────┐  ┌────────────┐  ┌──────────────────────┐  │
│  │ Auth (JWT)  │  │ WebSocket  │  │ MCP Integration      │  │
│  │ - login     │  │ Manager    │  │ - PenKimi MCP Server  │  │
│  │ - register  │  │ - session  │  │   (exposes tools via  │  │
│  │ - refresh   │  │   tracking │  │    MCP protocol)      │  │
│  │ - middleware │  │ - broadcast│  │ - OpenCode CLI Client │─┼──▶ OpenCode
│  └─────────────┘  └────────────┘  │ - Hermes CLI Client   │─┼──▶ Hermes
│                                    └──────────────────────┘  │
│  ┌──────────────────────────────────────────────────────┐    │
│  │              WORKFLOW ORCHESTRATOR                    │    │
│  │  ┌──────┐ ┌──────┐ ┌──────┐ ┌──────┐ ┌───────────┐  │    │
│  │  │Recon │ │Httpx │ │Katana│ │Nuclei│ │  Browser  │  │    │
│  │  │Agent │ │Agent │ │Agent │ │Agent │ │   Agent   │  │    │
│  │  └──────┘ └──────┘ └──────┘ └──────┘ └───────────┘  │    │
│  │  ┌──────┐ ┌──────┐ ┌──────┐ ┌──────────┐ ┌──────┐  │    │
│  │  │ API  │ │ Code │ │Proxy │ │ Reporter │ │Exploit│  │    │
│  │  │Agent │ │Agent │ │Agent │ │  Agent   │ │Agent  │  │    │
│  │  └──────┘ └──────┘ └──────┘ └──────────┘ └──────┘  │    │
│  └──────────────────────────────────────────────────────┘    │
│                                                              │
│  ┌──────────────────────────────────────────────────────┐    │
│  │              TOOL EXECUTION ENGINE                     │    │
│  │  nmap │ httpx │ katana │ nuclei │ semgrep │ gobuster  │    │
│  │  nikto │ ffuf │ whatweb │ sslscan │ wafw00f │ whois   │    │
│  │  dig │ sqlmap │ playwright │ mitmproxy                 │    │
│  └──────────────────────────────────────────────────────┘    │
└─────────────────────────────────────────────────────────────┘
```

## Features

### Multi-Agent Orchestration
- **Pre-defined workflows**: full-audit, web-quick, api-audit, deep-dive
- **Parallel execution**: independent agents run concurrently
- **Dependency tracking**: downstream agents wait for required data
- **Per-agent model assignment**: each agent can use a different LLM model/provider
- **Chain-of-thought coordination**: LLM-driven analysis between steps

### MCP Integration
- **PenKimi as MCP Server**: Exposes 15+ pentest tools as MCP resources
- **OpenCode CLI Integration**: Discover and use models from OpenCode
- **Hermes Agent CLI Integration**: Connect to Hermes MCP for additional agents
- **Model discovery**: Auto-detect available models from all providers
- **Provider fallback**: Falls back gracefully if MCP servers unreachable

### Live Terminal Output
- **Real-time streaming**: See tool output as it executes
- **ANSI-colored terminal**: stdout in white, stderr in red, system in cyan
- **Per-tool execution cards**: Click any tool to see its full output
- **Duration counters**: Live ticking timers for running tools
- **Exit code display**: Green/red indicators when tools complete

### Tool Coverage
| Category | Tools |
|----------|-------|
| Recon | `whois`, `dig`, `whatweb`, `nmap` (quick/full) |
| Web Enumeration | `httpx`, `katana`, `gobuster`, `ffuf` |
| Vulnerability Scanning | `nuclei`, `nikto`, `sslscan`, `wafw00f` |
| SAST | `semgrep` (web vulns, secrets, custom rules) |
| Browser Automation | `playwright` (XSS, SSRF, cookies, screenshots) |
| API Testing | GraphQL introspection, REST enumeration, CORS |
| Proxy | `mitmproxy` (traffic interception, replay) |
| Exploitation | `sqlmap`, `metasploit` (via CLI runner) |
| Reporting | CVSS 4.0 scoring, Markdown/HTML reports |

## Quick Start

```bash
# Start the engine
cd /home/felconsec/PenKimiVersion
python -m engine.main

# Open dashboard
# → http://localhost:8643/dashboard/
# Login: admin / admin
```

### Environment Variables
| Variable | Default | Description |
|----------|---------|-------------|
| `PENKIMI_HOST` | `0.0.0.0` | Bind address |
| `PENKIMI_PORT` | `8643` | HTTP port |
| `PENKIMI_DB` | `penkimi.db` | SQLite database path |
| `JWT_SECRET` | auto-generated | JWT signing secret |
| `OPENCODE_MCP_URL` | — | OpenCode MCP server URL |
| `HERMES_MCP_URL` | — | Hermes MCP server URL |

## Workflows

### Full Audit
```
recon ──┬── httpx ── nuclei ──┬── browser ──┬── code ── reporter
        │                     │              │
        └── katana ───────────┼── api ───────┘
                              │
                              └── proxy ── exploit
```
Duration: ~15-30 min  |  Tools: 10+  |  Depth: Maximum

### Web Quick
```
recon ── httpx ── browser ── api ── reporter
```
Duration: ~5-10 min  |  Tools: 5  |  Depth: Surface

### API Audit
```
api ── code ── proxy ── reporter
```
Duration: ~10-20 min  |  Tools: 4  |  Depth: API-focused

### Deep Dive
```
recon ──┬── httpx ──┬── nuclei ──┬── browser ──┬── code ──┬── reporter
        │           │            │              │          │
        └── katana ─┘            ├── api ───────┘          │
                                 │                         │
                                 └── proxy ── exploit ─────┘
```
Duration: ~30-60 min  |  Tools: 12+  |  Depth: Full

## API Reference

### Authentication
```
POST /auth/login      — Get JWT tokens
POST /auth/register   — Register new user
POST /auth/refresh    — Refresh access token
GET  /auth/me         — Get current user
```

### Sessions
```
GET  /sessions                    — List all sessions
GET  /sessions/{id}               — Get session details
POST /sessions/{id}/action        — Pause/resume/cancel
```

### Scanning
```
POST /scan                        — Start full scan
POST /scan/step                   — Run single step
GET  /findings/{session_id}       — Get findings
```

### Tools (specific)
```
POST /tools/httpx/probe           — HTTP probe
POST /tools/httpx/cors            — CORS test
POST /tools/katana/crawl          — Crawl target
POST /tools/playwright/screenshot — Take screenshot
POST /tools/semgrep/scan          — SAST scan
POST /tools/runner                — General CLI tool
```

### MCP
```
GET  /mcp/tools                   — List MCP tools
POST /mcp/execute                 — Execute MCP tool
GET  /mcp/models                  — List available models from all MCP providers
GET  /mcp/agents                  — List available agents and their configs
POST /mcp/agents/config           — Update agent config
GET  /mcp/status                  — MCP connection status
```

### Orchestrator
```
POST /orchestrator/run            — Start a workflow
GET  /orchestrator/status/{id}    — Workflow status
POST /orchestrator/cancel/{id}    — Cancel workflow
```

### WebSocket
```
WS   /ws/{session_id}?token=...
Events: scan:started, tool:executing, tool:stdout, tool:stderr,
        tool:complete, workflow:complete, workflow:error
```

## MCP Integration

PenKimi implements the [Model Context Protocol](https://modelcontextprotocol.io) to enable:

### As MCP Server
Other AI agents (OpenCode, Hermes, Claude Code) can discover and use PenKimi's pentest tools:
```
# OpenCode can discover PenKimi tools
opencode --mcp http://localhost:8643/mcp

# Then use tools like:
"nmap scan target.com with -sV -sC"
"run httpx probe on https://example.com"
"execute nuclei scan for critical vulns"
```

### As MCP Client
PenKimi connects to OpenCode/Hermes MCP servers to discover:
- Available LLM models per provider
- Agent configurations
- Tool capabilities

Configure via environment variables:
```bash
export OPENCODE_MCP_URL=http://localhost:8080/mcp
export HERMES_MCP_URL=http://localhost:9090/mcp
```

## Project Structure

```
/home/felconsec/PenKimiVersion/
├── engine/                          # Python backend
│   ├── main.py                      # FastAPI app entrypoint
│   ├── auth/                        # JWT authentication
│   │   ├── service.py               #   AuthService (JWT + bcrypt)
│   │   ├── middleware.py            #   Auth dependencies
│   │   └── models.py                #   Pydantic models
│   ├── api/                         # WebSocket & event system
│   │   ├── ws_manager.py            #   ConnectionManager
│   │   ├── ws_router.py             #   WebSocket routes
│   │   └── events.py                #   Event models
│   ├── mcp/                         # MCP integration layer
│   │   ├── server.py                #   MCP server (exposes tools)
│   │   ├── client.py                #   MCP client (connects to CLIs)
│   │   ├── schema.py                #   MCP protocol models
│   │   └── agent_registry.py        #   Per-agent config
│   ├── orchestrator/                # Multi-agent orchestrator
│   │   ├── workflow.py              #   WorkflowEngine (DAG execution)
│   │   ├── agent_config.py          #   Agent config models
│   │   └── coordinator.py           #   LLM coordination between steps
│   ├── agents/                      # Specialized pentest agents
│   │   ├── browser_agent.py         #   Playwright automation
│   │   ├── api_agent.py             #   API testing
│   │   ├── code_agent.py            #   SAST analysis
│   │   ├── proxy_agent.py           #   Traffic interception
│   │   ├── reporter_agent.py        #   Report generation
│   │   ├── pre_recon.py             #   Pre-recon phase
│   │   ├── recon.py                 #   Reconnaisance
│   │   ├── vuln_analysis.py         #   Vulnerability analysis
│   │   ├── exploit.py               #   Exploitation
│   │   └── reporting.py             #   Reporting phase
│   ├── core/                        # Core engine
│   │   ├── pipeline.py              #   Pipeline state machine
│   │   ├── session.py               #   Session manager (SQLite)
│   │   ├── schema.py                #   Data models
│   │   └── coordinator.py           #   Agent coordinator
│   ├── tools/                       # Tool wrappers
│   │   ├── runner.py                #   CLI tool runner
│   │   ├── httpx_runner.py          #   Async HTTP probe
│   │   ├── katana_runner.py         #   Web crawler
│   │   ├── playwright_runner.py     #   Browser automation
│   │   ├── semgrep_runner.py        #   SAST scanner
│   │   └── parsers.py               #   Output parsers
│   ├── providers/                   # LLM providers
│   │   ├── base.py                  #   Base provider
│   │   ├── ollama.py                #   Ollama local
│   │   └── hermes.py                #   Hermes gateway
│   └── workflows/                   # Workflow definitions
│       ├── autorecon.py             #   AutoRecon workflow
│       └── attack_chains.py         #   Attack chain analysis
├── dashboard/                       # Web UI
│   └── index.html                   # Single-page dashboard app
├── penkimi.db                       # SQLite database
└── README.md                        # This file
```

## Agent Configuration

Each agent can be configured with a different LLM model:

```json
{
  "agents": [
    {"id": "recon", "name": "Recon Agent", "model": "llama3.1:8b", "provider": "ollama", "enabled": true},
    {"id": "httpx", "name": "HTTP Probe Agent", "model": "qwen2.5:7b", "provider": "ollama", "enabled": true},
    {"id": "browser", "name": "Browser Agent", "model": "hermes-3-llama-3.1-8b", "provider": "hermes", "enabled": true},
    {"id": "api", "name": "API Agent", "model": "mistral:7b", "provider": "ollama", "enabled": true}
  ]
}
```

Configure from the dashboard's left panel or via the MCP API.

## LLM Providers

| Provider | Type | Description |
|----------|------|-------------|
| **Ollama** | Local (default) | No API key needed, runs local models |
| **Hermes Gateway** | Remote | Hermes gateway API |
| **OpenCode** | MCP | Models exposed via OpenCode CLI MCP |
| **OpenRouter** | MCP | Models via OpenRouter API |
| **Custom** | MCP | Any MCP-compatible provider |

## Security

- All API endpoints (except `/health` and `/auth/login`) require JWT authentication
- WebSocket connections validated via token query parameter
- Tool execution requires approval by default (`require_approval=True`)
- Sessions isolated by session_id
- Findings stored with CVSS 4.0 scoring
- Audit logging for all tool executions
