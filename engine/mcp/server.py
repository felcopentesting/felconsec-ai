"""MCPServer — exposes PenKimi's pentest tools as MCP resources.

Implements the Model Context Protocol (JSON-RPC 2.0 over SSE) so that
OpenCode CLI and Hermes Agent can discover and invoke pentest tools,
and 3rd-party MCP clients can subscribe to scan events.

Mountable as a FastAPI router at ``/mcp``.

Transport:
  - ``GET  /mcp/sse``       — Server-Sent Events stream (server → client)
  - ``POST /mcp/messages``  — JSON-RPC request from client (client → server)

Authentication:
  - Bearer JWT token in ``Authorization`` header (optional, configurable).
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from typing import Any

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import StreamingResponse

from ..tools.runner import ToolRunner
from ..tools.parsers import get_parser
from .schema import (
    MCPError,
    MCPInitializeResult,
    MCPRequest,
    MCPResponse,
    MCPResource,
    MCPTool,
    ToolResult,
)

logger = logging.getLogger(__name__)

# ── SSE Event Types ─────────────────────────────────────────────────

SSE_ENDPOINT = "/sse"
MESSAGES_ENDPOINT = "/messages"

# ── Tool Registry ───────────────────────────────────────────────────

# Mapping of MCP method names → (CLI command, parser_name)
_TOOL_REGISTRY: dict[str, dict[str, Any]] = {
    "nmap_scan": {
        "command": "nmap",
        "parser": "nmap",
        "description": "Port scan a target with Nmap — discovers open ports, running services, and OS fingerprinting.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "IP address, hostname, or CIDR range"},
                "ports": {"type": "string", "description": "Port range (e.g., '1-1000' or '22,80,443')", "default": "1-1000"},
                "flags": {"type": "string", "description": "Extra Nmap flags (e.g., '-sV -sC -O')", "default": "-sV -sC"},
                "rate": {"type": "integer", "description": "Max parallel probes", "default": 500},
            },
            "required": ["target"],
        },
    },
    "httpx_probe": {
        "command": "httpx",
        "parser": None,
        "description": "HTTP probing with httpx — status codes, tech detection, TLS info, screenshot URLs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "URL or hostname to probe"},
                "methods": {"type": "string", "description": "HTTP methods to test (comma-separated)", "default": "GET"},
                "follow_redirects": {"type": "boolean", "description": "Follow redirects", "default": True},
                "threads": {"type": "integer", "description": "Concurrency level", "default": 50},
            },
            "required": ["target"],
        },
    },
    "katana_crawl": {
        "command": "katana",
        "parser": None,
        "description": "Headless crawler for URL discovery — JS-rendered links, forms, API endpoints, hidden paths.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Base URL to crawl"},
                "depth": {"type": "integer", "description": "Crawl depth", "default": 3},
                "timeout": {"type": "integer", "description": "Max crawl time in seconds", "default": 60},
                "scope": {"type": "string", "description": "Crawl scope: 'subdomain' or 'strict'", "default": "subdomain"},
            },
            "required": ["target"],
        },
    },
    "nuclei_scan": {
        "command": "nuclei",
        "parser": "nuclei",
        "description": "Template-based vulnerability scanner — CVEs, misconfigs, exposures using ProjectDiscovery templates.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "URL or host to scan"},
                "severity": {"type": "string", "description": "Minimum severity level", "enum": ["info", "low", "medium", "high", "critical"], "default": "medium"},
                "tags": {"type": "string", "description": "Template tags to filter (comma-separated)"},
                "rate_limit": {"type": "integer", "description": "Requests per second", "default": 150},
            },
            "required": ["target"],
        },
    },
    "semgrep_scan": {
        "command": "semgrep",
        "parser": None,
        "description": "Static analysis with Semgrep — SAST rules for Python, JS, Go, Java, and custom patterns.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "File path, directory, or git repo URL"},
                "config": {"type": "string", "description": "Rule set URL or 'auto' (default: p/default)", "default": "p/default"},
                "severity": {"type": "string", "description": "Minimum severity: 'info', 'warning', 'error'", "default": "warning"},
            },
            "required": ["target"],
        },
    },
    "gobuster_scan": {
        "command": "gobuster",
        "parser": "gobuster",
        "description": "Directory/file brute-force with Gobuster — discovers hidden paths, backup files, admin panels.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Base URL (e.g., https://target.com)"},
                "mode": {"type": "string", "description": "Brute-force mode", "enum": ["dir", "dns", "vhost"], "default": "dir"},
                "wordlist": {"type": "string", "description": "Path to wordlist", "default": "/usr/share/wordlists/dirb/common.txt"},
                "threads": {"type": "integer", "description": "Concurrent threads", "default": 50},
                "extensions": {"type": "string", "description": "File extensions (comma-separated)", "default": "php,asp,aspx,jsp,html,txt,xml,json"},
            },
            "required": ["target"],
        },
    },
    "nikto_scan": {
        "command": "nikto",
        "parser": "nikto",
        "description": "Web server scanner — checks dangerous files, outdated software, misconfigurations, and CVEs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "URL to scan (http:// or https://)"},
                "ssl": {"type": "boolean", "description": "Force SSL mode", "default": False},
                "timeout": {"type": "integer", "description": "Request timeout in seconds", "default": 10},
                "max_time": {"type": "integer", "description": "Max scan time in seconds", "default": 600},
            },
            "required": ["target"],
        },
    },
    "whois_lookup": {
        "command": "whois",
        "parser": "whois",
        "description": "WHOIS domain/IP lookup — registrant, org, netblock, name servers, and creation/expiry dates.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Domain name or IP address"},
            },
            "required": ["target"],
        },
    },
    "dns_lookup": {
        "command": "dig",
        "parser": "dig",
        "description": "DNS record enumeration — A, AAAA, MX, TXT, CNAME, NS, SOA, and zone transfer attempts.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Domain to enumerate"},
                "record_type": {"type": "string", "description": "DNS record type", "enum": ["any", "A", "AAAA", "MX", "TXT", "CNAME", "NS", "SOA"], "default": "any"},
                "dns_server": {"type": "string", "description": "Custom DNS resolver IP"},
            },
            "required": ["target"],
        },
    },
    "waf_detect": {
        "command": "wafw00f",
        "parser": "wafw00f",
        "description": "WAF detection with wafw00f — identifies Cloudflare, CloudFront, Akamai, ModSecurity, and 100+ WAFs.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "URL to test for WAF presence"},
            },
            "required": ["target"],
        },
    },
    "ssl_scan": {
        "command": "sslscan",
        "parser": "sslscan",
        "description": "SSL/TLS cipher scan — weak ciphers, protocol support, certificate info, heartbleed, and other vulnerabilities.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Hostname:port (e.g., example.com:443)"},
                "sni": {"type": "string", "description": "SNI hostname if different from target"},
                "starttls": {"type": "boolean", "description": "Use STARTTLS", "default": False},
            },
            "required": ["target"],
        },
    },
    "proxy_intercept": {
        "command": "_builtin_proxy",
        "parser": None,
        "description": "Configure and intercept HTTP traffic through the built-in proxy agent — capture requests, responses, and modify on-the-fly.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {"type": "string", "description": "Proxy action", "enum": ["start", "stop", "status", "capture", "replay"], "default": "start"},
                "port": {"type": "integer", "description": "Proxy listen port", "default": 8080},
                "upstream": {"type": "string", "description": "Upstream proxy URL (optional)"},
                "filter_urls": {"type": "string", "description": "URL filter pattern for capture"},
            },
            "required": ["action"],
        },
    },
    "browser_screenshot": {
        "command": "_builtin_browser",
        "parser": None,
        "description": "Take a headless browser screenshot of a target URL — captures JavaScript-rendered pages, SPAs, and login portals.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "URL to screenshot"},
                "full_page": {"type": "boolean", "description": "Capture full-page screenshot", "default": False},
                "viewport_width": {"type": "integer", "description": "Browser viewport width", "default": 1280},
                "viewport_height": {"type": "integer", "description": "Browser viewport height", "default": 720},
                "wait_ms": {"type": "integer", "description": "Milliseconds to wait after page load", "default": 2000},
            },
            "required": ["target"],
        },
    },
    "api_test_graphql": {
        "command": "_builtin_graphql",
        "parser": None,
        "description": "Test GraphQL endpoints — schema introspection, query fuzzing, batching attacks, and depth-limit bypass.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "GraphQL endpoint URL"},
                "introspection": {"type": "boolean", "description": "Run introspection query", "default": True},
                "fuzz_queries": {"type": "boolean", "description": "Fuzz with mutation payloads", "default": True},
                "depth_limit": {"type": "integer", "description": "Max query depth to test", "default": 10},
                "headers": {"type": "object", "description": "Extra HTTP headers as key:value pairs"},
            },
            "required": ["target"],
        },
    },
    "api_test_rest": {
        "command": "_builtin_rest",
        "parser": None,
        "description": "Test REST API endpoints — method fuzzing, parameter tampering, auth bypass, rate-limit testing.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string", "description": "Base API URL (e.g., https://api.target.com/v1)"},
                "endpoints": {"type": "string", "description": "Comma-separated endpoint paths to test"},
                "methods": {"type": "string", "description": "HTTP methods to test", "default": "GET,POST,PUT,PATCH,DELETE,OPTIONS"},
                "headers": {"type": "object", "description": "Default headers as key:value pairs"},
                "auth_token": {"type": "string", "description": "Bearer token for authenticated endpoints"},
                "rate_limit": {"type": "integer", "description": "Requests per second", "default": 10},
            },
            "required": ["target"],
        },
    },
}


def _build_args_from_schema(tool_name: str, params: dict[str, Any]) -> list[str]:
    """Convert MCP JSON-RPC params into CLI argument list for the subprocess.

    Each tool entry in ``_TOOL_REGISTRY`` describes how positional args
    and flags are assembled.  Handles special built-in tools separately.
    """
    registry = _TOOL_REGISTRY.get(tool_name, {})
    command = registry.get("command", tool_name.split("_scan")[0])

    # Built-in tools are handled by call_tool directly — no CLI args needed
    if command.startswith("_builtin_"):
        return []

    target = params.get("target", "")
    args: list[str] = []

    if tool_name == "nmap_scan":
        ports = params.get("ports", "1-1000")
        flags = params.get("flags", "-sV -sC")
        rate = params.get("rate", 500)
        args = flags.split() + ["--max-rate", str(rate), "-p", ports, target]

    elif tool_name == "httpx_probe":
        methods = params.get("methods", "GET")
        fr = params.get("follow_redirects", True)
        threads = params.get("threads", 50)
        args = ["-u", target, "-x", methods, "-t", str(threads)]
        if fr:
            args.append("-follow-redirects")
        args += ["-json", "-silent"]

    elif tool_name == "katana_crawl":
        depth = params.get("depth", 3)
        timeout = params.get("timeout", 60)
        scope = params.get("scope", "subdomain")
        args = ["-u", target, "-d", str(depth), "-ct", str(timeout), "-scope", scope, "-jc", "-silent"]

    elif tool_name == "nuclei_scan":
        severity = params.get("severity", "medium")
        tags = params.get("tags", "")
        rate_limit = params.get("rate_limit", 150)
        args = ["-u", target, "-severity", severity, "-rl", str(rate_limit), "-json"]
        if tags:
            args += ["-tags", tags]

    elif tool_name == "semgrep_scan":
        config = params.get("config", "p/default")
        severity = params.get("severity", "warning")
        args = ["--config", config, "--severity", severity, target]

    elif tool_name == "gobuster_scan":
        mode = params.get("mode", "dir")
        wordlist = params.get("wordlist", "/usr/share/wordlists/dirb/common.txt")
        threads = params.get("threads", 50)
        extensions = params.get("extensions", "php,asp,aspx,jsp,html,txt,xml,json")
        if mode == "dir":
            args = ["dir", "-u", target, "-w", wordlist, "-t", str(threads), "-x", extensions]
        elif mode == "dns":
            args = ["dns", "-d", target, "-w", wordlist, "-t", str(threads)]
        elif mode == "vhost":
            args = ["vhost", "-u", target, "-w", wordlist, "-t", str(threads)]
        args += ["-q"]  # quiet mode

    elif tool_name == "nikto_scan":
        ssl = params.get("ssl", False)
        timeout = params.get("timeout", 10)
        max_time = params.get("max_time", 600)
        args = ["-host", target, "-timeout", str(timeout), "-maxtime", str(max_time)]
        if ssl:
            args.append("-ssl")

    elif tool_name == "whois_lookup":
        args = [target]

    elif tool_name == "dns_lookup":
        record_type = params.get("record_type", "any")
        dns_server = params.get("dns_server", "")
        if record_type == "any":
            args = ["any", target]
        else:
            args = [record_type, target]
        if dns_server:
            args = ["@" + dns_server] + args

    elif tool_name == "waf_detect":
        args = [target]

    elif tool_name == "ssl_scan":
        sni = params.get("sni", "")
        starttls = params.get("starttls", False)
        args = [target]
        if sni:
            args += ["--sni", sni]
        if starttls:
            args.append("--starttls")

    else:
        # Fallback: pass target verbatim
        args = [target]

    return args


def _get_token_from_request(request: Request) -> str:
    """Extract Bearer token from Authorization header."""
    auth = request.headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:]
    return ""


# ── MCPServer Class ─────────────────────────────────────────────────

class MCPServer:
    """MCP protocol server exposing PenKimi pentest tools.

    Uses an internal ``ToolRunner`` for subprocess execution and
    parsers from ``tools.parsers`` to extract structured findings.

    Call ``mount_router()`` to get a FastAPI ``APIRouter`` that can be
    included at any prefix (recommended: ``/mcp``).
    """

    def __init__(
        self,
        tool_runner: ToolRunner | None = None,
        jwt_secret: str | None = None,
        require_auth: bool = False,
    ):
        self.tool_runner = tool_runner or ToolRunner(require_approval=False)
        self.jwt_secret = jwt_secret or os.environ.get("PENKIMI_JWT_SECRET", "")
        self.require_auth = require_auth

        # SSE: client session_id → asyncio.Queue for outbound events
        self._sse_clients: dict[str, asyncio.Queue] = {}
        self._sse_lock = asyncio.Lock()

        # Internal state
        self._initialized = False
        self._client_capabilities: dict[str, Any] = {}
        self._server_info = {
            "name": "penkimi-mcp",
            "version": "1.0.0",
            "vendor": "PenKimi",
            "description": "PenKimi pentest engine MCP interface",
        }

    # ── Auth ────────────────────────────────────────────────────────

    def _verify_token(self, token: str) -> bool:
        """Verify a JWT Bearer token.

        If ``jwt_secret`` is empty, all tokens are accepted (disabled).
        Otherwise performs HMAC-SHA256 verification.
        """
        if not self.require_auth or not self.jwt_secret:
            return True
        if not token:
            return False
        try:
            # Minimal JWT verification — no external libs
            import hashlib
            import hmac

            parts = token.split(".")
            if len(parts) != 3:
                return False
            header_b64, payload_b64, sig_b64 = parts

            # Recompute signature
            msg = f"{header_b64}.{payload_b64}".encode()
            expected = hmac.new(
                self.jwt_secret.encode(),
                msg,
                hashlib.sha256,
            ).hexdigest()
            # URL-safe base64 without padding
            import base64
            actual = base64.urlsafe_b64encode(bytes.fromhex(expected)).rstrip(b"=").decode()
            if sig_b64 != actual:
                return False

            # Check exp claim
            # Pad payload for base64 decode
            padding = 4 - len(payload_b64) % 4
            if padding != 4:
                payload_b64 += "=" * padding
            try:
                payload = json.loads(base64.urlsafe_b64decode(payload_b64))
            except Exception:
                return False
            now = time.time()
            if "exp" in payload and payload["exp"] < now:
                return False
            return True
        except Exception:
            return False

    async def _check_auth(self, request: Request) -> None:
        """Raise HTTPException(401) if auth fails."""
        if not self.require_auth:
            return
        token = _get_token_from_request(request)
        if not self._verify_token(token):
            raise HTTPException(status_code=401, detail="Invalid or expired token")

    # ── Tool listing ────────────────────────────────────────────────

    def list_tools(self) -> list[MCPTool]:
        """Return all registered pentest tools as MCPTool descriptors."""
        tools: list[MCPTool] = []
        for name, entry in _TOOL_REGISTRY.items():
            tools.append(MCPTool(
                name=name,
                description=entry["description"],
                inputSchema=entry["inputSchema"],
            ))
        return tools

    def list_tools_dict(self) -> list[dict[str, Any]]:
        """Return tools as plain dicts (for MCP response)."""
        return [t.to_dict() for t in self.list_tools()]

    # ── Tool execution ──────────────────────────────────────────────

    async def call_tool(self, name: str, params: dict[str, Any]) -> ToolResult:
        """Execute a pentest tool and return structured results.

        Handles both CLI tools (via ``ToolRunner``) and built-in tools
        (proxy, browser, graphql, rest) with special internal implementations.
        """
        entry = _TOOL_REGISTRY.get(name)
        if not entry:
            return ToolResult(
                tool=name,
                target=params.get("target", ""),
                exit_code=-1,
                duration=0.0,
                error=f"Unknown tool: {name}",
            )

        target = params.get("target", "")
        start = time.time()
        command = entry["command"]

        # ── Built-in tools ──────────────────────────────────────────
        if command == "_builtin_proxy":
            return await self._handle_proxy(params)
        if command == "_builtin_browser":
            return await self._handle_browser_screenshot(params)
        if command == "_builtin_graphql":
            return await self._handle_graphql(params)
        if command == "_builtin_rest":
            return await self._handle_rest_api(params)

        # ── CLI tool via ToolRunner ─────────────────────────────────
        args = _build_args_from_schema(name, params)

        # Use the engine's ToolRunner for safe subprocess execution
        engine_result = await self.tool_runner.run(command, args, target)

        duration = time.time() - start

        # Try to parse structured findings/assets from stdout
        findings: list[dict[str, Any]] = []
        assets: list[dict[str, Any]] = []
        parser_fn = get_parser(entry.get("parser", ""))
        if parser_fn and engine_result.output:
            try:
                parsed = parser_fn(engine_result.output, target)
                findings = parsed.get("findings", [])
                assets = parsed.get("assets", [])
            except Exception as e:
                logger.warning("parser failed for %s: %s", name, e)

        return ToolResult(
            tool=name,
            target=target,
            exit_code=engine_result.exit_code,
            duration=duration,
            stdout=engine_result.output,
            stderr="",
            raw_output=engine_result.output,
            findings=findings,
            assets=assets,
        )

    async def _handle_proxy(self, params: dict[str, Any]) -> ToolResult:
        """Built-in proxy intercept — delegates to ProxyAgent if available."""
        from ..agents.proxy_agent import ProxyAgent

        action = params.get("action", "start")
        port = params.get("port", 8080)
        upstream = params.get("upstream", "")
        filter_urls = params.get("filter_urls", "")

        try:
            agent = ProxyAgent(proxy_port=port, upstream_proxy=upstream if upstream else None)
            if action == "start":
                await agent.start()
                return ToolResult(
                    tool="proxy_intercept",
                    target=f"127.0.0.1:{port}",
                    exit_code=0,
                    duration=0.0,
                    stdout=f"Proxy started on port {port}",
                )
            elif action == "stop":
                await agent.stop()
                return ToolResult(
                    tool="proxy_intercept",
                    target=f"127.0.0.1:{port}",
                    exit_code=0,
                    duration=0.0,
                    stdout="Proxy stopped",
                )
            elif action == "status":
                return ToolResult(
                    tool="proxy_intercept",
                    target=f"127.0.0.1:{port}",
                    exit_code=0,
                    duration=0.0,
                    stdout="Proxy is running" if agent._running else "Proxy is stopped",
                )
            else:
                return ToolResult(
                    tool="proxy_intercept",
                    target=f"127.0.0.1:{port}",
                    exit_code=0,
                    duration=0.0,
                    stdout=f"Proxy action '{action}' not implemented in this handler; returned status",
                )
        except Exception as e:
            return ToolResult(
                tool="proxy_intercept",
                target=f"127.0.0.1:{port}",
                exit_code=-1,
                duration=0.0,
                error=str(e),
            )

    async def _handle_browser_screenshot(self, params: dict[str, Any]) -> ToolResult:
        """Built-in browser screenshot — uses PlaywrightRunner if available."""
        from ..tools.playwright_runner import PlaywrightRunner

        target = params.get("target", "")
        full_page = params.get("full_page", False)
        width = params.get("viewport_width", 1280)
        height = params.get("viewport_height", 720)
        wait_ms = params.get("wait_ms", 2000)

        try:
            runner = PlaywrightRunner(headless=True)
            result = await runner.screenshot(
                url=target,
                full_page=full_page,
                width=width,
                height=height,
                wait_ms=wait_ms,
            )
            return ToolResult(
                tool="browser_screenshot",
                target=target,
                exit_code=0,
                duration=result.get("duration", 0.0),
                stdout=json.dumps(result),
            )
        except Exception as e:
            return ToolResult(
                tool="browser_screenshot",
                target=target,
                exit_code=-1,
                duration=0.0,
                error=str(e),
            )

    async def _handle_graphql(self, params: dict[str, Any]) -> ToolResult:
        """Built-in GraphQL API tester — introspection + basic fuzzing."""
        import httpx

        target = params.get("target", "")
        do_introspection = params.get("introspection", True)
        fuzz_queries = params.get("fuzz_queries", True)
        depth_limit = params.get("depth_limit", 10)
        headers = params.get("headers", {})

        start = time.time()
        results: list[dict[str, Any]] = []
        errors: list[str] = []

        async with httpx.AsyncClient(timeout=30.0) as client:
            # Set default content-type
            req_headers = {"Content-Type": "application/json", **headers}

            if do_introspection:
                intro_query = """
                query IntrospectionQuery {
                  __schema {
                    types { name kind description fields { name type { name kind ofType { name kind } } } }
                  }
                }
                """
                try:
                    resp = await client.post(target, json={"query": intro_query}, headers=req_headers)
                    data = resp.json()
                    if "data" in data and data["data"].get("__schema"):
                        results.append({"type": "introspection", "status": resp.status_code, "schema": data["data"]["__schema"]})
                    else:
                        errors.append(f"Introspection blocked or unavailable: {data.get('errors', 'no data')}")
                except Exception as e:
                    errors.append(f"Introspection error: {e}")

            if fuzz_queries:
                depth_payloads = [
                    {"query": "query { " + "a: __typename ".join([f"a{i}" for i in range(depth_limit)]) + " }"}
                    for _ in range(1)
                ]
                for payload in depth_payloads[:3]:
                    try:
                        resp = await client.post(target, json=payload, headers=req_headers)
                        results.append({"type": "depth_fuzz", "status": resp.status_code, "depth": depth_limit})
                    except Exception as e:
                        errors.append(f"Depth fuzz error: {e}")

        duration = time.time() - start
        return ToolResult(
            tool="api_test_graphql",
            target=target,
            exit_code=0 if not errors else 1,
            duration=duration,
            stdout=json.dumps({"results": results, "errors": errors}, indent=2),
            stderr="\n".join(errors),
        )

    async def _handle_rest_api(self, params: dict[str, Any]) -> ToolResult:
        """Built-in REST API tester — method fuzzing + param tampering."""
        import httpx

        target = params.get("target", "").rstrip("/")
        endpoints = params.get("endpoints", "")
        methods_str = params.get("methods", "GET,POST,PUT,PATCH,DELETE,OPTIONS")
        custom_headers = params.get("headers", {})
        auth_token = params.get("auth_token", "")
        rate_limit = params.get("rate_limit", 10)

        methods = [m.strip() for m in methods_str.split(",") if m.strip()]
        endpoint_list = [e.strip() for e in endpoints.split(",") if e.strip()]
        if not endpoint_list:
            endpoint_list = ["/"]  # Test root by default

        start = time.time()
        results: list[dict[str, Any]] = []
        errors: list[str] = []

        req_headers = dict(custom_headers)
        if auth_token:
            req_headers["Authorization"] = f"Bearer {auth_token}"

        async with httpx.AsyncClient(timeout=15.0, headers=req_headers) as client:
            for ep in endpoint_list:
                url = f"{target}{ep}"
                for method in methods:
                    try:
                        resp = await client.request(method, url)
                        results.append({
                            "method": method,
                            "endpoint": ep,
                            "status": resp.status_code,
                            "content_type": resp.headers.get("content-type", ""),
                            "body_length": len(resp.text),
                            "headers": dict(resp.headers),
                        })
                    except Exception as e:
                        errors.append(f"{method} {ep}: {e}")
                    # Rate limiting
                    if rate_limit > 0:
                        await asyncio.sleep(1.0 / rate_limit)

        duration = time.time() - start
        output = json.dumps({
            "total_requests": len(results),
            "results": results,
            "errors": errors,
            "target": target,
        }, indent=2)

        return ToolResult(
            tool="api_test_rest",
            target=target,
            exit_code=0 if not errors else 1,
            duration=duration,
            stdout=output,
            stderr="\n".join(errors),
        )

    # ── Resource listing ────────────────────────────────────────────

    def list_resources(self) -> list[MCPResource]:
        """Return available resources: scan results, session data, findings."""
        return [
            MCPResource(
                uri="penkimi://sessions/",
                name="Scan Sessions",
                description="List of all pentest sessions with status, target, and duration.",
            ),
            MCPResource(
                uri="penkimi://sessions/{session_id}",
                name="Session Detail",
                description="Detailed session data including all tool results and findings.",
            ),
            MCPResource(
                uri="penkimi://findings/",
                name="All Findings",
                description="Aggregated findings across all sessions, filterable by severity and tool.",
            ),
            MCPResource(
                uri="penkimi://findings/{session_id}",
                name="Session Findings",
                description="Findings for a specific session.",
            ),
            MCPResource(
                uri="penkimi://tools/",
                name="Available Tools",
                description="All registered pentest tools with their input schemas.",
            ),
            MCPResource(
                uri="penkimi://models/",
                name="Available Models",
                description="LLM models available via connected providers (Ollama, Hermes).",
            ),
            MCPResource(
                uri="penkimi://agents/",
                name="Agent Configurations",
                description="Configured agents and their model assignments.",
            ),
        ]

    def list_resources_dict(self) -> list[dict[str, Any]]:
        return [r.to_dict() for r in self.list_resources()]

    # ── JSON-RPC Method Router ──────────────────────────────────────

    async def handle_rpc(self, body: dict[str, Any], client_session_id: str | None = None) -> MCPResponse:
        """Route a JSON-RPC request to the appropriate handler."""
        method = body.get("method", "")
        params = body.get("params", {})
        rpc_id = body.get("id")

        logger.debug("MCP RPC: %s %s", method, params)

        try:
            # ── Lifecycle ───────────────────────────────────────────
            if method == "initialize":
                proto = params.get("protocolVersion", "2025-03-26")
                cap = params.get("capabilities", {})
                client_info = params.get("clientInfo", {})
                self._initialized = True
                self._client_capabilities = cap
                logger.info("MCP client initialized: %s", client_info)
                return MCPResponse(
                    id=rpc_id,
                    result=MCPInitializeResult(
                        protocolVersion=proto,
                        capabilities={"tools": {}, "resources": {}},
                        serverInfo=self._server_info,
                    ).__dict__,
                )

            if method == "ping":
                return MCPResponse(id=rpc_id, result={"pong": True})

            # Require initialization for other methods
            if not self._initialized and method not in ("initialize",):
                return MCPResponse(
                    id=rpc_id,
                    error=MCPError(code=-32000, message="Server not initialized. Send initialize first."),
                )

            # ── Tools ──────────────────────────────────────────────
            if method == "tools/list":
                return MCPResponse(id=rpc_id, result={"tools": self.list_tools_dict()})

            if method == "tools/call":
                tool_name = params.get("name", "")
                tool_args = params.get("arguments", {})
                result = await self.call_tool(tool_name, tool_args)
                content = [{"type": "text", "text": result.stdout or result.error or "No output"}]
                if result.findings:
                    content.append({
                        "type": "text",
                        "text": f"Findings: {json.dumps(result.findings, indent=2)}",
                    })
                if result.assets:
                    content.append({
                        "type": "text",
                        "text": f"Assets: {json.dumps(result.assets, indent=2)}",
                    })
                return MCPResponse(id=rpc_id, result={
                    "content": content,
                    "tool": tool_name,
                    "exit_code": result.exit_code,
                    "duration": result.duration,
                    "target": result.target,
                })

            # ── Resources ──────────────────────────────────────────
            if method == "resources/list":
                return MCPResponse(id=rpc_id, result={"resources": self.list_resources_dict()})

            if method == "resources/read":
                uri = params.get("uri", "")
                # Dynamic resource URI handling
                if uri.startswith("penkimi://"):
                    return MCPResponse(id=rpc_id, result={
                        "contents": [{"uri": uri, "mimeType": "application/json", "text": json.dumps({
                            "message": f"Resource {uri} recognized. Use tools/list to enumerate tools.",
                            "uri": uri,
                        })}],
                    })
                return MCPResponse(
                    id=rpc_id,
                    error=MCPError(code=MCPError.RESOURCE_NOT_FOUND, message=f"Unknown resource: {uri}"),
                )

            # ── Prompts (minimal) ──────────────────────────────────
            if method == "prompts/list":
                return MCPResponse(id=rpc_id, result={"prompts": []})

            if method == "prompts/get":
                return MCPResponse(
                    id=rpc_id,
                    error=MCPError(code=MCPError.RESOURCE_NOT_FOUND, message="Prompt not found"),
                )

            # ── Completions ─────────────────────────────────────────
            if method == "completions/complete":
                return MCPResponse(id=rpc_id, result={
                    "completion": {"values": [t.name for t in self.list_tools()], "total": 16},
                })

            # ── Logging ────────────────────────────────────────────
            if method == "logging/setLevel":
                return MCPResponse(id=rpc_id, result={})

            return MCPResponse(
                id=rpc_id,
                error=MCPError.method_not_found(method),
            )

        except Exception as e:
            logger.exception("MCP RPC error: %s", e)
            return MCPResponse(
                id=rpc_id,
                error=MCPError.internal_error(str(e)),
            )

    # ── SSE Helpers ─────────────────────────────────────────────────

    async def _sse_generator(self, session_id: str):
        """Async generator that yields SSE events for one client session."""
        queue: asyncio.Queue = asyncio.Queue()
        async with self._sse_lock:
            self._sse_clients[session_id] = queue

        try:
            # Send endpoint event so the client knows where to POST messages
            yield f"event: endpoint\ndata: {MESSAGES_ENDPOINT}?session_id={session_id}\n\n"
            yield f"event: initialized\ndata: {json.dumps(self._server_info)}\n\n"

            while True:
                try:
                    data = await asyncio.wait_for(queue.get(), timeout=30.0)
                    yield f"data: {data}\n\n"
                except asyncio.TimeoutError:
                    # Keep-alive ping
                    yield ": keepalive\n\n"
        except asyncio.CancelledError:
            pass
        finally:
            async with self._sse_lock:
                self._sse_clients.pop(session_id, None)

    async def _send_sse_event(self, session_id: str, data: str):
        """Push an event to a specific SSE client session."""
        async with self._sse_lock:
            queue = self._sse_clients.get(session_id)
            if queue:
                await queue.put(data)

    # ── FastAPI Router ──────────────────────────────────────────────

    def mount_router(self) -> APIRouter:
        """Return a FastAPI ``APIRouter`` with MCP endpoints mounted.

        Usage::

            app.include_router(mcp_server.mount_router(), prefix="/mcp")
        """
        router = APIRouter()
        server = self  # Capture for closures

        @router.get("/sse")
        async def mcp_sse(request: Request):
            """SSE endpoint — clients connect here to receive events."""
            await server._check_auth(request)
            session_id = request.query_params.get("session_id", os.urandom(8).hex())
            return StreamingResponse(
                server._sse_generator(session_id),
                media_type="text/event-stream",
                headers={
                    "Cache-Control": "no-cache",
                    "Connection": "keep-alive",
                    "X-Accel-Buffering": "no",
                },
            )

        @router.post("/messages")
        async def mcp_messages(request: Request):
            """Messages endpoint — clients POST JSON-RPC requests here.

            Query param ``session_id`` links the POST to an SSE session.
            Response is streamed back over the SSE connection.
            """
            await server._check_auth(request)
            session_id = request.query_params.get("session_id", "")
            if not session_id:
                raise HTTPException(status_code=400, detail="Missing session_id query parameter")

            try:
                body = await request.json()
            except Exception:
                raise HTTPException(status_code=400, detail="Invalid JSON body")

            rpc_response = await server.handle_rpc(body, client_session_id=session_id)

            # Send response as SSE event to the client's session
            response_data = rpc_response.to_json()
            await server._send_sse_event(session_id, response_data)

            # For synchronous responses (non-streaming), return 202 Accepted
            return {"accepted": True, "session_id": session_id}

        @router.post("/rpc")
        async def mcp_rpc_direct(request: Request):
            """Direct JSON-RPC endpoint (no SSE) — for tools/list and other
            synchronous queries that don't need streaming."""
            await server._check_auth(request)
            try:
                body = await request.json()
            except Exception:
                raise HTTPException(status_code=400, detail="Invalid JSON body")

            rpc_response = await server.handle_rpc(body)
            status_code = 200
            if rpc_response.is_error():
                status_code = 400 if rpc_response.error.code in (
                    MCPError.INVALID_REQUEST,
                    MCPError.INVALID_PARAMS,
                ) else 500
            return rpc_response.result if not rpc_response.is_error() else {
                "error": rpc_response.error.__dict__,
            }

        @router.get("/tools")
        async def list_tools_endpoint(request: Request):
            """GET endpoint returning all available tools (REST convenience)."""
            await server._check_auth(request)
            return {"tools": server.list_tools_dict()}

        @router.get("/resources")
        async def list_resources_endpoint(request: Request):
            """GET endpoint returning all available resources."""
            await server._check_auth(request)
            return {"resources": server.list_resources_dict()}

        @router.get("/health")
        async def mcp_health():
            return {
                "status": "ok",
                "tools": len(_TOOL_REGISTRY),
                "sse_clients": len(server._sse_clients),
                "initialized": server._initialized,
            }

        return router
