"""MCP (Model Context Protocol) data models for PenKimi engine.

Implements JSON-RPC 2.0 message types, tool definitions, resource
descriptors, and structured result types — all using stdlib only.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from typing import Any, Literal


# ── JSON-RPC 2.0 Primitives ────────────────────────────────────────

JSONRPC_VERSION = "2.0"
MCP_PROTOCOL_VERSION = "2025-03-26"

JsonRpcId = str | int | None


@dataclass
class MCPRequest:
    """JSON-RPC 2.0 request for MCP."""
    method: str
    params: dict[str, Any] = field(default_factory=dict)
    id: JsonRpcId = None
    jsonrpc: str = JSONRPC_VERSION

    def to_json(self) -> str:
        payload = {"jsonrpc": self.jsonrpc, "method": self.method, "params": self.params}
        if self.id is not None:
            payload["id"] = self.id
        return json.dumps(payload)

    @classmethod
    def from_json(cls, raw: str) -> MCPRequest:
        data = json.loads(raw)
        return cls(
            method=data["method"],
            params=data.get("params", {}),
            id=data.get("id"),
            jsonrpc=data.get("jsonrpc", JSONRPC_VERSION),
        )


@dataclass
class MCPResponse:
    """JSON-RPC 2.0 response for MCP."""
    id: JsonRpcId = None
    result: Any = None
    error: MCPError | None = None
    jsonrpc: str = JSONRPC_VERSION

    def to_json(self) -> str:
        payload: dict = {"jsonrpc": self.jsonrpc}
        if self.id is not None:
            payload["id"] = self.id
        if self.error is not None:
            payload["error"] = asdict(self.error)
        else:
            payload["result"] = self.result
        return json.dumps(payload)

    @classmethod
    def from_json(cls, raw: str) -> MCPResponse:
        data = json.loads(raw)
        err = None
        if "error" in data:
            err = MCPError(**data["error"])
        return cls(
            id=data.get("id"),
            result=data.get("result"),
            error=err,
            jsonrpc=data.get("jsonrpc", JSONRPC_VERSION),
        )

    def is_error(self) -> bool:
        return self.error is not None


@dataclass
class MCPError:
    """Structured JSON-RPC error."""
    code: int
    message: str
    data: Any = None

    # Standard MCP error codes
    PARSE_ERROR = -32700
    INVALID_REQUEST = -32600
    METHOD_NOT_FOUND = -32601
    INVALID_PARAMS = -32602
    INTERNAL_ERROR = -32603
    UNAUTHORIZED = -32001
    TOOL_EXECUTION_ERROR = -32002
    RESOURCE_NOT_FOUND = -32003

    @classmethod
    def parse_error(cls, msg: str = "Parse error") -> MCPError:
        return cls(code=cls.PARSE_ERROR, message=msg)

    @classmethod
    def invalid_request(cls, msg: str = "Invalid request") -> MCPError:
        return cls(code=cls.INVALID_REQUEST, message=msg)

    @classmethod
    def method_not_found(cls, method: str = "") -> MCPError:
        return cls(code=cls.METHOD_NOT_FOUND, message=f"Method not found: {method}")

    @classmethod
    def internal_error(cls, msg: str = "Internal error") -> MCPError:
        return cls(code=cls.INTERNAL_ERROR, message=msg)

    @classmethod
    def unauthorized(cls, msg: str = "Unauthorized") -> MCPError:
        return cls(code=cls.UNAUTHORIZED, message=msg)


# ── MCP Tool Types ──────────────────────────────────────────────────

@dataclass
class MCPTool:
    """Describes a pentest tool exposed via MCP."""
    name: str
    description: str
    inputSchema: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "inputSchema": self.inputSchema,
        }


@dataclass
class ToolResult:
    """Structured execution result from a pentest tool."""
    tool: str
    target: str
    exit_code: int
    duration: float
    stdout: str = ""
    stderr: str = ""
    error: str = ""
    findings: list[dict[str, Any]] = field(default_factory=list)
    assets: list[dict[str, Any]] = field(default_factory=list)
    raw_output: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "target": self.target,
            "exit_code": self.exit_code,
            "duration": self.duration,
            "stdout": self._truncate(self.stdout, 50_000),
            "stderr": self._truncate(self.stderr, 10_000),
            "error": self.error,
            "findings": self.findings,
            "assets": self.assets,
            "raw_output": self._truncate(self.raw_output, 100_000),
        }

    @staticmethod
    def _truncate(text: str, limit: int) -> str:
        if len(text) > limit:
            return text[:limit] + f"\n...[truncated at {limit} chars]"
        return text


# ── MCP Resource Types ──────────────────────────────────────────────

@dataclass
class MCPResource:
    """Describes a resource (scan result, session, finding) exposed via MCP."""
    uri: str
    name: str
    description: str
    mimeType: str = "application/json"

    def to_dict(self) -> dict[str, Any]:
        return {
            "uri": self.uri,
            "name": self.name,
            "description": self.description,
            "mimeType": self.mimeType,
        }


@dataclass
class MCPResourceContent:
    """Actual content of a resource."""
    uri: str
    mimeType: str = "application/json"
    text: str = ""
    blob: str | None = None  # base64-encoded binary


# ── MCP Server Capabilities ─────────────────────────────────────────

ServerCapability = Literal["tools", "resources", "prompts", "logging", "completions"]


# ── MCP Initialization ──────────────────────────────────────────────

@dataclass
class MCPInitializeRequest:
    """Client → Server initialize handshake."""
    protocolVersion: str = MCP_PROTOCOL_VERSION
    capabilities: dict[str, Any] = field(default_factory=lambda: {"tools": {}, "resources": {}})
    clientInfo: dict[str, str] = field(default_factory=lambda: {"name": "penkimi-mcp", "version": "1.0.0"})


@dataclass
class MCPInitializeResult:
    """Server → Client initialize response."""
    protocolVersion: str = MCP_PROTOCOL_VERSION
    capabilities: dict[str, Any] = field(default_factory=lambda: {"tools": {}, "resources": {}})
    serverInfo: dict[str, str] = field(default_factory=lambda: {"name": "penkimi-mcp", "version": "1.0.0"})


# ── Helper ──────────────────────────────────────────────────────────

ContentType = Literal["text", "resource"]


@dataclass
class MCPMessageContent:
    """Content part in an MCP message (tool result, resource, text)."""
    type: ContentType = "text"
    text: str = ""
    resource: MCPResourceContent | None = None
