"""Shared data models for the penkimi engine."""
from __future__ import annotations
from dataclasses import dataclass, field
from typing import Literal, Any
from enum import Enum

Severity = Literal["critical", "high", "medium", "low", "info"]
PentestPhase = Literal["pre-recon", "recon", "vuln-analysis", "exploitation", "reporting", "completed"]


class PipelinePhase(str, Enum):  # Enum for dot-access syntax (PipelinePhase.RECON)
    IDLE = "idle"
    ASSET_ANALYSIS = "asset_analysis"
    INTERFACE_ACQUISITION = "interface_acquisition"
    RISK_SCREENING = "risk_screening"
    AI_ANALYSIS = "ai_analysis"
    TASK_GENERATION = "task_generation"
    COMPLETED = "completed"
    ERROR = "error"
    PRE_RECON = "pre-recon"
    RECON = "recon"
    VULN_ANALYSIS = "vuln-analysis"
    EXPLOITATION = "exploitation"
    REPORTING = "reporting"


PipelinePhaseLiteral = Literal["idle", "asset_analysis", "interface_acquisition", "risk_screening", "ai_analysis", "task_generation", "completed", "error"]
AgentStatus = Literal["running", "waiting", "completed", "stopped", "crashed", "failed"]

@dataclass
class Session:
    id: str
    target: str
    model: str
    status: Literal["active", "paused", "completed", "error"]
    current_phase: PentestPhase
    created_at: int
    updated_at: int
    config: dict[str, Any] = field(default_factory=dict)

@dataclass
class Finding:
    id: str
    session_id: str
    severity: Severity
    title: str
    description: str
    evidence: str
    tool: str
    cwe: str = ""
    cvss: float = 0.0
    phase: PentestPhase = "recon"
    remediation: str = ""

@dataclass
class Asset:
    type: str  # domain, ip, url, port, service
    value: str
    metadata: dict[str, Any] = field(default_factory=dict)

@dataclass
class ToolResult:
    output: str
    exit_code: int
    duration: float
    error: str = ""

@dataclass
class PipelineConfig:
    steps: list[str] = field(default_factory=lambda: [
        "whois", "dig", "whatweb", "nmap-quick", "nmap-full",
        "gobuster", "ffuf", "nikto", "sslscan", "wafw00f"
    ])

@dataclass
class AgentNode:
    """A node in the agent graph (Strix-style)."""
    agent_id: str
    name: str
    parent_id: str | None
    status: AgentStatus = "running"
    task: str = ""
    skills: list[str] = field(default_factory=list)

@dataclass
class ExploitChain:
    name: str
    prerequisites: list[str]
    steps: list[dict[str, Any]]
    expected_impact: str
    cvss_score: float

@dataclass
class ReportSection:
    title: str
    content: str
    severity: Severity = "info"
