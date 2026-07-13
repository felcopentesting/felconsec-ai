"""Agent configuration models for the multi-agent orchestrator.

Defines the type system for agent-based pentest workflows: agent types,
configuration dataclasses, workflow definitions with DAG step ordering,
and serializable orchestrator state for checkpoint persistence.
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class AgentType(str, Enum):
    """All agent types recognized by the orchestrator.

    Each maps to a distinct capability in the pentest pipeline.
    """

    BROWSER = "browser"
    API = "api"
    CODE = "code"
    PROXY = "proxy"
    REPORTER = "reporter"
    RECON = "recon"
    EXPLOIT = "exploit"
    HTTPX = "httpx"
    KATANA = "katana"
    NUCLEI = "nuclei"

    @classmethod
    def display_name(cls, agent_type: AgentType) -> str:
        names = {
            cls.BROWSER: "Browser Agent",
            cls.API: "API Agent",
            cls.CODE: "Code Analysis Agent",
            cls.PROXY: "Proxy Intercept Agent",
            cls.REPORTER: "Reporting Agent",
            cls.RECON: "Reconnaissance Agent",
            cls.EXPLOIT: "Exploitation Agent",
            cls.HTTPX: "HTTPX Probe Agent",
            cls.KATANA: "Katana Crawler Agent",
            cls.NUCLEI: "Nuclei Scanner Agent",
        }
        return names.get(agent_type, agent_type.value)

    @classmethod
    def default_model(cls, agent_type: AgentType) -> str:
        """Recommended default model per agent type.
        
        Heavier reasoning agents (code, exploit, reporter) benefit from
        larger models; reconnaissance agents can use lighter ones.
        """
        models = {
            cls.BROWSER: "llama3.2:11b",
            cls.API: "llama3.2:11b",
            cls.CODE: "qwen2.5-coder:14b",
            cls.PROXY: "llama3.2:11b",
            cls.REPORTER: "qwen2.5:14b",
            cls.RECON: "llama3.1:8b",
            cls.EXPLOIT: "qwen2.5-coder:14b",
            cls.HTTPX: "llama3.1:8b",
            cls.KATANA: "llama3.1:8b",
            cls.NUCLEI: "llama3.1:8b",
        }
        return models.get(agent_type, "llama3.1:8b")

    @classmethod
    def default_provider(cls, agent_type: AgentType) -> str:
        """Recommended default LLM provider per agent type."""
        _ = agent_type
        return "ollama"

    @classmethod
    def default_system_prompt(cls, agent_type: AgentType) -> str:
        """Baseline system prompt for each agent type."""
        prompts = {
            cls.BROWSER: (
                "You are a browser automation agent for authorized penetration testing. "
                "Analyze page content, extract forms, endpoints, and client-side scripts. "
                "Report all findings with evidence."
            ),
            cls.API: (
                "You are an API security testing agent. Analyze REST/graphQL endpoints "
                "for authentication flaws, injection points, rate limiting gaps, and "
                "improper access controls. Use structured output for findings."
            ),
            cls.CODE: (
                "You are a static code analysis agent. Review source code for security "
                "vulnerabilities including injection, broken authentication, sensitive data "
                "exposure, XXE, broken access control, and misconfigurations. "
                "Reference CWE and OWASP Top 10."
            ),
            cls.PROXY: (
                "You are a proxy interception agent. Analyze HTTP request/response flows "
                "for session weaknesses, CSRF gaps, security header absence, cookie "
                "misconfigurations, and parameter tampering opportunities."
            ),
            cls.REPORTER: (
                "You are a reporting agent. Compile findings into structured penetration "
                "test reports with executive summary, technical details, CVSS scores, "
                "and actionable remediation steps. Maintain professional tone."
            ),
            cls.RECON: (
                "You are a reconnaissance agent. Enumerate subdomains, DNS records, "
                "open ports, technologies, and attack surface. Prioritize actionable "
                "intelligence for downstream agents."
            ),
            cls.EXPLOIT: (
                "You are an exploitation agent for authorized testing. Analyze findings "
                "and attempt controlled exploitation to confirm vulnerabilities. "
                "Always use safe payloads that do not cause denial of service or "
                "data corruption. Document proof of concept."
            ),
            cls.HTTPX: (
                "You are an HTTP probing agent. Use httpx to probe endpoints, detect "
                "alive hosts, fingerprint technologies, and discover content. "
                "Report response codes, headers, and technology stacks."
            ),
            cls.KATANA: (
                "You are a web crawling agent. Use katana to discover endpoints, "
                "parameters, JavaScript files, and API routes. Catalog all findings "
                "for vulnerability analysis."
            ),
            cls.NUCLEI: (
                "You are a vulnerability scanning agent. Use nuclei templates to "
                "scan for known CVEs, misconfigurations, and exposures. "
                "Prioritize verified findings with template metadata."
            ),
        }
        return prompts.get(agent_type, "You are a security testing agent.")


@dataclass
class AgentConfig:
    """Runtime configuration for a single agent in the workflow.

    Every agent carries its own model selection, provider, and parameters
    so each step can be tuned independently.
    """

    agent_type: AgentType
    model: str = ""
    provider: str = ""
    enabled: bool = True
    params: dict[str, Any] = field(default_factory=dict)
    system_prompt: str = ""

    def __post_init__(self) -> None:
        """Apply defaults for unset fields based on agent_type."""
        if not self.model:
            self.model = AgentType.default_model(self.agent_type)
        if not self.provider:
            self.provider = AgentType.default_provider(self.agent_type)
        if not self.system_prompt:
            self.system_prompt = AgentType.default_system_prompt(self.agent_type)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AgentConfig:
        agent_type = AgentType(data["agent_type"])
        return cls(
            agent_type=agent_type,
            model=data.get("model", ""),
            provider=data.get("provider", ""),
            enabled=data.get("enabled", True),
            params=data.get("params", {}),
            system_prompt=data.get("system_prompt", ""),
        )


@dataclass
class StepDefinition:
    """A single step in a workflow definition.

    ``depends_on`` lists agent types whose findings this step needs before
    it can execute. Steps with the same ``parallel_group`` value are
    dispatched concurrently.
    """

    agent_type: AgentType
    depends_on: list[AgentType] = field(default_factory=list)
    parallel_group: int = 0
    description: str = ""
    timeout: int = 300  # max seconds this step is allowed to run

    def to_dict(self) -> dict[str, Any]:
        return {
            "agent_type": self.agent_type.value,
            "depends_on": [a.value for a in self.depends_on],
            "parallel_group": self.parallel_group,
            "description": self.description,
            "timeout": self.timeout,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> StepDefinition:
        return cls(
            agent_type=AgentType(data["agent_type"]),
            depends_on=[AgentType(a) for a in data.get("depends_on", [])],
            parallel_group=data.get("parallel_group", 0),
            description=data.get("description", ""),
            timeout=data.get("timeout", 300),
        )


@dataclass
class WorkflowDefinition:
    """A named workflow — an ordered DAG of agent steps.

    The step ordering in the list defines primary execution order, but the
    engine may dispatch steps from the same ``parallel_group`` concurrently
    once their dependencies are met.
    """

    name: str
    description: str
    steps: list[StepDefinition] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "steps": [s.to_dict() for s in self.steps],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> WorkflowDefinition:
        return cls(
            name=data["name"],
            description=data.get("description", ""),
            steps=[StepDefinition.from_dict(s) for s in data.get("steps", [])],
        )


@dataclass
class OrchestratorState:
    """Serialisable snapshot of orchestrator execution state.

    Persisted via save_checkpoint() / load_checkpoint() for session
    resilience — allows resuming a disrupted workflow from the last
    completed step rather than restarting from scratch.
    """

    session_id: str
    workflow_type: str
    status: str = "initialized"  # initialized | running | paused | completed | error | cancelled
    step_index: int = 0
    completed_steps: list[str] = field(default_factory=list)
    findings: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    assets: list[dict[str, Any]] = field(default_factory=list)
    context: dict[str, Any] = field(default_factory=dict)
    started_at: float = 0.0
    updated_at: float = 0.0
    error: str | None = None

    def __post_init__(self) -> None:
        now = time.time()
        if not self.started_at:
            self.started_at = now
        if not self.updated_at:
            self.updated_at = now

    def mark_step_complete(self, agent_type: str, findings: list[dict[str, Any]] | None = None) -> None:
        """Record a completed step and merge its findings."""
        if agent_type not in self.completed_steps:
            self.completed_steps.append(agent_type)
        if findings:
            self.findings.setdefault(agent_type, []).extend(findings)
        self.updated_at = time.time()

    def to_dict(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "workflow_type": self.workflow_type,
            "status": self.status,
            "step_index": self.step_index,
            "completed_steps": self.completed_steps,
            "findings": self.findings,
            "assets": self.assets,
            "context": self.context,
            "started_at": self.started_at,
            "updated_at": self.updated_at,
            "error": self.error,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), default=str)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> OrchestratorState:
        return cls(
            session_id=data["session_id"],
            workflow_type=data.get("workflow_type", ""),
            status=data.get("status", "initialized"),
            step_index=data.get("step_index", 0),
            completed_steps=data.get("completed_steps", []),
            findings=data.get("findings", {}),
            assets=data.get("assets", []),
            context=data.get("context", {}),
            started_at=data.get("started_at", 0.0),
            updated_at=data.get("updated_at", 0.0),
            error=data.get("error"),
        )

    @classmethod
    def from_json(cls, raw: str) -> OrchestratorState:
        return cls.from_dict(json.loads(raw))


# ── Built-in workflow definitions ──────────────────────────────────

def build_workflow_definitions() -> dict[str, WorkflowDefinition]:
    """Construct the standard set of predefined pentest workflows.

    Returns a dict keyed by workflow type (e.g. ``"full-audit"``).
    """
    return {
        "full-audit": WorkflowDefinition(
            name="Full Audit",
            description=(
                "Comprehensive penetration test. Begins with reconnaissance, "
                "then parallel HTTP probing and crawling, vulnerability scanning, "
                "browser-based analysis, API testing, code review, proxy interception, "
                "and finally a structured report."
            ),
            steps=[
                StepDefinition(AgentType.RECON, description="DNS, whois, port scan, technology fingerprinting"),
                StepDefinition(AgentType.HTTPX, depends_on=[AgentType.RECON], parallel_group=1,
                               description="HTTP probing - alive hosts, tech stack, response analysis"),
                StepDefinition(AgentType.KATANA, depends_on=[AgentType.RECON], parallel_group=1,
                               description="Endpoint crawling and parameter discovery"),
                StepDefinition(AgentType.NUCLEI, depends_on=[AgentType.HTTPX, AgentType.KATANA], parallel_group=2,
                               description="Template-based vulnerability scanning"),
                StepDefinition(AgentType.BROWSER, depends_on=[AgentType.RECON], parallel_group=2,
                               description="Browser-based DOM analysis and client-side inspection"),
                StepDefinition(AgentType.API, depends_on=[AgentType.HTTPX, AgentType.KATANA], parallel_group=2,
                               description="API endpoint security testing"),
                StepDefinition(AgentType.CODE, depends_on=[AgentType.KATANA, AgentType.BROWSER],
                               description="Source code review for vulnerabilities"),
                StepDefinition(AgentType.PROXY, depends_on=[AgentType.API, AgentType.BROWSER],
                               description="HTTP proxy interception and traffic analysis"),
                StepDefinition(AgentType.REPORTER, depends_on=[AgentType.NUCLEI, AgentType.CODE, AgentType.PROXY],
                               description="Consolidated report generation"),

            ],
        ),
        "web-quick": WorkflowDefinition(
            name="Web Quick Scan",
            description=(
                "Fast web application assessment. Skips deep crawling and code review "
                "for a rapid shallow assessment of the most common web exposures."
            ),
            steps=[
                StepDefinition(AgentType.RECON, description="Quick reconnaissance"),
                StepDefinition(AgentType.HTTPX, depends_on=[AgentType.RECON], parallel_group=1,
                               description="HTTP probing"),
                StepDefinition(AgentType.BROWSER, depends_on=[AgentType.RECON], parallel_group=1,
                               description="Browser analysis"),
                StepDefinition(AgentType.API, depends_on=[AgentType.HTTPX],
                               description="API security check"),
                StepDefinition(AgentType.REPORTER, depends_on=[AgentType.BROWSER, AgentType.API],
                               description="Quick report"),
            ],
        ),
        "api-audit": WorkflowDefinition(
            name="API Security Audit",
            description=(
                "Focused API penetration test. Tests authentication, authorisation, "
                "injection, and rate-limiting issues without full web crawl."
            ),
            steps=[
                StepDefinition(AgentType.API, description="API endpoint discovery and testing"),
                StepDefinition(AgentType.CODE, depends_on=[AgentType.API],
                               description="Code review of API endpoints"),
                StepDefinition(AgentType.PROXY, depends_on=[AgentType.API],
                               description="Proxy analysis of API traffic"),
                StepDefinition(AgentType.REPORTER, depends_on=[AgentType.CODE, AgentType.PROXY],
                               description="API audit report"),
            ],
        ),
        "deep-dive": WorkflowDefinition(
            name="Deep Dive",
            description=(
                "Maximum-coverage assessment. Every available agent runs, including "
                "controlled exploitation to confirm critical findings. Designed for "
                "high-value targets where thoroughness outweighs speed."
            ),
            steps=[
                StepDefinition(AgentType.RECON, description="Deep reconnaissance"),
                StepDefinition(AgentType.HTTPX, depends_on=[AgentType.RECON], parallel_group=1,
                               description="HTTP probing"),
                StepDefinition(AgentType.KATANA, depends_on=[AgentType.RECON], parallel_group=1,
                               description="Deep crawling"),
                StepDefinition(AgentType.NUCLEI, depends_on=[AgentType.HTTPX, AgentType.KATANA], parallel_group=2,
                               description="Vulnerability scanning"),
                StepDefinition(AgentType.BROWSER, depends_on=[AgentType.RECON], parallel_group=2,
                               description="Browser inspection"),
                StepDefinition(AgentType.API, depends_on=[AgentType.HTTPX, AgentType.KATANA], parallel_group=2,
                               description="API testing"),
                StepDefinition(AgentType.CODE, depends_on=[AgentType.KATANA, AgentType.BROWSER],
                               description="Code review"),
                StepDefinition(AgentType.PROXY, depends_on=[AgentType.API, AgentType.BROWSER],
                               description="Proxy interception"),
                StepDefinition(AgentType.EXPLOIT,
                               depends_on=[AgentType.NUCLEI, AgentType.CODE, AgentType.API],
                               description="Controlled exploitation to confirm findings"),
                StepDefinition(AgentType.REPORTER,
                               depends_on=[AgentType.EXPLOIT, AgentType.PROXY, AgentType.NUCLEI],
                               description="Final report"),
            ],
        ),
    }


# ── Pre-built singleton ───────────────────────────────────────────

BUILTIN_WORKFLOWS = build_workflow_definitions()
