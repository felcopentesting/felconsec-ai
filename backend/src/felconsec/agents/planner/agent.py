"""
PlannerAgent — analyzes target scope and creates a structured execution plan.

Receives the raw target (URL, domain, IP) and:
1. Determines target type (domain, IP, URL, mobile)
2. Runs lightweight initial recon (whois, DNS)
3. Uses LLM to generate a target-specific scan plan
4. Outputs a structured plan dict consumed by the PipelineEngine
"""

from __future__ import annotations

import json
import logging
from typing import Any

from felconsec.agents.base.base_agent import BaseAgent
from felconsec.core.interfaces.agent import AgentContext, AgentResult, AgentStatus
from felconsec.core.interfaces.llm import LLMMessage
from felconsec.core.interfaces.tool import Finding
from felconsec.llm.interfaces import create_provider

logger = logging.getLogger(__name__)


class PlannerAgent(BaseAgent):
    name = "planner"
    description = "Analyzes target scope and creates execution plan"
    version = "1.0.0"

    def __init__(self) -> None:
        super().__init__()
        self._llm = None

    async def _get_llm(self):
        if self._llm is None:
            self._llm = create_provider("hermes")
        return self._llm

    async def plan(self, context: AgentContext) -> list[dict[str, Any]]:
        """Define the planning steps."""
        return [
            {"step": "resolve_target", "tool": "dns", "params": {"target": context.target}},
            {"step": "whois_lookup", "tool": "whois", "params": {"target": context.target}},
            {"step": "classify_target", "tool": "llm", "params": {"target": context.target}},
            {"step": "generate_plan", "tool": "llm", "params": {"target": context.target}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        """Execute the planning steps."""
        findings: list[Finding] = []
        plan_data: dict[str, Any] = {
            "target": context.target,
            "target_type": "unknown",
            "domain": "",
            "ip": "",
            "scope": {},
            "sub_steps": [],
            "recommended_modules": [],
        }

        for step in plan:
            tool = step.get("tool", "")
            params = step.get("params", {})

            if tool == "dns":
                dns_findings, dns_data = await self._run_dns_recon(params["target"])
                findings.extend(dns_findings)
                plan_data["domain"] = dns_data.get("domain", "")
                plan_data["ip"] = dns_data.get("ip", "")
                plan_data["scope"]["dns"] = dns_data

            elif tool == "whois":
                whois_findings, whois_data = await self._run_whois(params["target"])
                findings.extend(whois_findings)
                plan_data["scope"]["whois"] = whois_data

            elif tool == "llm" and step["step"] == "classify_target":
                classify_findings, target_type = await self._classify_target(
                    params["target"], plan_data
                )
                findings.extend(classify_findings)
                plan_data["target_type"] = target_type

            elif tool == "llm" and step["step"] == "generate_plan":
                plan_findings, generated_plan = await self._generate_plan(
                    params["target"], plan_data
                )
                findings.extend(plan_findings)
                plan_data["sub_steps"] = generated_plan.get("sub_steps", [])
                plan_data["recommended_modules"] = generated_plan.get("modules", [])

        return [{"findings": findings, "plan_data": plan_data}]

    # ── Tool Implementations ────────────────────────────────────────────

    async def _run_dns_recon(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        """Resolve DNS and gather basic network info."""
        import socket

        findings: list[Finding] = []
        data: dict[str, Any] = {"domain": target, "ip": "", "records": []}

        # Strip protocol and path for DNS resolution
        clean_target = target.split("://")[-1].split("/")[0].split(":")[0]

        try:
            info = socket.getaddrinfo(clean_target, 80)
            ips = list(set(addr[4][0] for addr in info))
            data["ip"] = ips[0] if ips else ""
            data["ips"] = ips

            if ips:
                findings.append(Finding(
                    title="DNS Resolution",
                    description=f"Resolved {clean_target} to {', '.join(ips)}",
                    severity="info",
                    tool_name="planner",
                    target=target,
                    evidence=f"DNS A record: {', '.join(ips)}",
                ))

                # Reverse DNS
                try:
                    hostname, _, _ = socket.gethostbyaddr(ips[0])
                    data["reverse_dns"] = hostname
                    findings.append(Finding(
                        title="Reverse DNS",
                        description=f"PTR record: {ips[0]} -> {hostname}",
                        severity="info",
                        tool_name="planner",
                        target=target,
                        evidence=f"PTR: {hostname}",
                    ))
                except (socket.herror, socket.gaierror):
                    pass
        except Exception as e:
            logger.warning("DNS resolution failed for %s: %s", clean_target, e)
            findings.append(Finding(
                title="DNS Resolution Failed",
                description=f"Could not resolve {clean_target}: {e}",
                severity="info",
                tool_name="planner",
                target=target,
            ))

        return findings, data

    async def _run_whois(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        """Run whois lookup via subprocess."""
        import subprocess

        findings: list[Finding] = []
        data: dict[str, Any] = {"registrar": "", "org": "", "emails": []}

        clean_target = target.split("://")[-1].split("/")[0].split(":")[0]

        try:
            result = subprocess.run(
                ["whois", clean_target],
                capture_output=True,
                text=True,
                timeout=30,
            )

            if result.returncode == 0:
                # Extract key fields
                for line in result.stdout.split("\n"):
                    line_lower = line.lower()
                    if "registrar:" in line_lower and not data["registrar"]:
                        data["registrar"] = line.split(":")[-1].strip()
                    if "org-name:" in line_lower or "organisation:" in line_lower:
                        data["org"] = line.split(":")[-1].strip()
                    if "e-mail:" in line_lower or "email:" in line_lower:
                        email = line.split(":")[-1].strip()
                        if email and email not in data["emails"]:
                            data["emails"].append(email)

                data["raw"] = result.stdout[:5000]

                if data.get("org"):
                    findings.append(Finding(
                        title="Whois Organization",
                        description=f"Organization: {data['org']}",
                        severity="info",
                        tool_name="planner",
                        target=target,
                        evidence=data["org"],
                    ))
        except FileNotFoundError:
            logger.warning("whois command not found — skipping")
        except subprocess.TimeoutExpired:
            logger.warning("whois timed out for %s", clean_target)
        except Exception as e:
            logger.warning("whois failed: %s", e)

        return findings, data

    async def _classify_target(
        self, target: str, plan_data: dict[str, Any]
    ) -> tuple[list[Finding], str]:
        """Use LLM to classify the target type and scope."""
        findings: list[Finding] = []

        llm = await self._get_llm()
        prompt = f"""Analyze this security assessment target and classify it.

Target: {target}
DNS IPs: {plan_data.get('scope', {}).get('dns', {}).get('ips', [])}
Organization: {plan_data.get('scope', {}).get('whois', {}).get('org', 'unknown')}

Classify the target type. Return ONLY valid JSON in this exact format:
{{
  "target_type": "domain" | "ip" | "url" | "cidr" | "mobile",
  "domain": "the root domain",
  "base_url": "https://example.com",
  "scope_notes": "key observations about scope",
  "is_cloud": true/false,
  "has_subdomains": true/false,
  "recommended_depth": "quick" | "standard" | "deep"
}}
"""

        try:
            response = await llm.chat([
                LLMMessage(role="system", content="You are a security assessment planner. Return only valid JSON."),
                LLMMessage(role="user", content=prompt),
            ])

            result = json.loads(response.content.strip())
            target_type = result.get("target_type", "domain")

            findings.append(Finding(
                title="Target Classification",
                description=f"Classified as {target_type}: {result.get('scope_notes', '')}",
                severity="info",
                tool_name="planner",
                target=target,
                evidence=json.dumps(result, indent=2),
                metadata={"classification": result},
            ))

            return findings, target_type

        except Exception as e:
            logger.warning("LLM classification failed: %s", e)
            return findings, "domain"

    async def _generate_plan(
        self, target: str, plan_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        """Use LLM to generate the detailed execution plan."""
        llm = await self._get_llm()
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"

        prompt = f"""Generate a target-specific security audit plan.

Target: {target}
Base URL: {base_url}
Target Type: {plan_data.get('target_type', 'domain')}
IP: {plan_data.get('ip', 'unknown')}
Org: {plan_data.get('scope', {}).get('whois', {}).get('org', 'unknown')}

Return ONLY valid JSON:
{{
  "sub_steps": [
    {{
      "step": 1,
      "name": "recon",
      "description": "what to do",
      "tools": ["subfinder", "httpx"],
      "priority": "high"
    }}
  ],
  "modules": ["recon", "attack_surface", "fingerprint", "auth", "authorization", "browser", "api", "business_logic"],
  "estimated_duration": "string estimate",
  "notes": ["important consideration"]
}}
"""

        default_plan = {
            "sub_steps": [
                {"step": 1, "name": "recon", "description": "Subdomain and port enumeration",
                 "tools": ["subfinder", "naabu", "httpx"], "priority": "high"},
                {"step": 2, "name": "attack_surface", "description": "Endpoint discovery",
                 "tools": ["katana", "gobuster", "waybackurls"], "priority": "high"},
                {"step": 3, "name": "fingerprint", "description": "Tech stack detection",
                 "tools": ["nuclei", "whatweb"], "priority": "high"},
                {"step": 4, "name": "auth", "description": "Authentication testing",
                 "tools": ["custom"], "priority": "medium"},
                {"step": 5, "name": "authorization", "description": "Access control testing",
                 "tools": ["custom"], "priority": "medium"},
                {"step": 6, "name": "browser", "description": "Client-side testing",
                 "tools": ["playwright"], "priority": "medium"},
                {"step": 7, "name": "api", "description": "API security testing",
                 "tools": ["custom"], "priority": "medium"},
                {"step": 8, "name": "business_logic", "description": "Logic flaw testing",
                 "tools": ["custom"], "priority": "low"},
            ],
            "modules": ["recon", "attack_surface", "fingerprint", "auth", "authorization",
                        "browser", "api", "business_logic"],
            "estimated_duration": "30-60 minutes",
            "notes": ["Standard full-audit workflow"],
        }

        try:
            response = await llm.chat([
                LLMMessage(role="system", content="You are a security assessment planner. Return only valid JSON."),
                LLMMessage(role="user", content=prompt),
            ])

            plan = json.loads(response.content.strip())
            plan.setdefault("sub_steps", default_plan["sub_steps"])
            plan.setdefault("modules", default_plan["modules"])

            findings = [
                Finding(
                    title="Execution Plan Generated",
                    description=f"Plan includes {len(plan['sub_steps'])} steps across {len(plan['modules'])} modules",
                    severity="info",
                    tool_name="planner",
                    target=target,
                    evidence=json.dumps(plan, indent=2),
                    metadata={"plan": plan},
                )
            ]
            return findings, plan

        except Exception as e:
            logger.warning("LLM plan generation failed: %s", e)
            return [], default_plan

    async def validate(self, result: AgentResult) -> bool:
        """Validate that a plan was actually produced."""
        if not result.findings:
            return False
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        """Generate planner-specific report section."""
        return {
            "agent": self.name,
            "plan": result.metadata.get("plan_data", {}),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }
