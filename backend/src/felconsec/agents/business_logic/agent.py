"""
BusinessLogicAgent — detects business logic flaws and workflow abuse.

Tests: workflow bypass, race conditions, integer overflow,
price manipulation, mass assignment, coupon/bonus abuse,
state machine violations.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from felconsec.agents.base.base_agent import BaseAgent
from felconsec.core.interfaces.agent import AgentContext, AgentResult
from felconsec.core.interfaces.llm import LLMMessage
from felconsec.core.interfaces.tool import Finding
from felconsec.llm.interfaces import create_provider

logger = logging.getLogger(__name__)


class BusinessLogicAgent(BaseAgent):
    name = "business_logic"
    description = "Business logic flaw detection — workflow bypass, race conditions, price manipulation"
    version = "1.0.0"

    def __init__(self) -> None:
        super().__init__()
        self._llm = None

    async def _get_llm(self):
        if self._llm is None:
            self._llm = create_provider("hermes")
        return self._llm

    async def plan(self, context: AgentContext) -> list[dict[str, Any]]:
        return [
            {"step": "analyze_workflows", "tool": "workflow_analysis", "params": {"target": context.target}},
            {"step": "test_integer_overflow", "tool": "integer_overflow", "params": {"target": context.target}},
            {"step": "test_race_conditions", "tool": "race_condition", "params": {"target": context.target}},
            {"step": "test_mass_assignment", "tool": "mass_assignment", "params": {"target": context.target}},
            {"step": "llm_logic_audit", "tool": "llm", "params": {"target": context.target}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        findings: list[Finding] = []
        logic_data: dict[str, Any] = {
            "workflows": [],
            "integer_vectors": [],
            "race_vectors": [],
            "mass_assignment_vectors": [],
        }

        target = context.target
        all_findings = context.metadata.get("all_findings", [])
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"

        for step in plan:
            tool = step.get("tool", "")
            try:
                if tool == "workflow_analysis":
                    f, d = await self._analyze_workflows(target, all_findings)
                    findings.extend(f)
                    logic_data["workflows"] = d.get("workflows", [])

                elif tool == "integer_overflow":
                    f, d = await self._test_integer_overflow(base_url, all_findings)
                    findings.extend(f)
                    logic_data["integer_vectors"] = d.get("integer_vectors", [])

                elif tool == "race_condition":
                    f, d = await self._test_race_conditions(base_url, all_findings)
                    findings.extend(f)
                    logic_data["race_vectors"] = d.get("race_vectors", [])

                elif tool == "mass_assignment":
                    f, d = await self._test_mass_assignment(base_url, all_findings)
                    findings.extend(f)
                    logic_data["mass_assignment_vectors"] = d.get("mass_assignment_vectors", [])

                elif tool == "llm":
                    f, d = await self._llm_logic_audit(target, logic_data)
                    findings.extend(f)

            except Exception as e:
                logger.warning("Business logic step failed: %s", e)

        return [{"findings": findings, "logic_data": logic_data}]

    # ── Workflow Analysis ───────────────────────────────────────────────

    async def _analyze_workflows(
        self, target: str, all_findings: list
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"workflows": []}

        # Identify potential multi-step workflows from endpoints
        workflow_patterns = [
            ("checkout", ["/cart", "/checkout", "/payment", "/confirm", "/order"]),
            ("registration", ["/register", "/verify", "/complete"]),
            ("password_reset", ["/forgot", "/reset", "/confirm-reset"]),
            ("payment", ["/payment", "/charge", "/receipt"]),
        ]

        detected_workflows = []
        base = f"https://{target.split('://')[-1].split('/')[0]}"

        import httpx
        async with httpx.AsyncClient(timeout=10, verify=False) as client:
            for wf_name, steps in workflow_patterns:
                available = []
                for step_path in steps:
                    try:
                        resp = await client.get(f"{base}{step_path}")
                        if resp.status_code != 404:
                            available.append(step_path)
                    except Exception:
                        pass

                if len(available) >= 2:
                    detected_workflows.append({"name": wf_name, "steps": available})
                    findings.append(Finding(
                        title=f"Business Workflow Detected: {wf_name}",
                        description=f"Multi-step workflow identified with {len(available)} steps",
                        severity="info",
                        tool_name="business_logic",
                        target=target,
                        evidence=f"Workflow: {wf_name}\nSteps: {', '.join(available)}",
                        metadata={"workflow": wf_name, "steps": available},
                    ))

        data["workflows"] = detected_workflows
        return findings, data

    # ── Integer Overflow Testing ────────────────────────────────────────

    async def _test_integer_overflow(
        self, base_url: str, all_findings: list
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"integer_vectors": []}

        import httpx

        # Common integer overflow test payloads for numeric parameters
        overflow_payloads = [
            ("quantity", "-1"),
            ("quantity", "99999999999999999999"),
            ("price", "0"),
            ("price", "-100"),
            ("amount", "-1"),
            ("amount", "99999999999999999999"),
            ("count", "2147483648"),
            ("count", "-2147483649"),
        ]

        # Find endpoints with numeric parameters from previous findings
        test_endpoints = []
        for finding in all_findings:
            metadata = getattr(finding, "metadata", {})
            if isinstance(metadata, dict):
                for ep in metadata.get("endpoints", []):
                    if isinstance(ep, str):
                        test_endpoints.append(ep)
                for ep in metadata.get("api_endpoints", []):
                    if isinstance(ep, str):
                        test_endpoints.append(ep)

        test_endpoints = list(set(test_endpoints))[:5]
        if not test_endpoints:
            test_endpoints = [f"{base_url}/api/cart", f"{base_url}/api/order"]

        async with httpx.AsyncClient(timeout=10, verify=False) as client:
            for url in test_endpoints:
                for param, value in overflow_payloads:
                    try:
                        resp = await client.get(url, params={param: value})
                        if resp.status_code == 200:
                            data["integer_vectors"].append({
                                "url": url,
                                "param": param,
                                "value": value,
                                "status": resp.status_code,
                            })
                    except Exception:
                        pass

        # Report findings
        interesting = [
            v for v in data["integer_vectors"]
            if v["value"] in ["-1", "99999999999999999999", "0"]
        ]
        if interesting:
            findings.append(Finding(
                title="Potential Integer/Business Logic Flaw",
                description=f"Found {len(interesting)} endpoints accepting boundary-breaking values",
                severity="medium",
                cwe="CWE-190",
                tool_name="business_logic",
                target=base_url,
                evidence="\n".join([f"{v['url']}?{v['param']}={v['value']} -> {v['status']}"
                                   for v in interesting[:5]]),
                impact="Could lead to pricing errors, stock manipulation, or bypasses",
                patch="Validate all numeric inputs for expected ranges",
                metadata={"integer_vectors": interesting},
            ))

        return findings, data

    # ── Race Condition Testing ──────────────────────────────────────────

    async def _test_race_conditions(
        self, base_url: str, all_findings: list
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"race_vectors": []}

        import httpx
        import asyncio

        # Identify endpoints that modify state (potential race targets)
        stateful_endpoints = []
        for finding in all_findings:
            metadata = getattr(finding, "metadata", {})
            if isinstance(metadata, dict):
                for ep_type in ["forms", "endpoints"]:
                    eps = metadata.get(ep_type, [])
                    if isinstance(eps, list):
                        stateful_endpoints.extend(eps)

        stateful_endpoints = list(set(stateful_endpoints))[:3]
        if not stateful_endpoints:
            stateful_endpoints = [f"{base_url}/api/cart/add", f"{base_url}/api/order"]

        async with httpx.AsyncClient(timeout=10, verify=False) as client:
            for url in stateful_endpoints:
                try:
                    # Send concurrent POST requests to race condition
                    tasks = []
                    for i in range(5):
                        tasks.append(
                            client.post(url, json={"quantity": 1})
                        )

                    responses = await asyncio.gather(*tasks, return_exceptions=True)
                    statuses = [r.status_code if hasattr(r, 'status_code') else 500 for r in responses]

                    all_success = all(s == 200 for s in statuses)
                    if all_success and len(statuses) > 3:
                        data["race_vectors"].append({
                            "url": url,
                            "concurrent_requests": 5,
                            "all_succeeded": True,
                            "statuses": statuses,
                        })

                except Exception as e:
                    logger.debug("Race condition test failed at %s: %s", url, e)

        if data["race_vectors"]:
            findings.append(Finding(
                title="Potential Race Condition Vector",
                description=f"Found {len(data['race_vectors'])} endpoints accepting concurrent requests",
                severity="high",
                cwe="CWE-362",
                tool_name="business_logic",
                target=base_url,
                evidence=f"Endpoints tested: {len(stateful_endpoints)}\nAll concurrent requests succeeded",
                impact="Could enable quantity manipulation, double-spend, or inventory bypass",
                patch="Use database-level locking or atomic operations for state changes",
                metadata={"race_vectors": data["race_vectors"]},
            ))

        return findings, data

    # ── Mass Assignment Testing ─────────────────────────────────────────

    async def _test_mass_assignment(
        self, base_url: str, all_findings: list
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"mass_assignment_vectors": []}

        import httpx

        test_endpoints = []
        for finding in all_findings:
            metadata = getattr(finding, "metadata", {})
            if isinstance(metadata, dict):
                eps = metadata.get("api_endpoints", [])
                if isinstance(eps, list):
                    test_endpoints.extend(eps)

        test_endpoints = list(set(test_endpoints))[:3]
        if not test_endpoints:
            test_endpoints = [f"{base_url}/api/user", f"{base_url}/api/profile"]

        sensitive_fields = [
            "role", "is_admin", "admin", "permissions",
            "is_superuser", "account_type", "access_level",
            "email_verified", "balance", "credit",
        ]

        async with httpx.AsyncClient(timeout=10, verify=False) as client:
            for url in test_endpoints:
                test_data = {field: "true" if field in ["is_admin", "admin", "is_superuser", "email_verified"]
                            else "admin" for field in sensitive_fields}

                try:
                    resp = await client.post(url, json=test_data)
                    if resp.status_code in (200, 201, 204):
                        findings.append(Finding(
                            title="Potential Mass Assignment Vulnerability",
                            description=f"Endpoint {url} accepted sensitive fields in request body",
                            severity="high",
                            cwe="CWE-915",
                            tool_name="business_logic",
                            target=base_url,
                            evidence=f"URL: {url}\nFields sent: {', '.join(sensitive_fields)}\nStatus: {resp.status_code}",
                            impact="Privilege escalation via modifying protected fields",
                            patch="Use DTOs/whitelist approach — never bind user input directly to models",
                            metadata={
                                "mass_assignment_url": url,
                                "accepted_fields": sensitive_fields,
                                "status": resp.status_code,
                            },
                        ))
                        data["mass_assignment_vectors"].append({
                            "url": url,
                            "accepted": True,
                            "fields_checked": sensitive_fields,
                        })
                except Exception:
                    pass

        return findings, data

    # ── LLM-based Business Logic Audit ─────────────────────────────────

    async def _llm_logic_audit(
        self, target: str, logic_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []

        llm = await self._get_llm()
        prompt = f"""Analyze the following business logic test data for vulnerabilities.

Target: {target}
Detected Workflows: {json.dumps(logic_data.get('workflows', []), indent=2)}
Integer Vectors: {json.dumps(logic_data.get('integer_vectors', []), indent=2)}
Race Vectors: {json.dumps(logic_data.get('race_vectors', []), indent=2)}
Mass Assignment Vectors: {json.dumps(logic_data.get('mass_assignment_vectors', []), indent=2)}

Identify business logic vulnerabilities. Return ONLY valid JSON:
{{
  "vulnerabilities": [
    {{
      "title": "vulnerability name",
      "description": "detailed description",
      "severity": "critical|high|medium|low|info",
      "cwe": "CWE-ID",
      "evidence": "what was observed",
      "reproduction": "how to reproduce",
      "impact": "business impact",
      "patch": "recommended fix"
    }}
  ],
  "overall_assessment": "summary paragraph"
}}
"""

        try:
            response = await llm.chat([
                LLMMessage(role="system", content="You are a senior business logic security auditor. Return only valid JSON."),
                LLMMessage(role="user", content=prompt),
            ])

            result = json.loads(response.content.strip())
            for vuln in result.get("vulnerabilities", []):
                findings.append(Finding(
                    title=vuln.get("title", "Business Logic Vulnerability"),
                    description=vuln.get("description", ""),
                    severity=vuln.get("severity", "medium"),
                    cwe=vuln.get("cwe", ""),
                    tool_name="business_logic",
                    target=target,
                    evidence=vuln.get("evidence", ""),
                    reproduction=vuln.get("reproduction", ""),
                    impact=vuln.get("impact", ""),
                    patch=vuln.get("patch", ""),
                    metadata={"source": "llm_audit"},
                ))

        except Exception as e:
            logger.warning("LLM business logic audit failed: %s", e)

        return findings, {}

    async def validate(self, result: AgentResult) -> bool:
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        return {
            "agent": self.name,
            "logic_data": result.metadata.get("logic_data", {}),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }
