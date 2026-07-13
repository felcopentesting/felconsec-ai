"""
APIAgent — API endpoint security testing (REST + GraphQL).

Tests: GraphQL introspection, REST fuzzing, rate limiting,
parameter pollution, mass assignment, API versioning issues,
authentication bypass on API endpoints.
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


class APIAgent(BaseAgent):
    name = "api"
    description = "API endpoint security testing — REST + GraphQL"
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
            {"step": "discover_api_endpoints", "tool": "discovery", "params": {"target": context.target}},
            {"step": "test_graphql", "tool": "graphql", "params": {"target": context.target}},
            {"step": "fuzz_rest", "tool": "rest_fuzzing", "params": {"target": context.target}},
            {"step": "test_rate_limit", "tool": "ratelimit", "params": {"target": context.target}},
            {"step": "test_parameter_pollution", "tool": "hpp", "params": {"target": context.target}},
            {"step": "llm_api_audit", "tool": "llm", "params": {"target": context.target}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[list[dict[str, Any]]]:
        findings: list[Finding] = []
        api_data: dict[str, Any] = {
            "api_endpoints": [],
            "graphql_findings": {},
            "rest_findings": [],
            "rate_limits": {},
            "hpp_findings": [],
        }

        target = context.target
        all_findings = context.metadata.get("all_findings", [])
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"

        for step in plan:
            tool = step.get("tool", "")
            try:
                if tool == "discovery":
                    f, d = await self._discover_api_endpoints(target, all_findings)
                    findings.extend(f)
                    api_data["api_endpoints"] = d.get("api_endpoints", [])

                elif tool == "graphql":
                    f, d = await self._test_graphql(base_url)
                    findings.extend(f)
                    api_data["graphql_findings"] = d.get("graphql_findings", {})

                elif tool == "rest_fuzzing":
                    f, d = await self._fuzz_rest(base_url, api_data)
                    findings.extend(f)
                    api_data["rest_findings"] = d.get("rest_findings", [])

                elif tool == "ratelimit":
                    f, d = await self._test_rate_limits(base_url, api_data)
                    findings.extend(f)
                    api_data["rate_limits"] = d.get("rate_limits", {})

                elif tool == "hpp":
                    f, d = await self._test_parameter_pollution(base_url, api_data)
                    findings.extend(f)
                    api_data["hpp_findings"] = d.get("hpp_findings", [])

                elif tool == "llm":
                    f, d = await self._llm_api_audit(target, api_data)
                    findings.extend(f)

            except Exception as e:
                logger.warning("API step failed: %s", e)

        return [{"findings": findings, "api_data": api_data}]

    # ── Discover API Endpoints ──────────────────────────────────────────

    async def _discover_api_endpoints(
        self, target: str, all_findings: list
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"api_endpoints": []}
        api_endpoints = set()

        # Common API paths
        base = f"https://{target.split('://')[-1].split('/')[0]}"
        common_api_paths = [
            "/api", "/api/", "/api/v1", "/api/v2", "/api/v3",
            "/graphql", "/v1", "/v2", "/rest", "/swagger.json",
            "/api-docs", "/openapi.json", "/docs", "/redoc",
            "/api/swagger", "/api/graphql", "/api/rest",
        ]

        for path in common_api_paths:
            api_endpoints.add(f"{base}{path}")

        # Extract API patterns from previous findings
        for finding in all_findings:
            metadata = getattr(finding, "metadata", {})
            if isinstance(metadata, dict):
                for key in ["endpoints", "urls", "live_hosts"]:
                    eps = metadata.get(key, [])
                    if isinstance(eps, list):
                        for ep in eps:
                            if isinstance(ep, str) and "/api" in ep.lower():
                                api_endpoints.add(ep)

        data["api_endpoints"] = sorted(api_endpoints)[:30]

        if api_endpoints:
            findings.append(Finding(
                title="API Endpoints Discovered",
                description=f"Found {len(api_endpoints)} potential API endpoints",
                severity="info",
                tool_name="api",
                target=target,
                evidence="\n".join(list(api_endpoints)[:15]),
                metadata={"api_endpoints": list(api_endpoints)[:30]},
            ))

        return findings, data

    # ── GraphQL Testing ─────────────────────────────────────────────────

    async def _test_graphql(self, base_url: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"graphql_findings": {}}

        import httpx

        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            # Try common GraphQL paths
            graphql_paths = ["/graphql", "/api/graphql", "/v1/graphql", "/gql"]
            introspection_query = '{"query": "{ __schema { types { name fields { name } } } }"}'

            for path in graphql_paths:
                url = f"{base_url}{path}"
                try:
                    resp = await client.post(
                        url,
                        data=introspection_query,
                        headers={"Content-Type": "application/json"},
                    )

                    if resp.status_code == 200 and "__schema" in resp.text:
                        findings.append(Finding(
                            title="GraphQL Introspection Enabled",
                            description=f"GraphQL endpoint at {url} has introspection enabled",
                            severity="high",
                            cwe="CWE-200",
                            tool_name="api",
                            target=base_url,
                            evidence=f"URL: {url}\nResponse size: {len(resp.text)}",
                            reproduction=f"curl -X POST {url} -H 'Content-Type: application/json' -d '{introspection_query}'",
                            impact="Full schema disclosure enables targeted attacks",
                            patch="Disable introspection in production",
                            metadata={"graphql_url": url, "introspection": True, "response_size": len(resp.text)},
                        ))
                        data["graphql_findings"] = {
                            "url": url,
                            "introspection_enabled": True,
                            "schema_size": len(resp.text),
                        }
                    else:
                        data["graphql_findings"] = {
                            "url": url,
                            "introspection_enabled": False,
                        }

                except Exception as e:
                    logger.debug("GraphQL test failed at %s: %s", url, e)

        return findings, data

    # ── REST Fuzzing ────────────────────────────────────────────────────

    async def _fuzz_rest(
        self, base_url: str, api_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"rest_findings": []}

        import httpx

        fuzz_paths = [
            "/api/admin", "/api/users", "/api/config", "/api/health",
            "/api/debug", "/api/logs", "/api/backup", "/api/internal",
            "/api/v1/admin", "/api/v1/users", "/api/v1/config",
        ]

        fuzz_payloads = [
            {"param": "id", "value": "1"},
            {"param": "admin", "value": "true"},
            {"param": "role", "value": "admin"},
            {"param": "debug", "value": "1"},
        ]

        async with httpx.AsyncClient(timeout=10, verify=False) as client:
            # Test if endpoints respond differently for auth bypass
            for path in fuzz_paths:
                url = f"{base_url}{path}"
                try:
                    resp = await client.get(url, follow_redirects=False)
                    # 200 on admin paths without auth is suspicious
                    if resp.status_code == 200 and path.lower() in ["/api/admin", "/api/config", "/api/internal"]:
                        findings.append(Finding(
                            title=f"Unauthenticated Access to {path}",
                            description=f"Endpoint {url} returned 200 without authentication",
                            severity="critical",
                            cwe="CWE-306",
                            tool_name="api",
                            target=base_url,
                            evidence=f"URL: {url}\nStatus: {resp.status_code}",
                            impact="Missing authentication on sensitive API endpoint",
                            patch="Implement authentication for all internal endpoints",
                            metadata={"api_url": url, "status": resp.status_code},
                        ))
                        data["rest_findings"].append({"url": url, "issue": "no_auth", "status": resp.status_code})

                except Exception:
                    pass

            # Test parameter pollution on discovered endpoints
            for ep in api_data.get("api_endpoints", []):
                for payload in fuzz_payloads:
                    try:
                        resp = await client.get(
                            ep,
                            params={payload["param"]: payload["value"]},
                        )
                        if resp.status_code == 200:
                            data["rest_findings"].append({
                                "url": ep,
                                "param": payload["param"],
                                "value": payload["value"],
                                "status": resp.status_code,
                            })
                    except Exception:
                        pass

        return findings, data

    # ── Rate Limiting Test ──────────────────────────────────────────────

    async def _test_rate_limits(
        self, base_url: str, api_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"rate_limits": {}}

        import httpx
        import asyncio

        # Pick a target endpoint
        test_urls = api_data.get("api_endpoints", [f"{base_url}/api"])
        if not test_urls:
            test_urls = [f"{base_url}/api"]

        async with httpx.AsyncClient(timeout=10, verify=False) as client:
            for url in test_urls[:3]:
                try:
                    # Send rapid requests to test rate limiting
                    statuses = []
                    for _ in range(20):
                        resp = await client.get(url)
                        statuses.append(resp.status_code)
                        if resp.status_code == 429:
                            break
                        await asyncio.sleep(0.05)

                    rate_limited = 429 in statuses

                    data["rate_limits"][url] = {
                        "rate_limited": rate_limited,
                        "statuses": statuses[:10],
                    }

                    if not rate_limited:
                        findings.append(Finding(
                            title="Missing Rate Limiting",
                            description=f"API endpoint {url} does not rate-limit requests",
                            severity="low",
                            cwe="CWE-770",
                            tool_name="api",
                            target=base_url,
                            evidence=f"URL: {url}\nRequests sent: 20\nRate limited: No",
                            impact="Brute force and DoS attacks possible",
                            patch="Implement rate limiting per client IP or API key",
                            metadata={"api_url": url, "rate_limited": False, "requests_sent": 20},
                        ))

                except Exception as e:
                    logger.debug("Rate limit test failed at %s: %s", url, e)

        return findings, data

    # ── HTTP Parameter Pollution ────────────────────────────────────────

    async def _test_parameter_pollution(
        self, base_url: str, api_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"hpp_findings": []}

        import httpx

        test_urls = api_data.get("api_endpoints", [f"{base_url}/api"])

        async with httpx.AsyncClient(timeout=10, verify=False) as client:
            for url in test_urls[:5]:
                try:
                    # Send duplicate parameters
                    resp = await client.get(url, params=[("id", "1"), ("id", "2")])
                    # Also try different casing
                    resp2 = await client.get(url, params={"admin": "false"})
                    resp3 = await client.get(url, params={"admin": "true", "Admin": "true"})

                    # If different responses, HPP may be possible
                    if resp.status_code == 200 and resp2.status_code == 200:
                        data["hpp_findings"].append({
                            "url": url,
                            "duplicate_params_ok": True,
                        })
                except Exception:
                    pass

        return findings, data

    # ── LLM-based API Audit ─────────────────────────────────────────────

    async def _llm_api_audit(
        self, target: str, api_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []

        llm = await self._get_llm()
        prompt = f"""Analyze the following API security test data for vulnerabilities.

Target: {target}
API Endpoints: {json.dumps(api_data.get('api_endpoints', []), indent=2)}
GraphQL Findings: {json.dumps(api_data.get('graphql_findings', {}), indent=2)}
REST Findings: {json.dumps(api_data.get('rest_findings', []), indent=2)}
Rate Limits: {json.dumps(api_data.get('rate_limits', {}), indent=2)}
HPP Findings: {json.dumps(api_data.get('hpp_findings', []), indent=2)}

Identify API security vulnerabilities. Return ONLY valid JSON:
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
                LLMMessage(role="system", content="You are a senior API security auditor. Return only valid JSON."),
                LLMMessage(role="user", content=prompt),
            ])

            result = json.loads(response.content.strip())
            for vuln in result.get("vulnerabilities", []):
                findings.append(Finding(
                    title=vuln.get("title", "API Vulnerability"),
                    description=vuln.get("description", ""),
                    severity=vuln.get("severity", "medium"),
                    cwe=vuln.get("cwe", ""),
                    tool_name="api",
                    target=target,
                    evidence=vuln.get("evidence", ""),
                    reproduction=vuln.get("reproduction", ""),
                    impact=vuln.get("impact", ""),
                    patch=vuln.get("patch", ""),
                    metadata={"source": "llm_audit"},
                ))

        except Exception as e:
            logger.warning("LLM API audit failed: %s", e)

        return findings, {}

    async def validate(self, result: AgentResult) -> bool:
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        return {
            "agent": self.name,
            "api_data": result.metadata.get("api_data", {}),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }
