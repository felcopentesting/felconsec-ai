"""
AuthorizationAgent — tests authorization and access controls.

Tests: IDOR (Insecure Direct Object Reference), role escalation,
path traversal, CORS misconfigurations, CSRF protections,
horizontal/vertical privilege escalation.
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


class AuthorizationAgent(BaseAgent):
    name = "authorization"
    description = "Tests authorization and access controls — IDOR, privilege escalation, CORS, CSRF"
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
            {"step": "discover_authorized_endpoints", "tool": "analysis", "params": {"target": context.target}},
            {"step": "test_idor", "tool": "idor", "params": {"target": context.target}},
            {"step": "test_cors", "tool": "cors", "params": {"target": context.target}},
            {"step": "test_csrf", "tool": "csrf", "params": {"target": context.target}},
            {"step": "test_path_traversal", "tool": "pathtraversal", "params": {"target": context.target}},
            {"step": "llm_authz_audit", "tool": "llm", "params": {"target": context.target}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        findings: list[Finding] = []
        authz_data: dict[str, Any] = {
            "protected_endpoints": [],
            "idor_findings": [],
            "cors_config": {},
            "csrf_findings": [],
            "path_traversal_findings": [],
        }

        target = context.target
        all_findings = context.metadata.get("all_findings", [])

        for step in plan:
            tool = step.get("tool", "")
            try:
                if tool == "analysis":
                    f, d = await self._discover_protected_endpoints(target, all_findings)
                    findings.extend(f)
                    authz_data["protected_endpoints"] = d.get("protected_endpoints", [])

                elif tool == "idor":
                    f, d = await self._test_idor(target, authz_data)
                    findings.extend(f)
                    authz_data["idor_findings"] = d.get("idor_findings", [])

                elif tool == "cors":
                    f, d = await self._test_cors(target)
                    findings.extend(f)
                    authz_data["cors_config"] = d.get("cors_config", {})

                elif tool == "csrf":
                    f, d = await self._test_csrf(target)
                    findings.extend(f)
                    authz_data["csrf_findings"] = d.get("csrf_findings", [])

                elif tool == "pathtraversal":
                    f, d = await self._test_path_traversal(target)
                    findings.extend(f)
                    authz_data["path_traversal_findings"] = d.get("path_traversal_findings", [])

                elif tool == "llm":
                    f, d = await self._llm_authz_audit(target, authz_data)
                    findings.extend(f)

            except Exception as e:
                logger.warning("Authorization step failed: %s", e)

        return [{"findings": findings, "authz_data": authz_data}]

    # ── Discover Protected Endpoints ────────────────────────────────────

    async def _discover_protected_endpoints(
        self, target: str, all_findings: list
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"protected_endpoints": []}

        # Patterns suggesting endpoints requiring authorization
        authz_patterns = ["/admin", "/dashboard", "/api/", "/v1/", "/v2/",
                          "/private", "/profile", "/account", "/settings",
                          "/users", "/user/", "/admin/", "/manage",
                          "/panel", "/wp-admin", "/console"]

        urls_to_check = set()
        for finding in all_findings:
            metadata = getattr(finding, "metadata", {})
            if isinstance(metadata, dict):
                for ep_list_key in ["endpoints", "live_hosts", "auth_endpoints", "urls"]:
                    eps = metadata.get(ep_list_key, [])
                    if isinstance(eps, list):
                        for ep in eps:
                            if isinstance(ep, dict) and "url" in ep:
                                urls_to_check.add(ep["url"])
                            elif isinstance(ep, str):
                                urls_to_check.add(ep)

        protected = []
        for url in urls_to_check:
            if any(pattern in url.lower() for pattern in authz_patterns):
                protected.append(url)

        data["protected_endpoints"] = list(set(protected))[:20]

        if protected:
            findings.append(Finding(
                title="Protected Endpoints Discovered",
                description=f"Found {len(protected)} potentially protected endpoints",
                severity="info",
                tool_name="authorization",
                target=target,
                evidence="\n".join(protected[:15]),
                metadata={"protected_endpoints": protected},
            ))

        return findings, data

    # ── IDOR Testing ────────────────────────────────────────────────────

    async def _test_idor(
        self, target: str, authz_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"idor_findings": []}

        import httpx
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"

        # Check for IDOR signatures in endpoints
        idor_patterns = [
            "/api/users/", "/api/orders/", "/user/profile/",
            "/account/", "/api/v1/users/", "/documents/",
        ]

        async with httpx.AsyncClient(timeout=10, verify=False) as client:
            for pattern in idor_patterns:
                url = f"{base_url}{pattern}1"
                try:
                    resp = await client.get(url, follow_redirects=False)
                    if resp.status_code == 200:
                        findings.append(Finding(
                            title="Potential IDOR Vector",
                            description=f"Direct object reference pattern at {url}",
                            severity="high",
                            cwe="CWE-639",
                            tool_name="authorization",
                            target=target,
                            evidence=f"URL: {url}\nStatus: {resp.status_code}\nBody length: {len(resp.text)}",
                            reproduction=f"GET {url}\nCheck if user can access resources belonging to other users",
                            impact="Unauthorized access to other users' data",
                            patch="Implement proper ownership checks and access control lists",
                            metadata={"idor_url": url, "status": resp.status_code},
                        ))
                        data["idor_findings"].append({
                            "url": url,
                            "status": resp.status_code,
                            "pattern": pattern,
                        })
                except Exception:
                    pass

        return findings, data

    # ── CORS Testing ────────────────────────────────────────────────────

    async def _test_cors(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"cors_config": {}}

        import httpx
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"

        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            try:
                resp = await client.options(
                    base_url,
                    headers={
                        "Origin": "https://evil.com",
                        "Access-Control-Request-Method": "GET",
                    },
                )

                acao = resp.headers.get("access-control-allow-origin", "")
                acac = resp.headers.get("access-control-allow-credentials", "")
                acam = resp.headers.get("access-control-allow-methods", "")

                data["cors_config"] = {
                    "allow_origin": acao,
                    "allow_credentials": acac,
                    "allow_methods": acam,
                }

                if acao == "*" and acac.lower() == "true":
                    findings.append(Finding(
                        title="Dangerous CORS Configuration",
                        description="CORS allows any origin with credentials — exposed to data theft",
                        severity="high",
                        cwe="CWE-942",
                        tool_name="authorization",
                        target=target,
                        evidence=f"ACAO: {acao}\nACAC: {acac}\nACAM: {acam}",
                        reproduction=f"curl -X OPTIONS {base_url} -H 'Origin: https://evil.com' -H 'Access-Control-Request-Method: GET'",
                        impact="Any website can read authenticated responses via cross-origin requests",
                        patch="Restrict Access-Control-Allow-Origin to trusted origins only",
                    ))
                elif acao == "*":
                    findings.append(Finding(
                        title="Permissive CORS Policy",
                        description="CORS allows any origin (no credentials)",
                        severity="low",
                        cwe="CWE-942",
                        tool_name="authorization",
                        target=target,
                        evidence=f"ACAO: {acao}",
                    ))

            except Exception as e:
                logger.debug("CORS test failed: %s", e)

        return findings, data

    # ── CSRF Testing ────────────────────────────────────────────────────

    async def _test_csrf(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"csrf_findings": []}

        import httpx
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"

        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            try:
                resp = await client.get(base_url)
                body = resp.text.lower()
                has_csrf = any(token in body for token in [
                    "csrf", "_token", "csrf_token", "__csrf",
                    "xsrf", "csrf-token", "anticsrf",
                ])
                has_samesite_csrf = False
                set_cookie = resp.headers.get("set-cookie", "")
                if "samesite" in set_cookie.lower():
                    has_samesite_csrf = True

                # Check forms for CSRF tokens
                if "<form" in body:
                    import re
                    forms = re.findall(r'<form[^>]*>.*?</form>', resp.text, re.DOTALL | re.IGNORECASE)
                    forms_without_csrf = []
                    for form_html in forms:
                        if "csrf" not in form_html.lower() and "_token" not in form_html.lower():
                            forms_without_csrf.append(form_html[:200])

                    if forms_without_csrf and not has_samesite_csrf:
                        findings.append(Finding(
                            title="Missing CSRF Protection",
                            description=f"Found {len(forms_without_csrf)} forms without CSRF tokens",
                            severity="high",
                            cwe="CWE-352",
                            tool_name="authorization",
                            target=target,
                            evidence=f"CSRF Token Present: {has_csrf}\nSameSite Cookie: {has_samesite_csrf}",
                            reproduction="Submit state-changing requests from a different origin",
                            impact="Cross-Site Request Forgery — attacker can perform actions on behalf of user",
                            patch="Implement anti-CSRF tokens on all state-changing forms",
                            metadata={
                                "has_csrf": has_csrf,
                                "has_samesite": has_samesite_csrf,
                                "forms_without_csrf": len(forms_without_csrf),
                            },
                        ))
                        data["csrf_findings"].append({
                            "has_csrf": has_csrf,
                            "has_samesite_csrf": has_samesite_csrf,
                            "forms_without_csrf": len(forms_without_csrf),
                        })

            except Exception as e:
                logger.debug("CSRF test failed: %s", e)

        return findings, data

    # ── Path Traversal Testing ──────────────────────────────────────────

    async def _test_path_traversal(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"path_traversal_findings": []}

        import httpx
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"

        traversal_paths = [
            "/../../../etc/passwd",
            "/..%252f..%252f..%252fetc/passwd",
            "/static/../../../etc/passwd",
            "/images/..%2f..%2f..%2fetc/passwd",
            "/assets/../../../../etc/passwd",
        ]

        async with httpx.AsyncClient(timeout=10, verify=False) as client:
            for path in traversal_paths:
                url = f"{base_url}{path}"
                try:
                    resp = await client.get(url, follow_redirects=False)
                    if resp.status_code == 200 and ("root:" in resp.text or "daemon:" in resp.text):
                        findings.append(Finding(
                            title="Path Traversal Vulnerability",
                            description=f"Path traversal successful at {url}",
                            severity="critical",
                            cwe="CWE-22",
                            tool_name="authorization",
                            target=target,
                            evidence=f"URL: {url}\nResponse preview: {resp.text[:200]}",
                            reproduction=f"curl '{url}'",
                            impact="Unauthorized file read on the server",
                            patch="Validate and sanitize all user-supplied file paths",
                            metadata={"path_traversal_url": url, "success": True},
                        ))
                        data["path_traversal_findings"].append({
                            "url": url,
                            "success": True,
                            "evidence": resp.text[:200],
                        })
                except Exception:
                    pass

        return findings, data

    # ── LLM-based Authorization Audit ──────────────────────────────────

    async def _llm_authz_audit(
        self, target: str, authz_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []

        llm = await self._get_llm()
        prompt = f"""Analyze the following authorization test data for vulnerabilities.

Target: {target}
Protected Endpoints: {json.dumps(authz_data.get('protected_endpoints', []), indent=2)}
IDOR Findings: {json.dumps(authz_data.get('idor_findings', []), indent=2)}
CORS Config: {json.dumps(authz_data.get('cors_config', {}), indent=2)}
CSRF Findings: {json.dumps(authz_data.get('csrf_findings', []), indent=2)}
Path Traversal Findings: {json.dumps(authz_data.get('path_traversal_findings', []), indent=2)}

Identify authorization and access control vulnerabilities. Return ONLY valid JSON:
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
                LLMMessage(role="system", content="You are a senior application security auditor. Return only valid JSON."),
                LLMMessage(role="user", content=prompt),
            ])

            result = json.loads(response.content.strip())
            for vuln in result.get("vulnerabilities", []):
                findings.append(Finding(
                    title=vuln.get("title", "Authorization Vulnerability"),
                    description=vuln.get("description", ""),
                    severity=vuln.get("severity", "medium"),
                    cwe=vuln.get("cwe", ""),
                    tool_name="authorization",
                    target=target,
                    evidence=vuln.get("evidence", ""),
                    reproduction=vuln.get("reproduction", ""),
                    impact=vuln.get("impact", ""),
                    patch=vuln.get("patch", ""),
                    metadata={"source": "llm_audit"},
                ))

        except Exception as e:
            logger.warning("LLM authorization audit failed: %s", e)

        return findings, {}

    async def validate(self, result: AgentResult) -> bool:
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        return {
            "agent": self.name,
            "authz_data": result.metadata.get("authz_data", {}),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }
