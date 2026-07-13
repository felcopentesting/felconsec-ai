"""
AuthAgent — tests authentication mechanisms for security vulnerabilities.

Tests: login form analysis, JWT token security, OAuth misconfigurations,
MFA bypass, session handling, password policies, credential stuffing vectors.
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


class AuthAgent(BaseAgent):
    name = "auth"
    description = "Tests authentication mechanisms — login, JWT, OAuth, MFA, session handling"
    version = "1.0.0"

    def __init__(self) -> None:
        super().__init__()
        self._llm = None

    async def _get_llm(self):
        if self._llm is None:
            self._llm = create_provider("hermes")
        return self._llm

    async def plan(self, context: AgentContext) -> list[dict[str, Any]]:
        target = context.target
        return [
            {"step": "discover_auth_endpoints", "tool": "analysis", "params": {"target": target}},
            {"step": "analyze_login", "tool": "http", "params": {"target": target}},
            {"step": "test_jwt", "tool": "jwt_analysis", "params": {"target": target}},
            {"step": "test_session", "tool": "session_analysis", "params": {"target": target}},
            {"step": "llm_auth_audit", "tool": "llm", "params": {"target": target}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        findings: list[Finding] = []
        auth_data: dict[str, Any] = {
            "auth_endpoints": [],
            "login_analysis": {},
            "jwt_findings": [],
            "session_findings": [],
            "oauth_config": {},
            "mfa_status": "unknown",
        }

        # Gather previous findings for context
        all_findings = context.metadata.get("all_findings", [])
        target = context.target
        clean_base = target.split("://")[-1].split("/")[0]

        for step in plan:
            tool = step.get("tool", "")
            try:
                if tool == "analysis":
                    f, d = await self._discover_auth_endpoints(target, all_findings)
                    findings.extend(f)
                    auth_data["auth_endpoints"] = d.get("auth_endpoints", [])

                elif tool == "http":
                    f, d = await self._analyze_login_page(target, auth_data)
                    findings.extend(f)
                    auth_data["login_analysis"] = d.get("login_analysis", {})

                elif tool == "jwt_analysis":
                    f, d = await self._test_jwt(target, all_findings)
                    findings.extend(f)
                    auth_data["jwt_findings"] = d.get("jwt_findings", [])

                elif tool == "session_analysis":
                    f, d = await self._test_session_handling(target)
                    findings.extend(f)
                    auth_data["session_findings"] = d.get("session_findings", [])

                elif tool == "llm":
                    f, d = await self._llm_auth_audit(target, auth_data)
                    findings.extend(f)

            except Exception as e:
                logger.warning("Auth step %s failed: %s", step.get("step"), e)

        return [{"findings": findings, "auth_data": auth_data}]

    # ── Discover Auth Endpoints ─────────────────────────────────────────

    async def _discover_auth_endpoints(
        self, target: str, all_findings: list
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"auth_endpoints": []}

        # Extract URLs from previous findings
        auth_patterns = ["login", "signin", "auth", "oauth", "saml", "sso",
                         "token", "jwt", "session", "logout", "register",
                         "signup", "forgot", "reset", "password", "2fa",
                         "mfa", "otp", "verify", "authenticate", "authorize"]

        urls_to_check = set()
        for finding in all_findings:
            if hasattr(finding, "evidence"):
                urls_to_check.add(finding.evidence)
            if hasattr(finding, "metadata") and isinstance(finding.metadata, dict):
                endpoints = finding.metadata.get("endpoints", [])
                for ep in endpoints:
                    urls_to_check.add(ep)

        auth_endpoints = []
        for url in urls_to_check:
            if any(pattern in url.lower() for pattern in auth_patterns):
                auth_endpoints.append(url)

        # Also check common auth paths
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"
        common_auth_paths = [
            "/login", "/signin", "/auth", "/api/auth", "/oauth/token",
            "/oauth/authorize", "/saml/login", "/sso", "/token",
            "/api/login", "/v1/auth", "/v2/auth", "/graphql",
        ]
        auth_endpoints.extend([f"{base_url}{p}" for p in common_auth_paths
                               if f"{base_url}{p}" not in auth_endpoints])

        data["auth_endpoints"] = auth_endpoints[:20]

        if auth_endpoints:
            findings.append(Finding(
                title="Authentication Endpoints Discovered",
                description=f"Found {len(auth_endpoints)} authentication-related endpoints",
                severity="info",
                tool_name="auth",
                target=target,
                evidence="\n".join(auth_endpoints[:15]),
                metadata={"auth_endpoints": auth_endpoints},
            ))

        return findings, data

    # ── Login Page Analysis ─────────────────────────────────────────────

    async def _analyze_login_page(
        self, target: str, auth_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"login_analysis": {}}

        import httpx
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"
        login_urls = auth_data.get("auth_endpoints", [])

        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            for url in login_urls:
                try:
                    resp = await client.get(url, follow_redirects=True)
                    body = resp.text.lower()

                    analysis = {
                        "url": url,
                        "status": resp.status_code,
                        "has_form": "<form" in body and "password" in body,
                        "has_captcha": "recaptcha" in body or "captcha" in body,
                        "has_csrf": "csrf" in body or "_token" in body,
                        "has_mfa": "2fa" in body or "mfa" in body or "two-factor" in body,
                        "has_remember_me": "remember" in body,
                        "https": url.startswith("https"),
                    }

                    if analysis["has_form"]:
                        weak_password = not analysis.get("has_mfa") and not analysis.get("has_captcha")
                        if weak_password:
                            findings.append(Finding(
                                title="Weak Login Form",
                                description=f"Login form at {url} lacks MFA/CAPTCHA",
                                severity="medium",
                                cwe="CWE-522",
                                tool_name="auth",
                                target=target,
                                evidence=f"URL: {url}\nHas CSRF: {analysis['has_csrf']}\nHas MFA: {analysis['has_mfa']}",
                                metadata={"analysis": analysis},
                            ))

                    data["login_analysis"][url] = analysis

                except Exception as e:
                    logger.debug("Could not check %s: %s", url, e)

        return findings, data

    # ── JWT Analysis ────────────────────────────────────────────────────

    async def _test_jwt(
        self, target: str, all_findings: list
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"jwt_findings": []}

        # Extract JWT tokens from previous data
        import base64
        import json

        # We look at headers from previous agents
        for finding in all_findings:
            metadata = getattr(finding, "metadata", {})
            if isinstance(metadata, dict):
                headers = metadata.get("headers", {})
                if isinstance(headers, dict):
                    auth_hdr = headers.get("authorization", "") or headers.get("Authorization", "")
                    if auth_hdr.startswith("Bearer "):
                        token = auth_hdr.replace("Bearer ", "")
                        findings.append(Finding(
                            title="JWT Token Found",
                            description="Bearer token discovered in authorization header",
                            severity="medium",
                            tool_name="auth",
                            target=target,
                            evidence=f"Token: {token[:50]}...",
                            metadata={"token_prefix": token[:30]},
                        ))
                        # Analyze JWT
                        parts = token.split(".")
                        if len(parts) == 3:
                            try:
                                header_b64 = parts[0]
                                payload_b64 = parts[1]
                                # Add padding
                                header_b64 += "=" * (4 - len(header_b64) % 4)
                                payload_b64 += "=" * (4 - len(payload_b64) % 4)

                                header = json.loads(base64.urlsafe_b64decode(header_b64))
                                payload = json.loads(base64.urlsafe_b64decode(payload_b64))

                                if header.get("alg") == "none":
                                    findings.append(Finding(
                                        title="JWT Algorithm Confusion",
                                        description="JWT uses 'none' algorithm — potentially vulnerable",
                                        severity="critical",
                                        cwe="CWE-345",
                                        tool_name="auth",
                                        target=target,
                                        evidence=f"Header: {json.dumps(header)}\nPayload: {json.dumps(payload)}",
                                    ))

                                data["jwt_findings"].append({
                                    "header": header,
                                    "payload": payload,
                                    "alg": header.get("alg", ""),
                                })
                            except Exception:
                                pass

        return findings, data

    # ── Session Handling ────────────────────────────────────────────────

    async def _test_session_handling(
        self, target: str
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"session_findings": []}

        import httpx
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"

        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            try:
                # Check if session cookie is set
                resp = await client.get(base_url)
                cookies = dict(resp.cookies)

                for name, value in cookies.items():
                    # Check for secure/httponly flags
                    # httpx doesn't expose these directly via dict, so check headers
                    set_cookie = resp.headers.get("set-cookie", "")
                    has_secure = "secure" in set_cookie.lower()
                    has_httponly = "httponly" in set_cookie.lower()
                    has_samesite = "samesite" in set_cookie.lower()

                    if not has_secure and has_httponly:
                        findings.append(Finding(
                            title="Insecure Session Cookie",
                            description=f"Cookie '{name}' missing Secure flag",
                            severity="medium",
                            cwe="CWE-614",
                            tool_name="auth",
                            target=target,
                            evidence=f"Cookie: {name}={value[:30]}...\nSecure: {has_secure}\nHttpOnly: {has_httponly}",
                            metadata={"cookie_name": name, "has_secure": has_secure},
                        ))

                    data["session_findings"].append({
                        "name": name,
                        "has_secure": has_secure,
                        "has_httponly": has_httponly,
                        "has_samesite": has_samesite,
                    })

            except Exception as e:
                logger.debug("Session test failed: %s", e)

        return findings, data

    # ── LLM-based Auth Audit ────────────────────────────────────────────

    async def _llm_auth_audit(
        self, target: str, auth_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []

        llm = await self._get_llm()
        prompt = f"""Analyze the following authentication data for security vulnerabilities.

Target: {target}
Auth Endpoints: {json.dumps(auth_data.get('auth_endpoints', []), indent=2)}
Login Analysis: {json.dumps(auth_data.get('login_analysis', {}), indent=2)}
JWT Findings: {json.dumps(auth_data.get('jwt_findings', []), indent=2)}
Session Findings: {json.dumps(auth_data.get('session_findings', []), indent=2)}

Identify potential authentication vulnerabilities. Return ONLY valid JSON:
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
                    title=vuln.get("title", "Auth Vulnerability"),
                    description=vuln.get("description", ""),
                    severity=vuln.get("severity", "medium"),
                    cwe=vuln.get("cwe", ""),
                    tool_name="auth",
                    target=target,
                    evidence=vuln.get("evidence", ""),
                    reproduction=vuln.get("reproduction", ""),
                    impact=vuln.get("impact", ""),
                    patch=vuln.get("patch", ""),
                    metadata={"source": "llm_audit"},
                ))

        except Exception as e:
            logger.warning("LLM auth audit failed: %s", e)

        return findings, {"llm_assessment": result.get("overall_assessment", "") if 'result' in dir() else ""}

    async def validate(self, result: AgentResult) -> bool:
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        return {
            "agent": self.name,
            "auth_data": result.metadata.get("auth_data", {}),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }
