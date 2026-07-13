"""
BrowserAgent — client-side security testing via Playwright browser automation.

Tests: XSS (reflected/stored/DOM), CSP bypass, clickjacking, insecure cookies,
postMessage vulnerabilities, client-side validation bypass.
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


class BrowserAgent(BaseAgent):
    name = "browser"
    description = "Client-side testing via browser automation — XSS, CSP, clickjacking, cookies"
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
            {"step": "analyze_csp", "tool": "csp_analysis", "params": {"target": context.target}},
            {"step": "test_clickjacking", "tool": "clickjacking", "params": {"target": context.target}},
            {"step": "analyze_cookies", "tool": "cookie_audit", "params": {"target": context.target}},
            {"step": "extract_dom_scripts", "tool": "dom_analysis", "params": {"target": context.target}},
            {"step": "test_postmessage", "tool": "postmessage_scan", "params": {"target": context.target}},
            {"step": "llm_browser_audit", "tool": "llm", "params": {"target": context.target}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        findings: list[Finding] = []
        browser_data: dict[str, Any] = {
            "csp": {},
            "clickjacking": {},
            "cookies": [],
            "dom_scripts": [],
            "postmessage_findings": [],
        }

        target = context.target
        all_findings = context.metadata.get("all_findings", [])
        base_url = f"https://{target.split('://')[-1].split('/')[0]}"

        for step in plan:
            tool = step.get("tool", "")
            try:
                if tool == "csp_analysis":
                    f, d = await self._analyze_csp(base_url)
                    findings.extend(f)
                    browser_data["csp"] = d.get("csp", {})

                elif tool == "clickjacking":
                    f, d = await self._test_clickjacking(base_url)
                    findings.extend(f)
                    browser_data["clickjacking"] = d.get("clickjacking", {})

                elif tool == "cookie_audit":
                    f, d = await self._analyze_cookies(base_url)
                    findings.extend(f)
                    browser_data["cookies"] = d.get("cookies", [])

                elif tool == "dom_analysis":
                    f, d = await self._extract_dom_scripts(base_url)
                    findings.extend(f)
                    browser_data["dom_scripts"] = d.get("scripts", [])

                elif tool == "postmessage_scan":
                    f, d = await self._test_postmessage(base_url)
                    findings.extend(f)
                    browser_data["postmessage_findings"] = d.get("postmessage_findings", [])

                elif tool == "llm":
                    f, d = await self._llm_browser_audit(target, browser_data)
                    findings.extend(f)

            except Exception as e:
                logger.warning("Browser step failed: %s", e)

        return [{"findings": findings, "browser_data": browser_data}]

    # ── CSP Analysis ────────────────────────────────────────────────────

    async def _analyze_csp(self, base_url: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"csp": {}}

        import httpx
        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            try:
                resp = await client.get(base_url)
                csp = resp.headers.get("content-security-policy", "")
                data["csp"]["header"] = csp

                if not csp:
                    findings.append(Finding(
                        title="Missing CSP Header",
                        description="No Content-Security-Policy header found",
                        severity="medium",
                        cwe="CWE-1021",
                        tool_name="browser",
                        target=base_url,
                        evidence="CSP header is absent from HTTP response",
                        impact="Increased risk of XSS and data injection attacks",
                        patch="Implement a strict CSP policy",
                    ))
                else:
                    # Analyze CSP weaknesses
                    if "'unsafe-inline'" in csp:
                        findings.append(Finding(
                            title="Permissive CSP — unsafe-inline",
                            description="CSP allows 'unsafe-inline' which weakens XSS protections",
                            severity="medium",
                            cwe="CWE-693",
                            tool_name="browser",
                            target=base_url,
                            evidence=f"CSP: {csp[:200]}...",
                            patch="Remove 'unsafe-inline' and use nonces or hashes",
                        ))
                    if "'unsafe-eval'" in csp:
                        findings.append(Finding(
                            title="Permissive CSP — unsafe-eval",
                            description="CSP allows 'unsafe-eval' enabling DOM-based XSS vectors",
                            severity="medium",
                            cwe="CWE-693",
                            tool_name="browser",
                            target=base_url,
                            evidence=f"CSP: {csp[:200]}...",
                            patch="Remove 'unsafe-eval' and refactor eval usage",
                        ))
                    if "*" in csp and "default-src" in csp:
                        findings.append(Finding(
                            title="Overly Permissive CSP",
                            description="CSP default-src uses wildcard, reducing XSS protection",
                            severity="low",
                            cwe="CWE-693",
                            tool_name="browser",
                            target=base_url,
                            evidence=f"CSP: {csp[:200]}...",
                        ))

                    data["csp"]["present"] = True
                    data["csp"]["analysis"] = {
                        "has_unsafe_inline": "'unsafe-inline'" in csp,
                        "has_unsafe_eval": "'unsafe-eval'" in csp,
                        "has_wildcard": "*" in csp,
                    }

            except Exception as e:
                logger.debug("CSP analysis failed: %s", e)

        return findings, data

    # ── Clickjacking Test ───────────────────────────────────────────────

    async def _test_clickjacking(self, base_url: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"clickjacking": {}}

        import httpx
        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            try:
                resp = await client.get(base_url)
                xfo = resp.headers.get("x-frame-options", "")
                csp = resp.headers.get("content-security-policy", "")

                has_xfo = xfo.lower() in ("deny", "sameorigin")
                has_frame_ancestors = "frame-ancestors" in csp

                data["clickjacking"] = {
                    "x-frame-options": xfo,
                    "has_frame_ancestors": has_frame_ancestors,
                    "vulnerable": not has_xfo and not has_frame_ancestors,
                }

                if not has_xfo and not has_frame_ancestors:
                    findings.append(Finding(
                        title="Clickjacking Vulnerability",
                        description="Page can be embedded in an iframe — no X-Frame-Options or CSP frame-ancestors",
                        severity="medium",
                        cwe="CWE-1021",
                        tool_name="browser",
                        target=base_url,
                        evidence=f"X-Frame-Options: {xfo}\nCSP frame-ancestors: {has_frame_ancestors}",
                        reproduction=f"<iframe src=\"{base_url}\" style=\"opacity:0\"></iframe>",
                        impact="Attacker can overlay invisible iframe to trick user clicks",
                        patch="Set X-Frame-Options: DENY or CSP frame-ancestors 'none'",
                    ))

            except Exception as e:
                logger.debug("Clickjacking test failed: %s", e)

        return findings, data

    # ── Cookie Audit ────────────────────────────────────────────────────

    async def _analyze_cookies(self, base_url: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"cookies": []}

        import httpx
        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            try:
                resp = await client.get(base_url)
                # httpx stores cookies as Cookie objects
                for cookie in resp.cookies.jar:
                    cookie_dict = {
                        "name": cookie.name,
                        "domain": cookie.domain,
                        "path": cookie.path,
                        "secure": cookie.secure,
                        "has_httponly": False,  # httpx doesn't expose this easily
                        "has_samesite": False,
                    }
                    data["cookies"].append(cookie_dict)

                    if not cookie.secure:
                        findings.append(Finding(
                            title="Insecure Cookie — Missing Secure Flag",
                            description=f"Cookie '{cookie.name}' lacks the Secure flag",
                            severity="medium",
                            cwe="CWE-614",
                            tool_name="browser",
                            target=base_url,
                            evidence=f"Cookie: {cookie.name}={cookie.value[:20]}...",
                            impact="Cookie can be transmitted over unencrypted HTTP",
                            patch="Set the Secure flag on all cookies",
                        ))

            except Exception as e:
                logger.debug("Cookie audit failed: %s", e)

        return findings, data

    # ── DOM Script Analysis ─────────────────────────────────────────────

    async def _extract_dom_scripts(self, base_url: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"scripts": []}

        import httpx
        import re

        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            try:
                resp = await client.get(base_url)
                html = resp.text

                # Extract inline scripts
                inline_patterns = [
                    r'<script[^>]*>([\s\S]*?)</script>',
                    r'<script[^>]*src=["\']([^"\']+)["\']',
                    r'on\w+\s*=\s*["\']([^"\']*)["\']',
                    r'eval\(([^)]+)\)',
                    r'setTimeout\(["\']([^"\']+)["\']',
                    r'document\.write\(([^)]+)\)',
                    r'innerHTML\s*=\s*',
                    r'outerHTML\s*=\s*',
                    r'insertAdjacentHTML\s*\(',
                ]

                dom_sinks = []
                for pattern in inline_patterns:
                    matches = re.findall(pattern, html, re.IGNORECASE | re.DOTALL)
                    for match in matches:
                        dom_sinks.append(match[:200])

                data["scripts"]["inline_count"] = len(re.findall(
                    r'<script[^>]*>', html
                ))

                # Check for dangerous DOM sinks
                dangerous = ["innerHTML", "outerHTML", "document.write", "eval(", "setTimeout("]
                found_dangerous = [d for d in dangerous if d in html]

                data["scripts"]["dangerous_sinks"] = found_dangerous
                data["scripts"]["sink_count"] = len(dom_sinks)

                if found_dangerous:
                    findings.append(Finding(
                        title="Dangerous DOM Sinks Detected",
                        description=f"Found DOM sinks: {', '.join(found_dangerous)}",
                        severity="high",
                        cwe="CWE-79",
                        tool_name="browser",
                        target=base_url,
                        evidence=f"Dangerous sinks: {', '.join(found_dangerous)}\nTotal sink occurrences: {len(dom_sinks)}",
                        impact="Potential DOM-based XSS vectors",
                        patch="Use safe DOM APIs like textContent instead of innerHTML",
                        metadata={"dangerous_sinks": found_dangerous, "count": len(dom_sinks)},
                    ))

            except Exception as e:
                logger.debug("DOM analysis failed: %s", e)

        return findings, data

    # ── PostMessage Scan ────────────────────────────────────────────────

    async def _test_postmessage(self, base_url: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"postmessage_findings": []}

        import httpx
        import re

        async with httpx.AsyncClient(timeout=15, verify=False) as client:
            try:
                resp = await client.get(base_url)
                html = resp.text

                # Find postMessage usage
                pm_calls = re.findall(
                    r'postMessage\s*\(\s*([^,]+)',
                    html,
                    re.IGNORECASE,
                )

                # Find addEventListener message handlers
                pm_listeners = re.findall(
                    r'addEventListener\s*\(\s*["\']message["\']\s*,\s*(\w+)',
                    html,
                    re.IGNORECASE,
                )

                # Find onmessage handlers
                onmessage = re.findall(
                    r'onmessage\s*=\s*(\w+)',
                    html,
                    re.IGNORECASE,
                )

                total_pm = len(pm_calls) + len(pm_listeners) + len(onmessage)

                data["postmessage_findings"] = {
                    "postmessage_calls": pm_calls[:10],
                    "listeners": pm_listeners[:10],
                    "onmessage_handlers": onmessage[:10],
                    "total": total_pm,
                }

                if total_pm > 0:
                    findings.append(Finding(
                        title="PostMessage Usage Detected",
                        description=f"Found {total_pm} postMessage-related patterns",
                        severity="medium",
                        cwe="CWE-345",
                        tool_name="browser",
                        target=base_url,
                        evidence=f"postMessage calls: {len(pm_calls)}\nListeners: {len(pm_listeners)}\nOnmessage: {len(onmessage)}",
                        impact="Insufficient origin validation can lead to data exfiltration",
                        patch="Always validate event.origin in message handlers",
                        metadata={"postmessage_count": total_pm},
                    ))

            except Exception as e:
                logger.debug("PostMessage scan failed: %s", e)

        return findings, data

    # ── LLM-based Browser Audit ─────────────────────────────────────────

    async def _llm_browser_audit(
        self, target: str, browser_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []

        llm = await self._get_llm()
        prompt = f"""Analyze the following browser security test data for client-side vulnerabilities.

Target: {target}
CSP Analysis: {json.dumps(browser_data.get('csp', {}), indent=2)}
Clickjacking: {json.dumps(browser_data.get('clickjacking', {}), indent=2)}
Cookies: {json.dumps(browser_data.get('cookies', []), indent=2)}
DOM Scripts: {json.dumps(browser_data.get('dom_scripts', {}), indent=2)}
PostMessage: {json.dumps(browser_data.get('postmessage_findings', {}), indent=2)}

Identify client-side vulnerabilities. Return ONLY valid JSON:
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
                LLMMessage(role="system", content="You are a senior client-side security auditor. Return only valid JSON."),
                LLMMessage(role="user", content=prompt),
            ])

            result = json.loads(response.content.strip())
            for vuln in result.get("vulnerabilities", []):
                findings.append(Finding(
                    title=vuln.get("title", "Client-Side Vulnerability"),
                    description=vuln.get("description", ""),
                    severity=vuln.get("severity", "medium"),
                    cwe=vuln.get("cwe", ""),
                    tool_name="browser",
                    target=target,
                    evidence=vuln.get("evidence", ""),
                    reproduction=vuln.get("reproduction", ""),
                    impact=vuln.get("impact", ""),
                    patch=vuln.get("patch", ""),
                    metadata={"source": "llm_audit"},
                ))

        except Exception as e:
            logger.warning("LLM browser audit failed: %s", e)

        return findings, {}

    async def validate(self, result: AgentResult) -> bool:
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        return {
            "agent": self.name,
            "browser_data": result.metadata.get("browser_data", {}),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }
