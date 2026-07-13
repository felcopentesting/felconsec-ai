"""ProxyAgent — Mitmproxy-based traffic interception and manipulation agent.
Intercepts HTTP/HTTPS traffic, modifies requests/responses, tests session
security, cookie replay, and WebSocket proxying."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from pathlib import Path
from typing import Any

from ..providers.base import LLMProvider
from ..tools.runner import ToolRunner

logger = logging.getLogger(__name__)

PROXY_SYSTEM = """You are a Web Proxy Analysis Specialist. Your job:
1. Analyze intercepted HTTP/HTTPS traffic for security vulnerabilities
2. Identify sensitive data exposure in transit (credentials, tokens, PII)
3. Detect missing security headers and insecure configurations
4. Test cookie security flags, session handling, and token management
5. Evaluate request/response modification possibilities for attack vectors

VULNERABILITY CLASSES:
- Sensitive Data Exposure: credentials, tokens, PII in plaintext
- Insecure Cookie Flags: missing Secure, HttpOnly, SameSite
- Session Fixation: session tokens not regenerated after auth
- Missing Security Headers: HSTS, CSP, X-Frame-Options, etc.
- Insecure TLS: weak ciphers, outdated protocols
- Request Smuggling: Content-Length/Transfer-Encoding discrepancies
- WebSocket Issues: missing origin validation, unauthenticated WS

OUTPUT FORMAT:
For each finding:
- Title: vulnerability name
- Component: request/response phase
- URL: affected endpoint
- Evidence: exact header/body content showing the issue
- Severity + CVSS 4.0 score
- Remediation: specific fix"""


class ProxyAgent:
    """Mitmproxy-based traffic interception and security analysis agent."""

    def __init__(self, provider: LLMProvider, tool_runner: ToolRunner):
        self.provider = provider
        self.tools = tool_runner
        self._proxy_process = None
        self._proxy_port = 8080
        self._intercepted: list[dict] = []

    # ── Mitmproxy Setup ────────────────────────────────────────────

    async def _start_mitmproxy(self, target: str, session_id: str) -> int:
        """Start mitmproxy in dump mode and return the port."""
        output_dir = Path(f"/tmp/penkimi/{session_id}")
        output_dir.mkdir(parents=True, exist_ok=True)

        mitmlog = str(output_dir / "mitmproxy.log")

        # Start mitmdump (non-interactive) with flow logging
        cmd_args = [
            "-p", str(self._proxy_port),
            "--set", "connection_strategy=lazy",
            "--set", " upstream_cert=false",
            "-w", str(output_dir / "flows"),
            "--set", f"termlog_verbosity=info",
        ]

        try:
            proc = await asyncio.create_subprocess_exec(
                "mitmdump", *cmd_args,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            self._proxy_process = proc
            await asyncio.sleep(2)  # Wait for proxy to start
            logger.info("mitmproxy started on port %d", self._proxy_port)
            return self._proxy_port
        except FileNotFoundError:
            logger.warning("mitmdump not found — falling back to curl-based interception")
            return 0

    async def _stop_mitmproxy(self):
        """Stop the mitmproxy process."""
        if self._proxy_process:
            try:
                self._proxy_process.terminate()
                await asyncio.wait_for(self._proxy_process.wait(), timeout=5)
            except Exception:
                try:
                    self._proxy_process.kill()
                except Exception:
                    pass
            self._proxy_process = None

    # ── Traffic Interception ────────────────────────────────────────

    async def intercept_traffic(self, target: str, session_id: str) -> dict[str, Any]:
        """Intercept HTTP traffic using curl with proxy and analyze headers/bodies."""
        findings = []
        intercepted = []
        output_dir = Path(f"/tmp/penkimi/{session_id}")
        output_dir.mkdir(parents=True, exist_ok=True)

        # Capture full request/response with verbose headers
        result = await self.tools.run(
            "curl", [
                "-s", "-D", str(output_dir / "response_headers.txt"),
                "-o", str(output_dir / "response_body.txt"),
                "-w", json.dumps({
                    "http_code": "%{http_code}",
                    "redirect_url": "%{redirect_url}",
                    "ssl_verify_result": "%{ssl_verify_result}",
                    "time_total": "%{time_total}",
                    "size_download": "%{size_download}",
                    "num_redirects": "%{num_redirects}",
                }),
                "-L",  # Follow redirects
                "-k",  # Allow insecure SSL (for testing)
                "--max-redirs", "5",
                target,
            ], target, session_id,
            timeout=20,
        )

        try:
            curl_stats = json.loads(result.output) if result.output.strip().startswith("{") else {}
        except json.JSONDecodeError:
            curl_stats = {}

        # Read response headers
        headers_path = output_dir / "response_headers.txt"
        response_headers = {}
        if headers_path.exists():
            raw_headers = headers_path.read_text(errors="replace")
            for line in raw_headers.split("\n"):
                if ":" in line and not line.startswith("HTTP/"):
                    key, _, value = line.partition(":")
                    response_headers[key.strip().lower()] = value.strip()

        # Check for missing security headers
        security_headers = {
            "strict-transport-security": {"severity": "medium", "name": "HSTS"},
            "x-content-type-options": {"severity": "low", "name": "X-Content-Type-Options"},
            "x-frame-options": {"severity": "medium", "name": "X-Frame-Options"},
            "content-security-policy": {"severity": "medium", "name": "Content-Security-Policy"},
            "x-xss-protection": {"severity": "low", "name": "X-XSS-Protection"},
            "referrer-policy": {"severity": "low", "name": "Referrer-Policy"},
            "permissions-policy": {"severity": "low", "name": "Permissions-Policy"},
        }

        for header_key, info in security_headers.items():
            if header_key not in response_headers:
                findings.append({
                    "severity": info["severity"],
                    "title": f"Missing Security Header: {info['name']}",
                    "url": target,
                    "component": "response_headers",
                    "evidence": f"Header '{info['name']}' not present in response",
                    "phase": "proxy-analysis",
                    "tool": "curl",
                    "remediation": f"Add {info['name']} header to all responses.",
                })

        # Check HSTS configuration
        hsts = response_headers.get("strict-transport-security", "")
        if hsts:
            if "max-age" in hsts:
                import re
                max_age_match = re.search(r"max-age=(\d+)", hsts)
                if max_age_match and int(max_age_match.group(1)) < 31536000:
                    findings.append({
                        "severity": "low",
                        "title": "HSTS max-age too short",
                        "url": target,
                        "evidence": f"HSTS max-age={max_age_match.group(1)} (recommended: >= 31536000)",
                        "phase": "proxy-analysis",
                        "tool": "curl",
                        "remediation": "Set HSTS max-age to at least 31536000 (1 year). Include includeSubDomains.",
                    })
            if "includesubdomains" not in hsts.lower():
                findings.append({
                    "severity": "low",
                    "title": "HSTS missing includeSubDomains",
                    "url": target,
                    "evidence": f"HSTS header: {hsts}",
                    "phase": "proxy-analysis",
                    "tool": "curl",
                    "remediation": "Add includeSubDomains to HSTS header.",
                })

        # Check for sensitive data in URL parameters
        if "?" in target:
            params = target.split("?", 1)[1]
            sensitive_params = ["password", "token", "secret", "key", "session", "auth"]
            for sp in sensitive_params:
                if sp.lower() in params.lower():
                    findings.append({
                        "severity": "high",
                        "title": f"Sensitive data in URL parameter: {sp}",
                        "url": target,
                        "component": "request",
                        "evidence": f"URL contains '{sp}' as query parameter — visible in logs and browser history",
                        "phase": "proxy-analysis",
                        "tool": "curl",
                        "remediation": "Pass sensitive data in POST body, not URL parameters.",
                    })

        # Check SSL/TLS configuration
        ssl_verify = curl_stats.get("ssl_verify_result", "0")
        if ssl_verify and ssl_verify != "0":
            findings.append({
                "severity": "high",
                "title": f"SSL/TLS Certificate Issue (verify_result={ssl_verify})",
                "url": target,
                "evidence": f"SSL verification failed with code {ssl_verify}",
                "phase": "proxy-analysis",
                "tool": "curl",
                "remediation": "Fix SSL certificate issues. Ensure valid cert chain and matching hostname.",
            })

        # Check for HTTP to HTTPS redirect
        if target.startswith("http://"):
            redirect_result = await self.tools.run(
                "curl", [
                    "-s", "-o", "/dev/null", "-w", "%{http_code} %{redirect_url}",
                    "-I", target,
                ], target, session_id,
                timeout=10,
            )
            if redirect_result.exit_code == 0:
                output = redirect_result.output.strip()
                if "301" not in output and "302" not in output and "308" not in output:
                    findings.append({
                        "severity": "medium",
                        "title": "No HTTP to HTTPS Redirect",
                        "url": target,
                        "evidence": f"HTTP endpoint does not redirect to HTTPS: {output}",
                        "phase": "proxy-analysis",
                        "tool": "curl",
                        "remediation": "Implement 301/308 redirect from HTTP to HTTPS on all endpoints.",
                    })

        # Check response body for sensitive patterns
        body_path = output_dir / "response_body.txt"
        if body_path.exists():
            body = body_path.read_text(errors="replace")[:50000]
            sensitive_patterns = [
                (r"password\s*[=:]\s*['\"][^'\"]+['\"]", "Hardcoded password in response"),
                (r"api[_-]?key\s*[=:]\s*['\"][^'\"]+['\"]", "API key in response"),
                (r"token\s*[=:]\s*['\"][^'\"]+['\"]", "Token in response"),
                (r"secret\s*[=:]\s*['\"][^'\"]+['\"]", "Secret in response"),
                (r"BEGIN.*PRIVATE KEY", "Private key in response"),
                (r"stack\s*trace|traceback|exception\s+trace", "Stack trace in response"),
            ]
            import re
            for pattern, desc in sensitive_patterns:
                matches = re.findall(pattern, body, re.IGNORECASE)
                if matches:
                    findings.append({
                        "severity": "high" if "password" in desc.lower() or "private" in desc.lower() else "medium",
                        "title": f"Sensitive Data in Response: {desc}",
                        "url": target,
                        "component": "response_body",
                        "evidence": f"Found {len(matches)} occurrence(s) of {desc.lower()}",
                        "phase": "proxy-analysis",
                        "tool": "curl",
                        "remediation": "Remove sensitive data from HTTP responses. Use environment variables.",
                    })

        intercepted.append({
            "url": target,
            "method": "GET",
            "status": curl_stats.get("http_code", "unknown"),
            "headers": dict(response_headers),
            "body_size": curl_stats.get("size_download", 0),
        })

        return {
            "findings": findings,
            "intercepted": intercepted,
            "stats": curl_stats,
        }

    # ── Cookie Replay ───────────────────────────────────────────────

    async def test_cookie_replay(self, target: str, session_id: str,
                                  cookies: dict[str, str] | None = None) -> list[dict]:
        """Test session security by replaying cookies and testing session handling."""
        findings = []

        # First, capture initial cookies
        result = await self.tools.run(
            "curl", [
                "-s", "-c", "-",  # Dump cookies to stdout
                "-L",
                target,
            ], target, session_id,
            timeout=15,
        )

        captured_cookies = {}
        if result.exit_code == 0:
            for line in result.output.split("\n"):
                if line.startswith("#") or not line.strip():
                    continue
                parts = line.split("\t")
                if len(parts) >= 7:
                    cookie_name = parts[5]
                    cookie_value = parts[6]
                    cookie_flags = parts[4]
                    captured_cookies[cookie_name] = {
                        "value": cookie_value,
                        "domain": parts[0],
                        "path": parts[2],
                        "secure": "Secure" in cookie_flags,
                        "http_only": "HttpOnly" in cookie_flags,
                        "same_site": next((s for s in ["Strict", "Lax", "None"] if s in cookie_flags), None),
                    }

        # Analyze each cookie
        for name, info in captured_cookies.items():
            issues = []
            if not info["secure"]:
                issues.append("missing Secure flag")
            if not info["http_only"]:
                issues.append("missing HttpOnly flag")
            if not info["same_site"]:
                issues.append("missing SameSite attribute")
            elif info["same_site"] == "None":
                issues.append("SameSite=None (allows cross-site)")

            if issues:
                severity = "high" if name.lower() in ("session", "sid", "token", "jwt", "auth") else "medium"
                findings.append({
                    "severity": severity,
                    "title": f"Insecure Cookie Configuration: {name}",
                    "url": target,
                    "component": "cookie",
                    "evidence": f"Cookie '{name}' issues: {', '.join(issues)}",
                    "phase": "proxy-analysis",
                    "tool": "curl",
                    "remediation": f"Set Secure, HttpOnly, and SameSite=Strict on '{name}'.",
                })

        # Test session fixation — check if session ID changes after state change
        # Try to access a login endpoint and compare session cookies
        test_endpoints = ["/login", "/api/auth", "/api/login", "/signin"]
        for ep in test_endpoints:
            url = target.rstrip("/") + ep
            pre_result = await self.tools.run(
                "curl", ["-s", "-c", "-", "-o", "/dev/null", url],
                url, "", timeout=8,
            )
            if pre_result.exit_code == 0 and pre_result.output:
                # Check if session cookie is regenerated
                new_cookies = {}
                for line in pre_result.output.split("\n"):
                    if line.startswith("#") or not line.strip():
                        continue
                    parts = line.split("\t")
                    if len(parts) >= 7:
                        new_cookies[parts[5]] = parts[6]

                # If old session cookie value is reused, it's a session fixation issue
                for name in captured_cookies:
                    if name in new_cookies and captured_cookies[name]["value"] == new_cookies[name]:
                        findings.append({
                            "severity": "high",
                            "title": f"Session Fixation: Session ID not regenerated at {ep}",
                            "url": url,
                            "component": "session",
                            "evidence": f"Cookie '{name}' has same value before and after accessing {ep}",
                            "phase": "proxy-analysis",
                            "tool": "curl",
                            "remediation": "Regenerate session ID after authentication state change.",
                        })

        return findings

    # ── Request Modification ────────────────────────────────────────

    async def modify_and_replay(self, target: str, session_id: str,
                                 modifications: list[dict[str, Any]] | None = None) -> list[dict]:
        """Modify HTTP requests and replay them to test for vulnerabilities."""
        findings = []

        if not modifications:
            # Default modifications to test
            modifications = [
                {
                    "description": "Remove all cookies",
                    "headers_to_remove": ["Cookie"],
                },
                {
                    "description": "Add fake admin header",
                    "headers_to_add": {"X-Forwarded-For": "127.0.0.1", "X-Admin": "true"},
                },
                {
                    "description": "Change User-Agent to admin",
                    "headers_to_add": {"User-Agent": "Mozilla/5.0 Admin"},
                },
                {
                    "description": "Remove Authorization header",
                    "headers_to_remove": ["Authorization"],
                },
                {
                    "description": "Add empty Bearer token",
                    "headers_to_add": {"Authorization": "Bearer "},
                },
                {
                    "description": "Add X-Forwarded-Host",
                    "headers_to_add": {"X-Forwarded-Host": "localhost"},
                },
            ]

        for mod in modifications:
            curl_args = ["-s", "-o", "/dev/null", "-w", "%{http_code}"]
            desc = mod.get("description", "Unknown modification")

            # Add headers
            for header, value in mod.get("headers_to_add", {}).items():
                curl_args.extend(["-H", f"{header}: {value}"])

            # Remove headers (set to empty)
            for header in mod.get("headers_to_remove", []):
                curl_args.extend(["-H", f"{header}:"])

            # Add cookies
            if "cookies" in mod:
                cookie_str = "; ".join(f"{k}={v}" for k, v in mod["cookies"].items())
                curl_args.extend(["-b", cookie_str])

            curl_args.append(target)

            # Get baseline response code first
            baseline_result = await self.tools.run(
                "curl", ["-s", "-o", "/dev/null", "-w", "%{http_code}", target],
                target, session_id, timeout=10,
            )
            baseline_code = baseline_result.output.strip() if baseline_result.exit_code == 0 else "000"

            # Test modified request
            mod_result = await self.tools.run(
                "curl", curl_args, target, session_id, timeout=10,
            )
            mod_code = mod_result.output.strip() if mod_result.exit_code == 0 else "000"

            # Analyze differences
            if mod_code != baseline_code:
                # If removing cookies gives 200, that's an auth bypass
                if "cookie" in desc.lower() and mod_code == "200":
                    findings.append({
                        "severity": "critical",
                        "title": f"Authentication Bypass: {desc}",
                        "url": target,
                        "component": "request_modification",
                        "evidence": f"Baseline: {baseline_code}, Modified ({desc}): {mod_code}",
                        "phase": "proxy-analysis",
                        "tool": "curl",
                        "remediation": "Enforce authentication server-side. Don't rely solely on client-side checks.",
                    })
                # If admin headers grant access
                elif "admin" in desc.lower() and mod_code == "200":
                    findings.append({
                        "severity": "critical",
                        "title": f"Privilege Escalation via Header: {desc}",
                        "url": target,
                        "component": "request_modification",
                        "evidence": f"Baseline: {baseline_code}, Modified ({desc}): {mod_code}",
                        "phase": "proxy-analysis",
                        "tool": "curl",
                        "remediation": "Never trust client-supplied headers for authorization. Validate server-side.",
                    })
                elif mod_code == "200" and baseline_code in ("401", "403"):
                    findings.append({
                        "severity": "high",
                        "title": f"Access Control Bypass: {desc}",
                        "url": target,
                        "component": "request_modification",
                        "evidence": f"Baseline: {baseline_code}, Modified ({desc}): {mod_code}",
                        "phase": "proxy-analysis",
                        "tool": "curl",
                        "remediation": "Implement proper access control that doesn't depend on client-supplied headers.",
                    })

        return findings

    # ── WebSocket Analysis ──────────────────────────────────────────

    async def test_websockets(self, target: str, session_id: str) -> list[dict]:
        """Test WebSocket endpoints for security issues."""
        findings = []
        ws_endpoints = ["/ws", "/socket", "/websocket", "/api/ws", "/chat"]

        # Convert HTTP to WS
        ws_base = target.replace("https://", "wss://").replace("http://", "ws://")

        for path in ws_endpoints:
            ws_url = ws_base.rstrip("/") + path

            # Test WebSocket connection with curl (limited but diagnostic)
            result = await self.tools.run(
                "curl", [
                    "-s", "-i",
                    "-N",
                    "-H", "Connection: Upgrade",
                    "-H", "Upgrade: websocket",
                    "-H", "Sec-WebSocket-Version: 13",
                    "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                    "--max-time", "5",
                    ws_url,
                ], ws_url, session_id,
                timeout=10,
            )

            if result.exit_code == 0 and result.output:
                output = result.output.lower()
                if "101" in output or "switching protocols" in output:
                    # WebSocket is accessible — check for origin validation
                    # Try with malicious origin
                    evil_result = await self.tools.run(
                        "curl", [
                            "-s", "-i",
                            "-H", "Connection: Upgrade",
                            "-H", "Upgrade: websocket",
                            "-H", "Sec-WebSocket-Version: 13",
                            "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                            "-H", "Origin: https://evil.com",
                            "--max-time", "5",
                            ws_url,
                        ], ws_url, session_id,
                        timeout=10,
                    )

                    if evil_result.exit_code == 0 and ("101" in evil_result.output or "switching" in evil_result.output):
                        findings.append({
                            "severity": "high",
                            "title": f"WebSocket Without Origin Validation: {path}",
                            "url": ws_url,
                            "component": "websocket",
                            "evidence": "WebSocket connection accepted with arbitrary Origin header (evil.com)",
                            "phase": "proxy-analysis",
                            "tool": "curl",
                            "remediation": "Validate Origin header on WebSocket upgrade requests. Whitelist allowed origins.",
                        })

                    # Check for authentication
                    no_auth_result = await self.tools.run(
                        "curl", [
                            "-s", "-i",
                            "-H", "Connection: Upgrade",
                            "-H", "Upgrade: websocket",
                            "-H", "Sec-WebSocket-Version: 13",
                            "-H", "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==",
                            "--max-time", "5",
                            ws_url,
                        ], ws_url, session_id,
                        timeout=10,
                    )

                    if no_auth_result.exit_code == 0 and ("101" in no_auth_result.output or "switching" in no_auth_result.output):
                        findings.append({
                            "severity": "medium",
                            "title": f"Unauthenticated WebSocket Endpoint: {path}",
                            "url": ws_url,
                            "component": "websocket",
                            "evidence": "WebSocket connection accepted without authentication tokens/cookies",
                            "phase": "proxy-analysis",
                            "tool": "curl",
                            "remediation": "Require authentication for WebSocket connections. Validate tokens during upgrade handshake.",
                        })

        return findings

    # ── Main Runner ─────────────────────────────────────────────────

    async def run(self, target: str, session_id: str,
                  tests: list[str] | None = None,
                  cookies: dict[str, str] | None = None,
                  modifications: list[dict[str, Any]] | None = None,
                  **kwargs) -> dict[str, Any]:
        """Run proxy-based security analysis against target.

        Args:
            target: URL to intercept traffic for
            session_id: Unique session identifier
            tests: List of tests. Options: intercept, cookie_replay, modify, websocket
            cookies: Cookies to use for replay testing
            modifications: Custom request modifications to test
        """
        logger.info("proxy_agent start: %s session=%s", target, session_id)
        all_findings = []
        results = {}

        active_tests = tests or ["intercept", "cookie_replay", "modify", "websocket"]

        try:
            if "intercept" in active_tests:
                intercept_result = await self.intercept_traffic(target, session_id)
                all_findings.extend(intercept_result.get("findings", []))
                results["intercept"] = {
                    "findings_count": len(intercept_result.get("findings", [])),
                    "stats": intercept_result.get("stats", {}),
                }

            if "cookie_replay" in active_tests:
                cookie_findings = await self.test_cookie_replay(target, session_id, cookies)
                all_findings.extend(cookie_findings)
                results["cookie_replay"] = {
                    "findings_count": len(cookie_findings),
                }

            if "modify" in active_tests:
                mod_findings = await self.modify_and_replay(target, session_id, modifications)
                all_findings.extend(mod_findings)
                results["modify"] = {
                    "findings_count": len(mod_findings),
                }

            if "websocket" in active_tests:
                ws_findings = await self.test_websockets(target, session_id)
                all_findings.extend(ws_findings)
                results["websocket"] = {
                    "findings_count": len(ws_findings),
                }

        except Exception as e:
            logger.error("proxy_agent error: %s", e)
            results["error"] = str(e)
        finally:
            await self._stop_mitmproxy()

        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_findings.sort(key=lambda f: severity_order.get(f.get("severity", "info"), 5))

        summary = await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Synthesize proxy-based traffic analysis findings for {target}.\n"
                f"Total findings: {len(all_findings)}\n"
                f"Tests run: {', '.join(active_tests)}\n\n"
                + "\n".join(
                    f"[{f.get('severity', 'info').upper()}] {f.get('title', 'N/A')}"
                    for f in all_findings[:20]
                )
            )}],
            system_prompt=PROXY_SYSTEM,
        )

        return {
            "agent": "proxy",
            "findings": all_findings,
            "assets": [],
            "summary": summary,
            "test_results": results,
            "next_phase": "reporting",
        }
