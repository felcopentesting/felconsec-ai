"""APIAgent — API security testing agent.
Tests REST and GraphQL APIs for injection, authentication, authorization,
rate limiting, CORS misconfiguration, and information disclosure."""
from __future__ import annotations

import asyncio
import json
import logging
import re
import time
from typing import Any

from ..providers.base import LLMProvider
from ..tools.runner import ToolRunner

logger = logging.getLogger(__name__)

API_SYSTEM = """You are an API Security Testing Specialist. Your job:
1. Enumerate API endpoints, parameters, and authentication mechanisms
2. Test for injection vulnerabilities in API parameters
3. Detect authentication/authorization flaws (broken access control, IDOR, privilege escalation)
4. Identify CORS misconfigurations, rate limiting bypasses, information disclosure
5. Analyze JWT tokens for weakness (none algorithm, weak secrets, expired tokens)
6. Test GraphQL introspection, query depth attacks, and batch queries

VULNERABILITY CLASSES:
- Broken Object Level Authorization (BOLA/IDOR)
- Broken Authentication: weak JWT, missing auth, default tokens
- Excessive Data Exposure: verbose responses, verbose errors
- Lack of Resources & Rate Limiting: no throttling, brute-force possible
- Mass Assignment: unvalidated input bound to sensitive fields
- Security Misconfiguration: CORS * wildcard, verbose stack traces
- Injection: SQLi, NoSQLi, command injection via API params
- SSRF via API parameters accepting URLs
- GraphQL: introspection enabled, query batching abuse, nested query DoS

OUTPUT FORMAT:
For each finding:
- Title: descriptive vulnerability name
- Endpoint: full URL + HTTP method
- Parameter: affected parameter
- Payload: exact request used
- Evidence: response excerpt or header
- Severity + CVSS 4.0 score
- Remediation: specific fix"""

# Common API paths to probe
COMMON_API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/v3",
    "/graphql", "/graphiql", "/playground",
    "/swagger", "/swagger.json", "/openapi.json", "/api-docs",
    "/health", "/status", "/info", "/version",
    "/.well-known/openid-configuration",
    "/wp-json/wp/v2/users",  # WordPress REST API
    "/api/users", "/api/admin", "/api/auth", "/api/login",
    "/api/config", "/api/debug", "/api/test",
]


class APIAgent:
    """API security testing agent for REST and GraphQL endpoints."""

    def __init__(self, provider: LLMProvider, tool_runner: ToolRunner):
        self.provider = provider
        self.tools = tool_runner

    # ── GraphQL Testing ─────────────────────────────────────────────

    async def _test_graphql_introspection(self, endpoint: str,
                                          headers: dict[str, str] | None = None) -> dict[str, Any]:
        """Test GraphQL introspection query to discover schema."""
        introspection_query = """
        query IntrospectionQuery {
            __schema {
                queryType { name }
                mutationType { name }
                subscriptionType { name }
                types {
                    name kind
                    fields {
                        name
                        args { name type { name kind ofType { name } } }
                        type { name kind ofType { name } }
                    }
                }
            }
        }
        """
        payload = json.dumps({
            "query": introspection_query,
        })
        hdrs = {"Content-Type": "application/json"}
        if headers:
            hdrs.update(headers)

        result = await self.tools.run(
            "curl", [
                "-s", "-X", "POST",
                "-H", f"Content-Type: application/json",
                "-d", payload,
                endpoint,
            ], endpoint, "",
            timeout=15,
        )

        findings = []
        schema_data = None

        if result.exit_code == 0 and result.output:
            try:
                data = json.loads(result.output)
                if "data" in data and "errors" not in data:
                    schema_data = data["data"]["__schema"]
                    findings.append({
                        "severity": "medium",
                        "title": "GraphQL Introspection Enabled",
                        "endpoint": endpoint,
                        "method": "POST",
                        "parameter": "query",
                        "payload": "IntrospectionQuery",
                        "evidence": f"Full schema discovered. Query type: {schema_data.get('queryType', {}).get('name', 'unknown')}. Mutation type: {schema_data.get('mutationType', {}).get('name', 'unknown')}",
                        "phase": "api-testing",
                        "tool": "curl",
                        "remediation": "Disable introspection in production. Restrict to development environments.",
                    })

                    # Enumerate types for sensitive data
                    if schema_data and "types" in schema_data:
                        sensitive_types = []
                        for t in schema_data["types"]:
                            name = (t.get("name") or "").lower()
                            if any(s in name for s in ["user", "admin", "auth", "token", "session", "password", "secret", "key"]):
                                sensitive_types.append(t["name"])
                        if sensitive_types:
                            findings.append({
                                "severity": "high",
                                "title": "Sensitive Types Exposed via GraphQL Introspection",
                                "endpoint": endpoint,
                                "evidence": f"Sensitive types found: {', '.join(sensitive_types[:10])}",
                                "phase": "api-testing",
                                "tool": "curl",
                                "remediation": "Remove sensitive types from the schema or disable introspection entirely.",
                            })

            except json.JSONDecodeError:
                pass

        return {"findings": findings, "schema": schema_data}

    async def _test_graphql_mutation_fuzzing(self, endpoint: str,
                                             schema: dict | None,
                                             headers: dict[str, str] | None = None) -> list[dict]:
        """Fuzz GraphQL mutations with injection payloads."""
        findings = []
        payloads = [
            "' OR '1'='1",
            '"; DROP TABLE users; --',
            "<script>alert(1)</script>",
            "{{7*7}}",
            "${7*7}",
            "{{constructor.constructor('return this')()}}",  # Prototype pollution / SSTI
        ]

        # Try common mutation names
        mutation_names = [
            "login", "signin", "createUser", "updateUser", "deleteUser",
            "register", "signup", "changePassword", "resetPassword",
            "updateProfile", "createPost", "sendMessage",
        ]

        for mutation in mutation_names:
            for payload in payloads[:3]:  # Limit to prevent excessive requests
                gql_payload = json.dumps({
                    "query": f'mutation {{ {mutation}(input: {{username: "{payload}", password: "{payload}"}}) {{ id }} }}',
                })
                result = await self.tools.run(
                    "curl", [
                        "-s", "-X", "POST",
                        "-H", "Content-Type: application/json",
                        "-d", gql_payload,
                        endpoint,
                    ], endpoint, "",
                    timeout=10,
                )

                if result.exit_code == 0 and result.output:
                    body = result.output.lower()
                    # Check for error disclosure
                    if any(err in body for err in ["sql", "syntax", "error", "traceback", "exception"]):
                        findings.append({
                            "severity": "high",
                            "title": f"GraphQL Injection via mutation '{mutation}'",
                            "endpoint": endpoint,
                            "parameter": mutation,
                            "payload": payload,
                            "evidence": f"Error disclosure in response to injection payload",
                            "phase": "api-testing",
                            "tool": "curl",
                            "remediation": "Validate and sanitize all GraphQL input. Use query whitelisting.",
                        })
                    # Check for unauthorized access
                    if "id" in body and "null" not in body[:50]:
                        findings.append({
                            "severity": "high",
                            "title": f"GraphQL Mutation Accessible Without Auth: {mutation}",
                            "endpoint": endpoint,
                            "payload": payload,
                            "evidence": f"Mutation returned data without authentication",
                            "phase": "api-testing",
                            "tool": "curl",
                            "remediation": "Implement authorization checks on all GraphQL mutations.",
                        })

        return findings

    # ── REST API Testing ────────────────────────────────────────────

    async def _enumerate_endpoints(self, base_url: str,
                                   headers: dict[str, str] | None = None) -> list[dict]:
        """Discover API endpoints via path probing and common patterns."""
        endpoints = []
        found = []

        for path in COMMON_API_PATHS:
            url = base_url.rstrip("/") + path
            result = await self.tools.run(
                "curl", ["-s", "-o", "/dev/null", "-w", "%{http_code}", url],
                url, "", timeout=8,
            )
            if result.exit_code == 0:
                status = result.output.strip()
                if status not in ("404", "000", ""):
                    # Fetch the actual content for analysis
                    content_result = await self.tools.run(
                        "curl", ["-s", "-L", url],
                        url, "", timeout=10,
                    )
                    endpoints.append({
                        "url": url,
                        "status": status,
                        "content_preview": content_result.output[:500] if content_result.output else "",
                    })
                    found.append(url)

        return endpoints

    async def _test_cors(self, target: str,
                         headers: dict[str, str] | None = None) -> list[dict]:
        """Test for CORS misconfigurations."""
        findings = []
        origin_tests = [
            ("https://evil.com", "evil.com"),
            ("https://attacker.com", "attacker.com"),
            (f"https://{target.replace('https://', '').replace('http://', '')}", "self-origin"),
            ("null", "null-origin"),
        ]

        for origin, label in origin_tests:
            result = await self.tools.run(
                "curl", [
                    "-s", "-I",
                    "-H", f"Origin: {origin}",
                    target,
                ], target, "",
                timeout=10,
            )

            if result.exit_code == 0 and result.output:
                output_lower = result.output.lower()
                acao = None
                acac = None
                for line in result.output.split("\n"):
                    line_lower = line.lower().strip()
                    if line_lower.startswith("access-control-allow-origin"):
                        acao = line.split(":", 1)[1].strip() if ":" in line else None
                    if line_lower.startswith("access-control-allow-credentials"):
                        acac = line.split(":", 1)[1].strip() if ":" in line else None

                if acao:
                    if acao == "*" and acac and "true" in acac.lower():
                        findings.append({
                            "severity": "high",
                            "title": f"CORS Misconfiguration: wildcard with credentials (Origin: {label})",
                            "endpoint": target,
                            "evidence": f"Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: {acac}",
                            "phase": "api-testing",
                            "tool": "curl",
                            "remediation": "Never use wildcard (*) with Access-Control-Allow-Credentials. Whitelist specific origins.",
                        })
                    elif acao == origin and label not in ("self-origin",):
                        findings.append({
                            "severity": "high",
                            "title": f"CORS Misconfiguration: reflects arbitrary origin (Origin: {label})",
                            "endpoint": target,
                            "evidence": f"Access-Control-Allow-Origin: {acao}",
                            "phase": "api-testing",
                            "tool": "curl",
                            "remediation": f"Reject or whitelist origin '{origin}'. Do not reflect arbitrary Origins.",
                        })
                    elif acao == "null" and label == "null-origin":
                        findings.append({
                            "severity": "medium",
                            "title": "CORS allows null origin",
                            "endpoint": target,
                            "evidence": "Access-Control-Allow-Origin: null",
                            "phase": "api-testing",
                            "tool": "curl",
                            "remediation": "Reject null Origin headers unless specifically required (sandboxed iframes).",
                        })

        return findings

    async def _test_jwt(self, endpoint: str, token: str) -> list[dict]:
        """Analyze JWT token for weaknesses."""
        findings = []

        # Decode JWT header and payload
        parts = token.split(".")
        if len(parts) != 3:
            return findings

        try:
            import base64
            # Decode header
            header_pad = parts[0] + "=" * (4 - len(parts[0]) % 4)
            header = json.loads(base64.urlsafe_b64decode(header_pad))

            # Decode payload
            payload_pad = parts[1] + "=" * (4 - len(parts[1]) % 4)
            payload = json.loads(base64.urlsafe_b64decode(payload_pad))

            # Check algorithm
            alg = header.get("alg", "")
            if alg.lower() == "none":
                findings.append({
                    "severity": "critical",
                    "title": "JWT None Algorithm Accepted",
                    "endpoint": endpoint,
                    "parameter": "Authorization",
                    "evidence": f"JWT header algorithm is 'none' — signature bypass possible",
                    "phase": "api-testing",
                    "tool": "jwt-analysis",
                    "remediation": "Reject 'none' algorithm. Enforce RS256/ES256 with server-side verification.",
                })
            elif alg.lower() in ("hs256", "hs384", "hs512"):
                findings.append({
                    "severity": "medium",
                    "title": f"JWT uses HMAC algorithm ({alg}) — potential secret brute-force",
                    "endpoint": endpoint,
                    "evidence": f"Algorithm: {alg}. HMAC secrets can be brute-forced offline.",
                    "phase": "api-testing",
                    "tool": "jwt-analysis",
                    "remediation": "Use asymmetric algorithms (RS256, ES256) for JWT signing.",
                })

            # Check expiration
            if "exp" in payload:
                exp = payload["exp"]
                if isinstance(exp, (int, float)) and exp < time.time():
                    findings.append({
                        "severity": "info",
                        "title": "JWT Token Expired",
                        "endpoint": endpoint,
                        "evidence": f"Token expired at {time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(exp))}",
                        "phase": "api-testing",
                        "tool": "jwt-analysis",
                    })

            # Check for sensitive data in payload
            sensitive_claims = ["email", "ssn", "password", "secret", "credit_card", "role", "admin"]
            exposed = [c for c in sensitive_claims if c in payload]
            if exposed:
                findings.append({
                    "severity": "medium",
                    "title": f"Sensitive Data in JWT Payload: {', '.join(exposed)}",
                    "endpoint": endpoint,
                    "evidence": f"JWT payload contains: {json.dumps({k: payload[k] for k in exposed if k in payload})}",
                    "phase": "api-testing",
                    "tool": "jwt-analysis",
                    "remediation": "Minimize data in JWT payload. Use opaque references instead of sensitive values.",
                })

        except Exception as e:
            logger.debug("JWT analysis error: %s", e)

        return findings

    async def _test_rate_limiting(self, target: str) -> list[dict]:
        """Test for rate limiting on login/auth endpoints."""
        findings = []
        login_paths = ["/api/login", "/api/auth", "/api/v1/login", "/login", "/auth/signin"]

        for path in login_paths:
            url = target.rstrip("/") + path
            rapid_requests = []

            # Send 20 rapid requests
            for i in range(20):
                result = await self.tools.run(
                    "curl", [
                        "-s", "-o", "/dev/null", "-w", "%{http_code}",
                        "-X", "POST",
                        "-H", "Content-Type: application/json",
                        "-d", json.dumps({"username": "test@test.com", "password": f"wrong{i}"}),
                        url,
                    ], url, "",
                    timeout=5,
                )
                if result.exit_code == 0:
                    rapid_requests.append(result.output.strip())

            # Check if we got rate limited (429) or if all returned same status
            has_429 = "429" in rapid_requests
            all_same = len(set(rapid_requests)) <= 1 and rapid_requests

            if all_same and not has_429 and len(rapid_requests) >= 15:
                findings.append({
                    "severity": "high",
                    "title": f"No Rate Limiting on {path}",
                    "endpoint": url,
                    "evidence": f"Sent {len(rapid_requests)} rapid requests, none returned 429. Response codes: {set(rapid_requests)}",
                    "phase": "api-testing",
                    "tool": "curl",
                    "remediation": "Implement rate limiting (e.g., 5 attempts/minute per IP). Use progressive delays.",
                })

        return findings

    async def _test_idor(self, target: str,
                         headers: dict[str, str] | None = None) -> list[dict]:
        """Test for Insecure Direct Object References."""
        findings = []

        # Test common IDOR patterns
        idor_patterns = [
            ("/api/users/1", "/api/users/2"),
            ("/api/users/1/profile", "/api/users/2/profile"),
            ("/api/documents/1", "/api/documents/2"),
            ("/api/orders/1", "/api/orders/2"),
            ("/api/admin/users/1", "/api/admin/users/2"),
        ]

        hdrs = headers or {}

        for original, modified in idor_patterns:
            orig_url = target.rstrip("/") + original
            mod_url = target.rstrip("/") + modified

            orig_result = await self.tools.run(
                "curl", ["-s", "-w", "\n%{http_code}"] + self._header_args(hdrs) + [orig_url],
                orig_url, "", timeout=10,
            )
            mod_result = await self.tools.run(
                "curl", ["-s", "-w", "\n%{http_code}"] + self._header_args(hdrs) + [mod_url],
                mod_url, "", timeout=10,
            )

            if orig_result.exit_code == 0 and mod_result.exit_code == 0:
                # Both returned 200 — potential IDOR
                orig_status = orig_result.output.strip().split("\n")[-1]
                mod_status = mod_result.output.strip().split("\n")[-1]

                if orig_status == "200" and mod_status == "200":
                    findings.append({
                        "severity": "high",
                        "title": f"Potential IDOR: {original} → {modified}",
                        "endpoint": mod_url,
                        "evidence": f"Both endpoints returned HTTP 200. Incremented ID accessible without authorization.",
                        "phase": "api-testing",
                        "tool": "curl",
                        "remediation": "Implement object-level authorization checks. Use UUIDs instead of sequential IDs.",
                    })

        return findings

    def _header_args(self, headers: dict[str, str]) -> list[str]:
        """Convert headers dict to curl arguments."""
        args = []
        for k, v in headers.items():
            args.extend(["-H", f"{k}: {v}"])
        return args

    # ── Main Runner ─────────────────────────────────────────────────

    async def run(self, target: str, session_id: str,
                  tests: list[str] | None = None,
                  auth_headers: dict[str, str] | None = None,
                  jwt_token: str | None = None,
                  **kwargs) -> dict[str, Any]:
        """Run API security tests against target.

        Args:
            target: Base URL of the API (e.g. https://api.example.com)
            session_id: Unique session identifier
            tests: List of tests. Options: enumerate, graphql, cors, jwt, rate_limit, idor
            auth_headers: Authentication headers to include
            jwt_token: JWT token to analyze
        """
        logger.info("api_agent start: %s session=%s", target, session_id)
        all_findings = []
        results = {}

        active_tests = tests or ["enumerate", "graphql", "cors", "rate_limit", "idor"]

        try:
            if "enumerate" in active_tests:
                endpoints = await self._enumerate_endpoints(target, auth_headers)
                results["endpoints"] = endpoints
                if endpoints:
                    all_findings.append({
                        "severity": "info",
                        "title": f"API Endpoint Discovery: {len(endpoints)} endpoints found",
                        "endpoint": target,
                        "evidence": "\n".join(f"  {e['status']} {e['url']}" for e in endpoints[:20]),
                        "phase": "api-testing",
                        "tool": "curl",
                    })

            if "graphql" in active_tests:
                # Try common GraphQL endpoints
                graphql_paths = ["/graphql", "/graphiql", "/api/graphql", "/query"]
                for path in graphql_paths:
                    endpoint = target.rstrip("/") + path
                    result = await self.tools.run(
                        "curl", ["-s", "-X", "POST",
                                 "-H", "Content-Type: application/json",
                                 "-d", '{"query":"{ __typename }"}',
                                 endpoint],
                        endpoint, "", timeout=8,
                    )
                    if result.exit_code == 0 and "data" in result.output:
                        # GraphQL is live — run full tests
                        introspection = await self._test_graphql_introspection(endpoint, auth_headers)
                        all_findings.extend(introspection["findings"])

                        mutation_findings = await self._test_graphql_mutation_fuzzing(
                            endpoint, introspection.get("schema"), auth_headers
                        )
                        all_findings.extend(mutation_findings)
                        results["graphql_endpoint"] = endpoint
                        break

            if "cors" in active_tests:
                cors_findings = await self._test_cors(target, auth_headers)
                all_findings.extend(cors_findings)
                results["cors"] = {"findings_count": len(cors_findings)}

            if "jwt" in active_tests and jwt_token:
                jwt_findings = await self._test_jwt(target, jwt_token)
                all_findings.extend(jwt_findings)

            if "rate_limit" in active_tests:
                rate_findings = await self._test_rate_limiting(target)
                all_findings.extend(rate_findings)

            if "idor" in active_tests:
                idor_findings = await self._test_idor(target, auth_headers)
                all_findings.extend(idor_findings)

        except Exception as e:
            logger.error("api_agent error: %s", e)
            results["error"] = str(e)

        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_findings.sort(key=lambda f: severity_order.get(f.get("severity", "info"), 5))

        summary = await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Synthesize API security testing findings for {target}.\n"
                f"Total findings: {len(all_findings)}\n"
                f"Tests run: {', '.join(active_tests)}\n\n"
                + "\n".join(
                    f"[{f.get('severity', 'info').upper()}] {f.get('title', 'N/A')}"
                    for f in all_findings[:20]
                )
            )}],
            system_prompt=API_SYSTEM,
        )

        return {
            "agent": "api",
            "findings": all_findings,
            "assets": [],
            "summary": summary,
            "test_results": results,
            "next_phase": "code-analysis",
        }
