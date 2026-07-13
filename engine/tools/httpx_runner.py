"""httpx_runner.py — Async HTTP client for target probing, CORS testing, SSRF testing."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

logger = logging.getLogger(__name__)


@dataclass
class HttpxResult:
    output: str = ""
    exit_code: int = 0
    duration: float = 0.0
    parsed_findings: list[dict[str, Any]] = field(default_factory=list)
    parsed_assets: list[dict[str, Any]] = field(default_factory=list)


class HttpxRunner:
    """Async HTTP client for probing targets, testing CORS, SSRF, and parameter fuzzing."""

    def __init__(self, timeout: float = 30.0, follow_redirects: bool = True):
        self.timeout = timeout
        self.follow_redirects = follow_redirects

    async def probe(self, target: str) -> HttpxResult:
        """Probe a target URL: fetch headers, status, tech stack detection."""
        start = time.time()
        url = target if target.startswith("http") else f"https://{target}"

        async with httpx.AsyncClient(
            timeout=self.timeout,
            follow_redirects=self.follow_redirects,
            verify=False,
        ) as client:
            try:
                resp = await client.get(url)
                duration = time.time() - start

                headers = dict(resp.headers)
                findings = []
                assets = []

                # Server header disclosure
                if "server" in headers:
                    findings.append({
                        "severity": "info",
                        "title": f"Server Header Disclosure: {headers['server']}",
                        "description": f"Server header reveals: {headers['server']}",
                        "tool": "httpx", "phase": "recon",
                    })

                # X-Powered-By disclosure
                if "x-powered-by" in headers:
                    findings.append({
                        "severity": "info",
                        "title": f"X-Powered-By Disclosure: {headers['x-powered-by']}",
                        "description": f"Technology stack disclosed: {headers['x-powered-by']}",
                        "tool": "httpx", "phase": "recon",
                    })

                # Missing security headers
                security_headers = {
                    "strict-transport-security": ("HSTS Missing", "medium"),
                    "content-security-policy": ("CSP Missing", "medium"),
                    "x-content-type-options": ("X-Content-Type-Options Missing", "low"),
                    "x-frame-options": ("X-Frame-Options Missing", "low"),
                    "x-xss-protection": ("X-XSS-Protection Missing", "low"),
                    "permissions-policy": ("Permissions-Policy Missing", "info"),
                    "referrer-policy": ("Referrer-Policy Missing", "info"),
                }
                for hdr, (title, sev) in security_headers.items():
                    if hdr not in {k.lower() for k in headers}:
                        findings.append({
                            "severity": sev,
                            "title": title,
                            "description": f"Response missing {hdr} header",
                            "tool": "httpx", "phase": "recon",
                        })

                # Check for directory listing
                body = resp.text
                if "Index of /" in body or "Directory listing for" in body:
                    findings.append({
                        "severity": "medium",
                        "title": "Directory Listing Enabled",
                        "description": f"Directory listing found at {url}",
                        "evidence": body[:500],
                        "tool": "httpx", "phase": "recon",
                    })

                # Check for admin panels
                admin_indicators = ["admin", "login", "wp-admin", "phpmyadmin", "cpanel"]
                for indicator in admin_indicators:
                    if indicator in body.lower():
                        findings.append({
                            "severity": "info",
                            "title": f"Admin Panel Reference: {indicator}",
                            "description": f"Reference to {indicator} found in {url}",
                            "tool": "httpx", "phase": "recon",
                        })

                assets.append({
                    "type": "url",
                    "value": url,
                    "metadata": {
                        "status_code": resp.status_code,
                        "headers": headers,
                        "content_type": headers.get("content-type", ""),
                    },
                })

                output = json.dumps({
                    "url": url,
                    "status_code": resp.status_code,
                    "headers": headers,
                    "content_length": len(body),
                    "redirects": str(resp.history),
                }, indent=2)

                return HttpxResult(
                    output=output,
                    exit_code=0,
                    duration=duration,
                    parsed_findings=findings,
                    parsed_assets=assets,
                )

            except Exception as e:
                return HttpxResult(
                    output=f"Error: {e}",
                    exit_code=1,
                    duration=time.time() - start,
                )

    async def test_cors(self, target: str) -> HttpxResult:
        """Test CORS configuration with various Origin headers."""
        start = time.time()
        url = target if target.startswith("http") else f"https://{target}"

        origins_to_test = [
            "https://evil.com",
            "https://attacker.com",
            "null",
            f"https://{target.split('//')[-1].split('/')[0]}",
            "https://subdomain.evil.com",
        ]

        findings = []
        all_results = []

        async with httpx.AsyncClient(timeout=self.timeout, verify=False) as client:
            for origin in origins_to_test:
                try:
                    resp = await client.get(
                        url,
                        headers={"Origin": origin},
                    )
                    acao = resp.headers.get("access-control-allow-origin", "")
                    acac = resp.headers.get("access-control-allow-credentials", "")

                    result = {
                        "origin": origin,
                        "acao": acao,
                        "acac": acac,
                        "status": resp.status_code,
                    }
                    all_results.append(result)

                    # Vulnerable: reflects arbitrary origin with credentials
                    if acao == origin and acac.lower() == "true" and origin not in (
                        f"https://{target.split('//')[-1].split('/')[0]}",
                    ):
                        findings.append({
                            "severity": "high",
                            "title": "CORS Misconfiguration — Origin Reflection with Credentials",
                            "description": (
                                f"Server reflects arbitrary Origin '{origin}' with "
                                f"Access-Control-Allow-Credentials: true"
                            ),
                            "evidence": json.dumps(result),
                            "tool": "httpx", "phase": "vuln-analysis",
                            "cwe": "CWE-942",
                        })

                    # Vulnerable: reflects arbitrary origin without credentials (data theft)
                    elif acao == origin and origin not in (
                        f"https://{target.split('//')[-1].split('/')[0]}",
                        "",
                    ):
                        findings.append({
                            "severity": "medium",
                            "title": "CORS Misconfiguration — Origin Reflection (no credentials)",
                            "description": (
                                f"Server reflects arbitrary Origin '{origin}' "
                                f"without credentials requirement"
                            ),
                            "evidence": json.dumps(result),
                            "tool": "httpx", "phase": "vuln-analysis",
                            "cwe": "CWE-942",
                        })

                    # Vulnerable: wildcard with credentials
                    if acao == "*" and acac.lower() == "true":
                        findings.append({
                            "severity": "high",
                            "title": "CORS Wildcard with Credentials",
                            "description": "Server sets ACAO:* with ACAC:true (invalid but exploitable)",
                            "evidence": json.dumps(result),
                            "tool": "httpx", "phase": "vuln-analysis",
                            "cwe": "CWE-942",
                        })

                except Exception as e:
                    all_results.append({"origin": origin, "error": str(e)})

        output = json.dumps(all_results, indent=2)
        return HttpxResult(
            output=output,
            exit_code=0,
            duration=time.time() - start,
            parsed_findings=findings,
        )

    async def test_ssrf(self, target: str, payloads: list[str] | None = None) -> HttpxResult:
        """Test for SSRF via parameter injection."""
        start = time.time()
        if not payloads:
            payloads = [
                "http://169.254.169.254/latest/meta-data/",
                "http://127.0.0.1:80",
                "http://localhost:8080",
                "http://[::1]:80",
                "http://0177.0.0.1",
                "http://0x7f000001",
            ]

        findings = []
        url = target if target.startswith("http") else f"https://{target}"

        # Common SSRF-prone parameters
        ssrf_params = ["url", "uri", "path", "dest", "redirect", "src", "href", "link", "callback", "webhook"]

        async with httpx.AsyncClient(timeout=10, follow_redirects=False, verify=False) as client:
            for param in ssrf_params:
                for payload in payloads:
                    try:
                        test_url = f"{url}?{param}={payload}"
                        resp = await client.get(test_url)
                        body = resp.text

                        # Detect SSRF indicators
                        indicators = [
                            "ami-id", "instance-id", "meta-data",
                            "password", "root:x:", "daemon:",
                            "default_api",
                        ]
                        for indicator in indicators:
                            if indicator in body:
                                findings.append({
                                    "severity": "critical",
                                    "title": f"SSRF via parameter '{param}'",
                                    "description": (
                                        f"Server-side request forgery detected via {param} parameter. "
                                        f"Response contains cloud metadata / internal data."
                                    ),
                                    "evidence": body[:500],
                                    "tool": "httpx", "phase": "vuln-analysis",
                                    "cwe": "CWE-918",
                                })
                                break

                        # Detect internal redirect
                        if resp.status_code in (301, 302, 307, 308):
                            location = resp.headers.get("location", "")
                            if "127.0.0.1" in location or "localhost" in location or "169.254" in location:
                                findings.append({
                                    "severity": "high",
                                    "title": f"Potential SSRF — Internal Redirect via '{param}'",
                                    "description": f"Parameter {param} causes redirect to internal address",
                                    "evidence": f"Location: {location}",
                                    "tool": "httpx", "phase": "vuln-analysis",
                                    "cwe": "CWE-918",
                                })

                    except Exception:
                        pass

        return HttpxResult(
            output=f"SSRF tests completed. Found {len(findings)} potential issues.",
            exit_code=0,
            duration=time.time() - start,
            parsed_findings=findings,
        )

    async def fuzz_params(self, target: str, params: dict[str, str]) -> HttpxResult:
        """Fuzz URL parameters with common payloads."""
        start = time.time()
        url = target if target.startswith("http") else f"https://{target}"
        findings = []

        sql_payloads = ["'", "1 OR 1=1", "1' AND '1'='1", "' OR ''='"]
        xss_payloads = ["<script>alert(1)</script>", "{{7*7}}", "${7*7}"]

        async with httpx.AsyncClient(timeout=self.timeout, verify=False) as client:
            for param_name, param_value in params.items():
                for payload in sql_payloads + xss_payloads:
                    try:
                        test_params = {**params, param_name: payload}
                        resp = await client.get(url, params=test_params)
                        body = resp.text

                        # SQL error detection
                        sql_errors = [
                            "sql syntax", "mysql_fetch", "ORA-", "PostgreSQL",
                            "sqlite3", "unterminated", "you have an error",
                            "Microsoft OLE DB", "ODBC SQL Server",
                        ]
                        for err in sql_errors:
                            if err.lower() in body.lower():
                                findings.append({
                                    "severity": "high",
                                    "title": f"SQL Injection via '{param_name}'",
                                    "description": f"SQL error response when injecting into {param_name}",
                                    "evidence": body[:500],
                                    "tool": "httpx", "phase": "vuln-analysis",
                                    "cwe": "CWE-89",
                                })
                                break

                        # XSS reflection detection
                        if payload in body and payload.startswith("<"):
                            findings.append({
                                "severity": "medium",
                                "title": f"Reflected XSS via '{param_name}'",
                                "description": f"XSS payload reflected in response via {param_name}",
                                "evidence": f"Payload: {payload}",
                                "tool": "httpx", "phase": "vuln-analysis",
                                "cwe": "CWE-79",
                            })

                    except Exception:
                        pass

        return HttpxResult(
            output=f"Fuzzing completed. Found {len(findings)} potential issues.",
            exit_code=0,
            duration=time.time() - start,
            parsed_findings=findings,
        )
