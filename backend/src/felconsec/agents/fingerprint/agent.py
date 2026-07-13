"""
FingerprintAgent — deep technology fingerprinting and version detection.

Uses: nuclei (tech-detection templates), whatweb, and custom logic to build
a complete technology stack with version info and known CVE mappings.
"""

from __future__ import annotations

import json
import logging
import subprocess
from typing import Any

from felconsec.agents.base.base_agent import BaseAgent
from felconsec.core.interfaces.agent import AgentContext, AgentResult
from felconsec.core.interfaces.tool import Finding

logger = logging.getLogger(__name__)


class FingerprintAgent(BaseAgent):
    name = "fingerprint"
    description = "Technology fingerprinting and version detection with CVE mapping"
    version = "1.0.0"

    async def plan(self, context: AgentContext) -> list[dict[str, Any]]:
        target = context.target
        clean_url = self._clean_url(target)
        return [
            {"step": "nuclei_tech", "tool": "nuclei", "params": {"target": clean_url}},
            {"step": "whatweb_detail", "tool": "whatweb", "params": {"target": target}},
            {"step": "headers_analysis", "tool": "http_headers", "params": {"target": clean_url}},
            {"step": "cve_lookup", "tool": "cve_mapping", "params": {"target": clean_url}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        findings: list[Finding] = []
        fingerprint_data: dict[str, Any] = {
            "technologies": [],
            "versions": {},
            "cves": [],
            "headers": {},
            "raw_evidence": {},
        }

        for step in plan:
            tool = step.get("tool", "")
            params = step.get("params", {})

            try:
                if tool == "nuclei":
                    f, d = await self._run_nuclei_tech(params["target"])
                    findings.extend(f)
                    fingerprint_data["technologies"].extend(d.get("technologies", []))

                elif tool == "whatweb":
                    f, d = await self._run_whatweb_detail(params["target"])
                    findings.extend(f)
                    for tech in d.get("technologies", []):
                        if tech not in fingerprint_data["technologies"]:
                            fingerprint_data["technologies"].append(tech)
                    fingerprint_data["versions"].update(d.get("versions", {}))

                elif tool == "http_headers":
                    f, d = await self._analyze_headers(params["target"])
                    findings.extend(f)
                    fingerprint_data["headers"] = d.get("headers", {})

                elif tool == "cve_mapping":
                    f, d = await self._lookup_cves(fingerprint_data)
                    findings.extend(f)
                    fingerprint_data["cves"].extend(d.get("cves", []))

            except Exception as e:
                logger.warning("%s failed: %s", tool, e)

        return [{"findings": findings, "fingerprint_data": fingerprint_data}]

    @staticmethod
    def _clean_url(target: str) -> str:
        target = target.split("://")[-1].split("/")[0].split(":")[0]
        return f"https://{target}"

    # ── Nuclei Tech Detection ───────────────────────────────────────────

    async def _run_nuclei_tech(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"technologies": []}

        try:
            result = subprocess.run(
                ["nuclei", "-u", target, "-tags", "tech", "-json", "-silent",
                 "-rate-limit", "50", "-timeout", "10"],
                capture_output=True, text=True, timeout=120,
            )
            if result.stdout.strip():
                for line in result.stdout.strip().split("\n"):
                    try:
                        entry = json.loads(line)
                        tech_name = entry.get("info", {}).get("name", "")
                        matched = entry.get("matched-at", "")
                        if tech_name and tech_name not in data["technologies"]:
                            data["technologies"].append({
                                "name": tech_name,
                                "matched_at": matched,
                                "severity": entry.get("info", {}).get("severity", "info"),
                                "template": entry.get("template-id", ""),
                            })
                    except json.JSONDecodeError:
                        pass

                if data["technologies"]:
                    names = [t["name"] for t in data["technologies"]]
                    findings.append(Finding(
                        title="Technology Stack (Nuclei)",
                        description=f"Identified {len(data['technologies'])} technologies via nuclei",
                        severity="info",
                        tool_name="nuclei",
                        target=target,
                        evidence=f"Technologies: {', '.join(names)}",
                        metadata={"technologies": data["technologies"]},
                    ))

        except FileNotFoundError:
            logger.warning("nuclei not installed — skipping")
        except subprocess.TimeoutExpired:
            logger.warning("nuclei timed out")

        return findings, data

    # ── WhatWeb Detail ──────────────────────────────────────────────────

    async def _run_whatweb_detail(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"technologies": [], "versions": {}}

        try:
            result = subprocess.run(
                ["whatweb", target, "--log-json=/dev/stdout", "-q", "-a", "3"],
                capture_output=True, text=True, timeout=60,
            )
            if result.stdout.strip():
                for line in result.stdout.strip().split("\n"):
                    try:
                        entry = json.loads(line)
                        plugins = entry.get("plugins", {})
                        for plugin_name, plugin_data in plugins.items():
                            data["technologies"].append(plugin_name)
                            # Extract version
                            if isinstance(plugin_data, dict):
                                version = plugin_data.get("version", [])
                                if version:
                                    data["versions"][plugin_name] = version
                    except (json.JSONDecodeError, KeyError):
                        pass

        except FileNotFoundError:
            logger.warning("whatweb not installed — skipping")
        except subprocess.TimeoutExpired:
            logger.warning("whatweb timed out")

        return findings, data

    # ── HTTP Headers Analysis ───────────────────────────────────────────

    async def _analyze_headers(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"headers": {}}

        import httpx
        try:
            async with httpx.AsyncClient(timeout=30, verify=False) as client:
                resp = await client.get(target, follow_redirects=True)
                headers = dict(resp.headers)
                data["headers"] = headers

                # Analyze headers for security implications
                security_headers = {
                    "strict-transport-security": "HSTS",
                    "content-security-policy": "CSP",
                    "x-content-type-options": "X-Content-Type-Options",
                    "x-frame-options": "X-Frame-Options",
                    "x-xss-protection": "X-XSS-Protection",
                    "referrer-policy": "Referrer-Policy",
                    "permissions-policy": "Permissions-Policy",
                    "set-cookie": "Cookies with Secure/HttpOnly flags",
                }

                present = []
                missing = []
                for hdr, name in security_headers.items():
                    if hdr in headers:
                        present.append(name)
                    else:
                        missing.append(name)

                if missing:
                    findings.append(Finding(
                        title="Missing Security Headers",
                        description=f"Missing {len(missing)} security headers: "
                                    f"{', '.join(missing)}",
                        severity="low",
                        tool_name="http_headers",
                        target=target,
                        evidence=f"Present: {', '.join(present)}\nMissing: {', '.join(missing)}",
                        metadata={"present_headers": present, "missing_headers": missing},
                    ))

                # Server header
                server = headers.get("server", "")
                if server:
                    findings.append(Finding(
                        title="Server Header Disclosure",
                        description=f"Server header reveals: {server}",
                        severity="low",
                        tool_name="http_headers",
                        target=target,
                        evidence=f"Server: {server}",
                        metadata={"server": server},
                    ))

        except Exception as e:
            logger.warning("Header analysis failed: %s", e)

        return findings, data

    # ── CVE Mapping ─────────────────────────────────────────────────────

    async def _lookup_cves(
        self, fingerprint_data: dict[str, Any]
    ) -> tuple[list[Finding], dict[str, Any]]:
        """Map identified technologies to known CVEs."""
        findings: list[Finding] = []
        data: dict[str, Any] = {"cves": []}

        techs = fingerprint_data.get("technologies", [])
        versions = fingerprint_data.get("versions", {})
        tech_names = [t["name"] if isinstance(t, dict) else t for t in techs]

        # Common CVE mappings for tech stacks
        # This is a simplified local mapping — production would hit a CVE database API
        cve_db: dict[str, list[dict[str, str]]] = {
            "Apache": [{"id": "CVE-2021-41773", "description": "Apache Path Traversal", "severity": "critical"}],
            "nginx": [{"id": "CVE-2021-23017", "description": "nginx DNS Resolver Use-After-Free", "severity": "high"}],
            "OpenSSL": [{"id": "CVE-2022-3786", "description": "OpenSSL X.509 Email Address Buffer Overflow", "severity": "high"}],
            "WordPress": [{"id": "CVE-2023-5360", "description": "WordPress Stored XSS via GDPR Cookie Consent", "severity": "medium"}],
            "PHP": [{"id": "CVE-2022-31693", "description": "PHP PHAR Deserialization", "severity": "high"}],
            "jQuery": [{"id": "CVE-2020-11023", "description": "jQuery XSS via HTML parsing", "severity": "medium"}],
            "React": [],
            "Django": [{"id": "CVE-2022-36359", "description": "Django ReDoS via EmailValidator", "severity": "medium"}],
            "Laravel": [{"id": "CVE-2021-3129", "description": "Laravel Ignition RCE", "severity": "critical"}],
            "Spring Boot": [{"id": "CVE-2022-22965", "description": "Spring4Shell RCE", "severity": "critical"}],
            "Express": [],
            "Node.js": [{"id": "CVE-2023-30584", "description": "Node.js HTTP Request Smuggling", "severity": "high"}],
        }

        for name in tech_names:
            for keyword, cves in cve_db.items():
                if keyword.lower() in name.lower():
                    data["cves"].extend(cves)
                    if cves:
                        severity = max(c["severity"] for c in cves)
                        findings.append(Finding(
                            title=f"Known CVEs for {name}",
                            description=f"Found {len(cves)} known CVEs matching {name}",
                            severity=severity,
                            tool_name="cve_mapping",
                            target=fingerprint_data.get("headers", {}).get("target", ""),
                            evidence="\n".join([f"{c['id']}: {c['description']}" for c in cves]),
                            metadata={"cves": cves, "technology": name},
                        ))

        return findings, data

    async def validate(self, result: AgentResult) -> bool:
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        return {
            "agent": self.name,
            "fingerprint_data": result.metadata.get("fingerprint_data", {}),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }
