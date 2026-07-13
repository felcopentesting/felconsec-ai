"""
ReconAgent — subdomain enumeration, DNS resolution, port scanning,
technology detection, WAF identification, and screenshot capture.

Uses: subfinder/amass, naabu/nmap, httpx, whatweb, wafw00f, gowitness
"""

from __future__ import annotations

import asyncio
import json
import logging
import subprocess
from typing import Any

from felconsec.agents.base.base_agent import BaseAgent
from felconsec.core.interfaces.agent import AgentContext, AgentResult
from felconsec.core.interfaces.tool import Finding

logger = logging.getLogger(__name__)


class ReconAgent(BaseAgent):
    name = "recon"
    description = "Subdomain enumeration, DNS resolution, port scanning, technology detection"
    version = "1.0.0"

    async def plan(self, context: AgentContext) -> list[dict[str, Any]]:
        """Define recon execution steps."""
        target = context.target
        clean_target = target.split("://")[-1].split("/")[0].split(":")[0]

        return [
            {"step": "subdomain_enum", "tool": "subfinder", "params": {"target": clean_target}},
            {"step": "port_scan", "tool": "naabu", "params": {"target": clean_target}},
            {"step": "probe_http", "tool": "httpx", "params": {"target": clean_target}},
            {"step": "tech_detect", "tool": "whatweb", "params": {"target": target}},
            {"step": "waf_detect", "tool": "wafw00f", "params": {"target": target}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        """Execute recon tools."""
        findings: list[Finding] = []
        recon_data: dict[str, Any] = {
            "subdomains": [],
            "ports": [],
            "live_hosts": [],
            "technologies": [],
            "waf": {},
            "screenshots": [],
        }

        target = context.target
        clean_target = target.split("://")[-1].split("/")[0].split(":")[0]

        for step in plan:
            tool = step.get("tool", "")
            params = step.get("params", {})

            try:
                if tool == "subfinder":
                    sub_findings, sub_data = await self._run_subfinder(params["target"])
                    findings.extend(sub_findings)
                    recon_data["subdomains"].extend(sub_data.get("subdomains", []))

                elif tool == "naabu":
                    port_findings, port_data = await self._run_naabu(params["target"])
                    findings.extend(port_findings)
                    recon_data["ports"].extend(port_data.get("ports", []))

                elif tool == "httpx":
                    http_findings, http_data = await self._run_httpx(params["target"])
                    findings.extend(http_findings)
                    recon_data["live_hosts"].extend(http_data.get("live_hosts", []))

                elif tool == "whatweb":
                    tech_findings, tech_data = await self._run_whatweb(params["target"])
                    findings.extend(tech_findings)
                    recon_data["technologies"].extend(tech_data.get("technologies", []))

                elif tool == "wafw00f":
                    waf_findings, waf_data = await self._run_wafw00f(params["target"])
                    findings.extend(waf_findings)
                    recon_data["waf"] = waf_data.get("waf", {})

            except Exception as e:
                logger.warning("%s failed for %s: %s", tool, target, e)
                findings.append(Finding(
                    title=f"{tool.title()} Failed",
                    description=f"Could not execute {tool}: {e}",
                    severity="info",
                    tool_name=self.name,
                    target=target,
                ))

        return [{"findings": findings, "recon_data": recon_data}]

    # ── Subfinder ───────────────────────────────────────────────────────

    async def _run_subfinder(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"subdomains": []}

        try:
            result = subprocess.run(
                ["subfinder", "-d", target, "-silent", "-oJ"],
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode == 0 and result.stdout.strip():
                lines = result.stdout.strip().split("\n")
                subdomains = []
                for line in lines:
                    try:
                        entry = json.loads(line)
                        sub = entry.get("host", "")
                        if sub:
                            subdomains.append(sub)
                    except json.JSONDecodeError:
                        subdomains.append(line.strip())

                data["subdomains"] = subdomains

                if subdomains:
                    findings.append(Finding(
                        title="Subdomains Discovered",
                        description=f"Found {len(subdomains)} subdomains for {target}",
                        severity="info",
                        tool_name="subfinder",
                        target=target,
                        evidence=f"Subdomains: {', '.join(subdomains[:20])}" +
                                 (f" ... (+{len(subdomains)-20} more)" if len(subdomains) > 20 else ""),
                        metadata={"subdomains": subdomains, "count": len(subdomains)},
                    ))

        except FileNotFoundError:
            logger.warning("subfinder not installed — skipping")
        except subprocess.TimeoutExpired:
            logger.warning("subfinder timed out for %s", target)

        return findings, data

    # ── Naabu / Port Scan ───────────────────────────────────────────────

    async def _run_naabu(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"ports": []}

        try:
            result = subprocess.run(
                ["naabu", "-host", target, "-silent", "-json"],
                capture_output=True, text=True, timeout=180,
            )
            if result.returncode == 0 and result.stdout.strip():
                ports = []
                lines = result.stdout.strip().split("\n")
                for line in lines:
                    try:
                        entry = json.loads(line)
                        ports.append({
                            "port": entry.get("port"),
                            "protocol": entry.get("protocol", "tcp"),
                            "ip": entry.get("ip", ""),
                        })
                    except json.JSONDecodeError:
                        pass

                data["ports"] = ports

                if ports:
                    open_ports = [str(p["port"]) for p in ports[:20]]
                    findings.append(Finding(
                        title="Open Ports Discovered",
                        description=f"Found {len(ports)} open ports on {target}",
                        severity="info",
                        tool_name="naabu",
                        target=target,
                        evidence=f"Ports: {', '.join(open_ports)}" +
                                 (f" (+{len(ports)-20} more)" if len(ports) > 20 else ""),
                        metadata={"ports": ports, "count": len(ports)},
                    ))

        except FileNotFoundError:
            logger.warning("naabu not installed — skipping")
        except subprocess.TimeoutExpired:
            logger.warning("naabu timed out for %s", target)

        return findings, data

    # ── HTTPX ───────────────────────────────────────────────────────────

    async def _run_httpx(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"live_hosts": []}

        try:
            result = subprocess.run(
                ["httpx", "-u", f"https://{target}", "-silent", "-json",
                 "-status-code", "-title", "-content-length", "-tech-detect"],
                capture_output=True, text=True, timeout=60,
            )
            if result.returncode == 0 and result.stdout.strip():
                lines = result.stdout.strip().split("\n")
                live = []
                for line in lines:
                    try:
                        entry = json.loads(line)
                        live.append({
                            "url": entry.get("url", ""),
                            "status": entry.get("status_code", 0),
                            "title": entry.get("title", ""),
                            "content_length": entry.get("content_length", 0),
                            "technologies": entry.get("tech", []),
                        })
                    except json.JSONDecodeError:
                        pass

                data["live_hosts"] = live

                if live:
                    live_urls = [h["url"] for h in live[:10]]
                    findings.append(Finding(
                        title="Live HTTP Hosts",
                        description=f"Found {len(live)} live HTTP endpoints",
                        severity="info",
                        tool_name="httpx",
                        target=target,
                        evidence=f"Live: {', '.join(live_urls)}",
                        metadata={"live_hosts": live, "count": len(live)},
                    ))

        except FileNotFoundError:
            logger.warning("httpx not installed — skipping")
        except subprocess.TimeoutExpired:
            logger.warning("httpx timed out for %s", target)

        return findings, data

    # ── WhatWeb ─────────────────────────────────────────────────────────

    async def _run_whatweb(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"technologies": []}

        try:
            result = subprocess.run(
                ["whatweb", target, "--log-json=/dev/stdout", "-q"],
                capture_output=True, text=True, timeout=60,
            )
            if result.stdout.strip():
                lines = result.stdout.strip().split("\n")
                for line in lines:
                    try:
                        entry = json.loads(line)
                        plugins = entry.get("plugins", {})
                        techs = list(plugins.keys())
                        data["technologies"] = techs

                        if techs:
                            findings.append(Finding(
                                title="Technologies Detected",
                                description=f"Detected {len(techs)} technologies on {target}",
                                severity="info",
                                tool_name="whatweb",
                                target=target,
                                evidence=f"Tech stack: {', '.join(techs)}",
                                metadata={"technologies": techs},
                            ))
                        break  # Only first target entry
                    except (json.JSONDecodeError, KeyError):
                        pass

        except FileNotFoundError:
            logger.warning("whatweb not installed — skipping")
        except subprocess.TimeoutExpired:
            logger.warning("whatweb timed out")

        return findings, data

    # ── WAFW00F ─────────────────────────────────────────────────────────

    async def _run_wafw00f(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"waf": {}}

        clean_url = f"https://{target.split('://')[-1].split('/')[0]}"

        try:
            result = subprocess.run(
                ["wafw00f", clean_url, "-o", "json"],
                capture_output=True, text=True, timeout=30,
            )
            if result.stdout.strip():
                try:
                    entries = json.loads(result.stdout.strip())
                    if isinstance(entries, list) and entries:
                        entry = entries[0]
                        waf_name = entry.get("detected_waf", "")
                        if waf_name:
                            data["waf"] = {
                                "name": waf_name,
                                "manufacturer": entry.get("manufacturer", ""),
                                "detected": True,
                            }
                            findings.append(Finding(
                                title="WAF Detected",
                                description=f"Web Application Firewall: {waf_name}",
                                severity="info",
                                tool_name="wafw00f",
                                target=target,
                                evidence=f"WAF: {waf_name} ({entry.get('manufacturer', '')})",
                            ))
                        else:
                            data["waf"] = {"detected": False}
                except json.JSONDecodeError:
                    # wafw00f output format may vary
                    if "not behind" in result.stdout.lower():
                        data["waf"] = {"detected": False}
                    elif "behind" in result.stdout.lower():
                        data["waf"] = {"detected": True, "raw": result.stdout[:500]}

        except FileNotFoundError:
            logger.warning("wafw00f not installed — skipping")
        except subprocess.TimeoutExpired:
            logger.warning("wafw00f timed out")

        return findings, data

    async def validate(self, result: AgentResult) -> bool:
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        return {
            "agent": self.name,
            "recon_data": result.metadata.get("recon_data", {}),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }
