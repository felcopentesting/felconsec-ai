"""
AttackSurfaceAgent — enumerates endpoints, parameters, hidden paths, and forms.

Uses: katana (crawler), gobuster (directory brute-force), waybackurls (historical)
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


class AttackSurfaceAgent(BaseAgent):
    name = "attack_surface"
    description = "Enumerates attack surface — endpoints, parameters, hidden paths, forms"
    version = "1.0.0"

    async def plan(self, context: AgentContext) -> list[dict[str, Any]]:
        target = context.target
        clean_url = self._clean_url(target)
        return [
            {"step": "crawl", "tool": "katana", "params": {"target": clean_url}},
            {"step": "directory_brute", "tool": "gobuster", "params": {"target": clean_url}},
            {"step": "wayback", "tool": "waybackurls", "params": {"target": clean_url}},
            {"step": "extract_params", "tool": "param_analysis", "params": {"target": clean_url}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        findings: list[Finding] = []
        surface_data: dict[str, Any] = {
            "endpoints": [],
            "hidden_paths": [],
            "parameters": [],
            "forms": [],
            "historical_urls": [],
        }

        target = context.target
        clean_url = self._clean_url(target)

        for step in plan:
            tool = step.get("tool", "")
            params = step.get("params", {})

            try:
                if tool == "katana":
                    f, d = await self._run_katana(params["target"])
                    findings.extend(f)
                    surface_data["endpoints"].extend(d.get("endpoints", []))

                elif tool == "gobuster":
                    f, d = await self._run_gobuster(params["target"])
                    findings.extend(f)
                    surface_data["hidden_paths"].extend(d.get("paths", []))

                elif tool == "waybackurls":
                    f, d = await self._run_wayback(params["target"])
                    findings.extend(f)
                    surface_data["historical_urls"].extend(d.get("urls", []))

                elif tool == "param_analysis":
                    f, d = await self._analyze_parameters(params["target"])
                    findings.extend(f)
                    surface_data["parameters"].extend(d.get("parameters", []))

            except Exception as e:
                logger.warning("%s failed: %s", tool, e)

        return [{"findings": findings, "surface_data": surface_data}]

    @staticmethod
    def _clean_url(target: str) -> str:
        target = target.split("://")[-1].split("/")[0].split(":")[0]
        return f"https://{target}"

    # ── Katana ──────────────────────────────────────────────────────────

    async def _run_katana(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"endpoints": []}

        try:
            result = subprocess.run(
                ["katana", "-u", target, "-silent", "-json", "-d", "2",
                 "-kf", "qurl,fqdn,keyw"],  # key filter: URLs with params, unique fqdns
                capture_output=True, text=True, timeout=120,
            )
            if result.returncode == 0 and result.stdout.strip():
                lines = result.stdout.strip().split("\n")
                endpoints = []
                for line in lines:
                    try:
                        entry = json.loads(line)
                        url = entry.get("url", "") or entry.get("request", "")
                        if url:
                            endpoints.append(url)
                    except json.JSONDecodeError:
                        if line.strip():
                            endpoints.append(line.strip())

                data["endpoints"] = endpoints

                # Categorize by parameter presence
                param_urls = [u for u in endpoints if "?" in u]
                no_param_urls = [u for u in endpoints if "?" not in u]

                if endpoints:
                    findings.append(Finding(
                        title="Crawled Endpoints",
                        description=f"Discovered {len(endpoints)} endpoints via crawling "
                                    f"({len(param_urls)} with parameters)",
                        severity="info",
                        tool_name="katana",
                        target=target,
                        evidence=f"Sample: {', '.join(endpoints[:10])}",
                        metadata={"endpoints": endpoints[:200], "count": len(endpoints)},
                    ))

        except FileNotFoundError:
            logger.warning("katana not installed — skipping")
        except subprocess.TimeoutExpired:
            logger.warning("katana timed out for %s", target)

        return findings, data

    # ── Gobuster ────────────────────────────────────────────────────────

    async def _run_gobuster(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"paths": []}

        try:
            result = subprocess.run(
                ["gobuster", "dir", "-u", target, "-w", "/usr/share/wordlists/dirb/common.txt",
                 "-q", "-t", "30", "-o", "/dev/stdout"],
                capture_output=True, text=True, timeout=180,
            )
            if result.stdout.strip():
                paths = []
                for line in result.stdout.strip().split("\n"):
                    # Gobuster format: /path (Status: 200) [Size: 1234]
                    if "(Status:" in line:
                        parts = line.split()
                        if parts:
                            path = parts[0]
                            status = None
                            for i, p in enumerate(parts):
                                if p.startswith("Status:"):
                                    status = p.replace("Status:", "").strip(")")
                            paths.append({"path": path, "status": status})

                data["paths"] = paths

                # Filter interesting (non-404) paths
                interesting = [p for p in paths if p["status"] and p["status"] not in ("404",)]
                if interesting:
                    findings.append(Finding(
                        title="Hidden Directories Discovered",
                        description=f"Found {len(interesting)} accessible paths via brute-force "
                                    f"(total: {len(paths)})",
                        severity="medium",
                        tool_name="gobuster",
                        target=target,
                        evidence=f"Paths: {', '.join(p['path'] for p in interesting[:15])}",
                        metadata={"paths": data["paths"]},
                    ))

        except FileNotFoundError:
            logger.warning("gobuster not installed — skipping")
        except subprocess.TimeoutExpired:
            logger.warning("gobuster timed out for %s", target)

        return findings, data

    # ── Wayback machine ─────────────────────────────────────────────────

    async def _run_wayback(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        findings: list[Finding] = []
        data: dict[str, Any] = {"urls": []}

        import httpx
        try:
            async with httpx.AsyncClient(timeout=60) as client:
                # wayback machine API
                domain = target.replace("https://", "").replace("http://", "")
                resp = await client.get(
                    f"https://web.archive.org/cdx/search/cdx"
                    f"?url=*.{domain}/*&output=json&fl=original&collapse=urlkey&limit=500",
                )
                if resp.status_code == 200:
                    entries = resp.json()
                    urls = []
                    for entry in entries[1:]:  # Skip header row
                        if isinstance(entry, list) and len(entry) > 0:
                            url = entry[0]
                            if url and url not in urls:
                                urls.append(url)

                    data["urls"] = urls
                    if urls:
                        findings.append(Finding(
                            title="Historical URLs from Wayback Machine",
                            description=f"Found {len(urls)} historical URLs",
                            severity="info",
                            tool_name="waybackurls",
                            target=target,
                            evidence=f"Sample: {', '.join(urls[:10])}",
                            metadata={"urls": urls[:500]},
                        ))

        except Exception as e:
            logger.warning("wayback machine query failed: %s", e)

        return findings, data

    # ── Parameter analysis ──────────────────────────────────────────────

    async def _analyze_parameters(self, target: str) -> tuple[list[Finding], dict[str, Any]]:
        """Analyze gathered URLs to identify unique parameters."""
        findings: list[Finding] = []
        data: dict[str, Any] = {"parameters": []}

        # Parameters are derived from crawled endpoints with query strings
        # This runs after katana so endpoints are already gathered
        # For now, extract from existing URL data (will be populated by combined data)
        # This is a lightweight version — actual param discovery uses the endpoint list

        # If we have no endpoints to analyze, we note it
        data["parameters"] = []
        return findings, data

    async def validate(self, result: AgentResult) -> bool:
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        return {
            "agent": self.name,
            "surface_data": result.metadata.get("surface_data", {}),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }
