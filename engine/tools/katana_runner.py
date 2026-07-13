"""katana_runner.py — Wraps katana CLI for web crawling and endpoint extraction."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class KatanaResult:
    output: str = ""
    exit_code: int = 0
    duration: float = 0.0
    parsed_findings: list[dict[str, Any]] = field(default_factory=list)
    parsed_assets: list[dict[str, Any]] = field(default_factory=list)


class KatanaRunner:
    """Wraps katana CLI for web crawling, endpoint discovery, and JS URL extraction."""

    def __init__(self, katana_path: str = "katana", timeout: float = 300.0):
        self.katana_path = katana_path
        self.timeout = timeout

    async def _run_katana(self, args: list[str], target: str) -> tuple[str, int, float]:
        """Run katana CLI and return (output, exit_code, duration)."""
        start = time.time()
        cmd = [self.katana_path, "-u", target, "-json"] + args

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self.timeout
            )
            output = stdout.decode("utf-8", errors="replace")
            exit_code = proc.returncode or 0
            return output, exit_code, time.time() - start

        except asyncio.TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            return "", -1, time.time() - start
        except FileNotFoundError:
            return f"katana not found at {self.katana_path}", -1, time.time() - start
        except Exception as e:
            return f"katana error: {e}", -1, time.time() - start

    async def crawl(self, target: str, depth: int = 3, scope: str = "url") -> KatanaResult:
        """Crawl a target and extract all discovered URLs."""
        args = ["-d", str(depth), "-jc", "-ef", "png,jpg,gif,css,svg,woff,ico"]
        output, exit_code, duration = await self._run_katana(args, target)

        findings = []
        assets = []

        if exit_code == 0 and output:
            urls = set()
            for line in output.strip().split("\n"):
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    url = data.get("url", line)
                except json.JSONDecodeError:
                    url = line

                if url.startswith("http"):
                    urls.add(url)
                    assets.append({
                        "type": "url",
                        "value": url,
                        "metadata": {"source": "katana_crawl"},
                    })

            # Check for interesting endpoints
            interesting_patterns = [
                (r"/admin", "Admin Panel", "medium"),
                (r"/\.env", "Environment File", "high"),
                (r"/\.git", "Git Repository", "high"),
                (r"/backup", "Backup File", "medium"),
                (r"/config", "Config File", "medium"),
                (r"/debug", "Debug Endpoint", "medium"),
                (r"/api/v[0-9]", "API Endpoint", "info"),
                (r"/graphql", "GraphQL Endpoint", "info"),
                (r"/swagger|/docs", "API Documentation", "info"),
                (r"/wp-admin|/wp-login", "WordPress Admin", "info"),
                (r"\.php$", "PHP Endpoint", "info"),
                (r"\.aspx$", "ASPX Endpoint", "info"),
            ]

            import re
            for url in urls:
                for pattern, title, severity in interesting_patterns:
                    if re.search(pattern, url, re.IGNORECASE):
                        findings.append({
                            "severity": severity,
                            "title": title,
                            "description": f"Discovered: {url}",
                            "tool": "katana", "phase": "recon",
                        })

        return KatanaResult(
            output=output,
            exit_code=exit_code,
            duration=duration,
            parsed_findings=findings,
            parsed_assets=assets,
        )

    async def extract_endpoints(self, target: str) -> KatanaResult:
        """Extract API endpoints and interesting paths."""
        args = ["-d", "2", "-jc", "-ef", "png,jpg,gif,css,svg,woff,ico,js"]
        output, exit_code, duration = await self._run_katana(args, target)

        findings = []
        assets = []

        if exit_code == 0 and output:
            api_patterns = [
                r"/api/",
                r"/v[0-9]+/",
                r"/graphql",
                r"/rest/",
                r"/webhook",
                r"/callback",
            ]

            import re
            for line in output.strip().split("\n"):
                line = line.strip()
                if not line:
                    continue
                try:
                    data = json.loads(line)
                    url = data.get("url", line)
                except json.JSONDecodeError:
                    url = line

                for pattern in api_patterns:
                    if re.search(pattern, url, re.IGNORECASE):
                        assets.append({
                            "type": "api_endpoint",
                            "value": url,
                            "metadata": {"source": "katana_endpoints"},
                        })
                        break

        return KatanaResult(
            output=output,
            exit_code=exit_code,
            duration=duration,
            parsed_findings=findings,
            parsed_assets=assets,
        )

    async def extract_js_urls(self, target: str) -> KatanaResult:
        """Extract URLs from JavaScript files."""
        args = ["-d", "2", "-jc", "-ef", "png,jpg,gif,css,svg,woff,ico", "-f", "url"]
        output, exit_code, duration = await self._run_katana(args, target)

        assets = []

        if exit_code == 0 and output:
            import re
            js_url_pattern = re.compile(
                r'https?://[^\s"\'<>]+|/[a-zA-Z0-9_/]+\.[a-zA-Z]{2,}'
            )

            for line in output.strip().split("\n"):
                for match in js_url_pattern.finditer(line):
                    url = match.group(0)
                    if any(ext in url.lower() for ext in [".js", ".json", ".api", "/api/"]):
                        assets.append({
                            "type": "js_url",
                            "value": url,
                            "metadata": {"source": "katana_js"},
                        })

        return KatanaResult(
            output=output,
            exit_code=exit_code,
            duration=duration,
            parsed_assets=assets,
        )
