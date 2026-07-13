"""playwright_runner.py — Async Playwright browser launcher for pentest automation."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class PlaywrightResult:
    output: str = ""
    exit_code: int = 0
    duration: float = 0.0
    parsed_findings: list[dict[str, Any]] = field(default_factory=list)
    parsed_assets: list[dict[str, Any]] = field(default_factory=list)
    cookies: list[dict[str, Any]] = field(default_factory=list)
    console_logs: list[str] = field(default_factory=list)
    screenshots: list[str] = field(default_factory=list)


class PlaywrightRunner:
    """Async Playwright browser launcher for screenshots, cookie extraction,
    JS execution, form filling, and HAR capture."""

    def __init__(self, headless: bool = True, viewport_width: int = 1920,
                 viewport_height: int = 1080, proxy: str | None = None):
        self.headless = headless
        self.viewport_width = viewport_width
        self.viewport_height = viewport_height
        self.proxy = proxy
        self._playwright = None
        self._browser = None

    async def _ensure_browser(self):
        """Lazily start Playwright browser."""
        if self._browser and self._browser.is_connected():
            return

        try:
            from playwright.async_api import async_playwright
        except ImportError:
            raise RuntimeError("playwright not installed: pip install playwright && playwright install chromium")

        if self._playwright is None:
            self._playwright = await async_playwright().start()

        launch_args = {
            "headless": self.headless,
            "args": [
                "--no-sandbox",
                "--disable-dev-shm-usage",
                "--disable-web-security",
                "--disable-features=VizDisplayCompositor",
            ],
        }
        if self.proxy:
            launch_args["proxy"] = {"server": self.proxy}

        self._browser = await self._playwright.chromium.launch(**launch_args)

    async def _get_page(self, target: str):
        """Create a new page and navigate to target."""
        await self._ensure_browser()
        context = await self._browser.new_context(
            viewport={"width": self.viewport_width, "height": self.viewport_height},
            ignore_https_errors=True,
        )
        page = await context.new_page()

        url = target if target.startswith("http") else f"https://{target}"
        try:
            await page.goto(url, wait_until="domcontentloaded", timeout=30000)
        except Exception as e:
            logger.warning("Navigation failed: %s", e)

        return page, context

    async def screenshot(self, target: str, full_page: bool = True) -> PlaywrightResult:
        """Take a screenshot of the target."""
        start = time.time()
        try:
            page, context = await self._get_page(target)
            screenshot_bytes = await page.screenshot(full_page=full_page)
            await context.close()

            # Save to temp file
            import tempfile, os
            tmp = tempfile.NamedTemporaryFile(suffix=".png", delete=False)
            tmp.write(screenshot_bytes)
            tmp.close()

            return PlaywrightResult(
                output=f"Screenshot saved: {tmp.name}",
                exit_code=0,
                duration=time.time() - start,
                screenshots=[tmp.name],
            )
        except Exception as e:
            return PlaywrightResult(
                output=f"Screenshot error: {e}",
                exit_code=1,
                duration=time.time() - start,
            )

    async def get_cookies(self, target: str) -> PlaywrightResult:
        """Extract all cookies from the target."""
        start = time.time()
        try:
            page, context = await self._get_page(target)
            cookies = await context.cookies()
            await context.close()

            return PlaywrightResult(
                output=json.dumps(cookies, indent=2),
                exit_code=0,
                duration=time.time() - start,
                cookies=cookies,
            )
        except Exception as e:
            return PlaywrightResult(
                output=f"Cookie extraction error: {e}",
                exit_code=1,
                duration=time.time() - start,
            )

    async def execute_js(self, target: str, script: str) -> PlaywrightResult:
        """Execute JavaScript on the target page."""
        start = time.time()
        try:
            page, context = await self._get_page(target)
            result = await page.evaluate(script)
            await context.close()

            return PlaywrightResult(
                output=json.dumps(result, indent=2, default=str),
                exit_code=0,
                duration=time.time() - start,
            )
        except Exception as e:
            return PlaywrightResult(
                output=f"JS execution error: {e}",
                exit_code=1,
                duration=time.time() - start,
            )

    async def fill_forms(self, target: str, form_data: dict[str, str]) -> PlaywrightResult:
        """Fill and submit forms on the target page."""
        start = time.time()
        try:
            page, context = await self._get_page(target)
            findings = []

            for selector, value in form_data.items():
                try:
                    await page.fill(selector, value)
                except Exception:
                    pass

            # Try submitting
            try:
                await page.evaluate("document.querySelector('form')?.submit()")
                await page.wait_for_load_state("domcontentloaded", timeout=5000)
            except Exception:
                pass

            # Check for auth changes
            content = await page.content()
            if "dashboard" in content.lower() or "welcome" in content.lower():
                findings.append({
                    "severity": "info",
                    "title": "Form submission may have succeeded",
                    "description": "Page content changed after form submission",
                    "tool": "playwright", "phase": "vuln-analysis",
                })

            await context.close()

            return PlaywrightResult(
                output=f"Form filling completed for {len(form_data)} fields",
                exit_code=0,
                duration=time.time() - start,
                parsed_findings=findings,
            )
        except Exception as e:
            return PlaywrightResult(
                output=f"Form filling error: {e}",
                exit_code=1,
                duration=time.time() - start,
            )

    async def intercept_requests(self, target: str) -> PlaywrightResult:
        """Capture all network requests from the target page."""
        start = time.time()
        requests_log = []

        try:
            page, context = await self._get_page(target)

            def on_request(request):
                requests_log.append({
                    "url": request.url,
                    "method": request.method,
                    "headers": dict(request.headers),
                    "post_data": request.post_data,
                })

            def on_response(response):
                for req in requests_log:
                    if req["url"] == response.url:
                        req["status"] = response.status
                        req["response_headers"] = dict(response.headers)
                        break

            page.on("request", on_request)
            page.on("response", on_response)

            # Navigate again to capture
            url = target if target.startswith("http") else f"https://{target}"
            await page.goto(url, wait_until="networkidle", timeout=30000)
            await context.close()

            return PlaywrightResult(
                output=json.dumps(requests_log, indent=2, default=str),
                exit_code=0,
                duration=time.time() - start,
                parsed_assets=[{
                    "type": "network_requests",
                    "value": f"{len(requests_log)} requests captured",
                    "metadata": {"requests": requests_log},
                }],
            )
        except Exception as e:
            return PlaywrightResult(
                output=f"Request interception error: {e}",
                exit_code=1,
                duration=time.time() - start,
            )

    async def close(self):
        """Shutdown Playwright."""
        if self._browser:
            await self._browser.close()
        if self._playwright:
            await self._playwright.stop()
        self._browser = None
        self._playwright = None
