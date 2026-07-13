"""Reporting Agent — Shannon's final stage.
Generates CVSS 4.0 scored HackerOne-format vulnerability reports with PoC."""
from __future__ import annotations

import logging
from typing import Any

from ..providers.base import LLMProvider

logger = logging.getLogger(__name__)

REPORT_SYSTEM = """You are a Security Report Writer. Your job:
1. Generate HackerOne-format vulnerability reports
2. Each report includes: Summary, Severity, Steps to Reproduce, Impact, Remediation
3. Use evidence from actual tool output
4. Score each finding with CVSS 4.0
5. One root cause = one report. Never combine distinct issues.

REPORT STRUCTURE:
# Vulnerability Title
**Severity:** Critical | High | Medium | Low | Info
**CVSS 4.0:** X.X
**CWE:** CWE-XXX

## Summary
Brief description of the vulnerability and affected component.

## Steps to Reproduce
1. Concrete step-by-step with commands and expected output
```
$ curl -X GET 'https://target.com/...'
```

## Impact
What an attacker can achieve by exploiting this.

## Remediation
How to fix the issue."""


class ReportingAgent:
    """Generates structured, submission-ready vulnerability reports."""

    def __init__(self, provider: LLMProvider):
        self.provider = provider

    async def run(self, target: str, session_id: str,
                  all_findings: list[dict[str, Any]],
                  exploit_data: dict[str, Any] | None = None) -> dict[str, Any]:
        logger.info("reporting start: %s session=%s", target, session_id)
        reports = []

        # Get exploitation evidence context
        exploited_titles = set()
        if exploit_data:
            for e in exploit_data.get("exploited", []):
                exploited_titles.add(e.get("title", ""))

        # Process each finding that has a severity (skip "info" unless interesting)
        actionable = [f for f in all_findings
                      if f.get("severity") in ("critical", "high", "medium")]

        for finding in actionable[:10]:
            title = finding.get("title", "Untitled Finding")
            severity = finding.get("severity", "medium")
            description = finding.get("description", "")
            evidence = finding.get("evidence", "")
            tool = finding.get("tool", "")

            has_poc = title in exploited_titles

            report = await self.provider.structured_chat(
                messages=[{"role": "user", "content": (
                    f"Generate a HackerOne-format vulnerability report for:\n\n"
                    f"Target: {target}\n"
                    f"Title: {title}\n"
                    f"Severity: {severity}\n"
                    f"Tool: {tool}\n"
                    f"Evidence: {evidence[:2000]}\n"
                    f"Details: {description[:3000]}\n"
                    f"PoC Exploitable: {'Yes' if has_poc else 'No, requires manual validation'}\n\n"
                    f"Follow the REPORT STRUCTURE exactly. Include specific curl commands if applicable."
                )}],
                system_prompt=REPORT_SYSTEM,
            )

            reports.append({
                "title": title,
                "severity": severity,
                "body": report,
            })

        # Executive summary
        executives = await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Write a one-page executive summary for the pentest of {target}.\n"
                f"Findings: {len(actionable)} actionable issues found.\n"
                f"Exploited: {len(exploited_titles)} confirmed exploitable.\n"
                f"List the top 3 most critical issues and their business impact."
            )}],
            system_prompt="You are writing a penetration testing executive summary. Be concise, business-focused, and actionable.",
        )

        return {
            "agent": "reporting",
            "reports": reports,
            "executive_summary": executives,
            "finding_count": len(actionable),
            "exploited_count": len(exploited_titles),
        }
