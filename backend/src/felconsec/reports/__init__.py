"""Report generation — structured findings → professional security reports."""
from __future__ import annotations

import json
import logging
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from felconsec.core.interfaces.tool import Finding

logger = logging.getLogger(__name__)


class ReportGenerator:
    """Generates structured security reports from pipeline findings."""

    def __init__(self, llm_func: Callable | None = None) -> None:
        self._llm_func = llm_func

    def generate(
        self,
        target: str,
        findings: list[Finding],
        workflow: str = "full-audit",
        duration: float = 0.0,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Generate a structured security report."""
        severity_counts: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

        total = len(findings)
        weighted = (
            severity_counts.get("critical", 0) * 10 +
            severity_counts.get("high", 0) * 5 +
            severity_counts.get("medium", 0) * 2 +
            severity_counts.get("low", 0) * 1
        )
        max_weight = max(total * 10, 1)
        risk_score = round((weighted / max_weight) * 10, 1)

        risk_level = "critical" if risk_score >= 8 else "high" if risk_score >= 6 else "medium" if risk_score >= 4 else "low"

        report = {
            "report_id": None,  # assigned by storage
            "target": target,
            "workflow": workflow,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "duration_seconds": round(duration, 2),
            "executive_summary": self._generate_summary(target, findings, risk_level, severity_counts),
            "risk_score": risk_score,
            "risk_level": risk_level,
            "severity_breakdown": severity_counts,
            "total_findings": total,
            "findings": [self._format_finding(f) for f in findings],
            "metadata": metadata or {},
        }

        return report

    def _generate_summary(
        self, target: str, findings: list[Finding], risk_level: str, counts: dict[str, int]
    ) -> str:
        summary = (
            f"FelconSec AI conducted a {risk_level}-risk security assessment of {target} "
            f"using an automated pipeline. A total of {len(findings)} findings were identified: "
        )
        parts = []
        for level in ["critical", "high", "medium", "low", "info"]:
            if counts.get(level, 0) > 0:
                parts.append(f"{counts[level]} {level}")
        summary += ", ".join(parts) + ". "

        if counts.get("critical", 0) > 0:
            summary += "Critical-severity vulnerabilities require immediate remediation. "
        if counts.get("high", 0) > 0:
            summary += "High-severity findings pose significant security risks and should be addressed urgently. "

        summary += "All findings include evidence, reproduction steps, and remediation guidance."
        return summary

    def _format_finding(self, finding: Finding) -> dict[str, Any]:
        return {
            "title": finding.title,
            "description": finding.description or "",
            "severity": finding.severity,
            "cvss": finding.cvss,
            "cwe": finding.cwe,
            "tool": finding.tool_name,
            "target": finding.target,
            "evidence": finding.evidence,
            "reproduction": finding.reproduction,
            "impact": finding.impact,
            "patch": finding.patch,
            "references": finding.references,
            "metadata": finding.metadata,
        }

    async def generate_with_llm(
        self,
        target: str,
        findings: list[Finding],
        workflow: str = "full-audit",
        duration: float = 0.0,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Generate report with LLM-enhanced executive summary."""
        report = self.generate(target, findings, workflow, duration, metadata)

        if self._llm_func:
            try:
                prompt = f"""Generate a professional executive summary for a security assessment of {target}.

Findings: {len(findings)} total
Critical: {sum(1 for f in findings if f.severity == 'critical')}
High: {sum(1 for f in findings if f.severity == 'high')}
Medium: {sum(1 for f in findings if f.severity == 'medium')}

Top findings:
{chr(10).join(f'- [{f.severity}] {f.title}' for f in findings[:10])}

Write a concise executive summary suitable for C-level stakeholders. Include:
- Overall security posture
- Key risks identified
- Recommended next steps

Keep it professional and actionable. 3-5 paragraphs."""
                summary = await self._llm_func(prompt)
                if summary:
                    report["executive_summary"] = summary
            except Exception as e:
                    logger.warning("LLM summary generation failed: %s", e)

        return report
