"""
ReportAgent — generates professional security assessment reports.

Uses LLM to craft: executive summary, technical findings detail,
CVSS 4.0 scoring, CWE mapping, remediation plans, and prioritized
remediation roadmap. Outputs structured dict consumable by templates.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from felconsec.agents.base.base_agent import BaseAgent
from felconsec.core.interfaces.agent import AgentContext, AgentResult
from felconsec.core.interfaces.llm import LLMMessage
from felconsec.core.interfaces.tool import Finding
from felconsec.llm.interfaces import create_provider

logger = logging.getLogger(__name__)


class CVSS4Calculator:
    """Simplified CVSS 4.0 vector calculator based on Finding attributes."""

    SEVERITY_SCORE_MAP = {
        "critical": (9.0, 10.0, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
        "high": (7.0, 8.9, "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N"),
        "medium": (4.0, 6.9, "AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N"),
        "low": (0.1, 3.9, "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
        "info": (0.0, 0.0, "AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"),
    }

    @classmethod
    def calculate(cls, severity: str) -> dict[str, Any]:
        score_range, default_vector = cls.SEVERITY_SCORE_MAP.get(
            severity.lower(), cls.SEVERITY_SCORE_MAP["info"]
        )
        base_score = (score_range[0] + score_range[1]) / 2 if len(score_range) > 1 else 0.0

        return {
            "base_score": round(base_score, 1),
            "severity": severity.upper(),
            "vector": default_vector,
            "version": "4.0",
        }


class ReportAgent(BaseAgent):
    name = "report"
    description = "Generates professional security assessment reports"
    version = "1.0.0"

    def __init__(self) -> None:
        super().__init__()
        self._llm = None

    async def _get_llm(self):
        if self._llm is None:
            self._llm = create_provider("hermes")
        return self._llm

    async def plan(self, context: AgentContext) -> list[dict[str, Any]]:
        return [
            {"step": "organize_findings", "tool": "analysis", "params": {"target": context.target}},
            {"step": "cvss_scoring", "tool": "cvss", "params": {}},
            {"step": "executive_summary", "tool": "llm", "params": {"target": context.target}},
            {"step": "technical_details", "tool": "llm", "params": {"target": context.target}},
            {"step": "remediation_plan", "tool": "llm", "params": {"target": context.target}},
            {"step": "assemble_report", "tool": "assembly", "params": {"target": context.target}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        target = context.target
        all_findings = context.metadata.get("all_findings", [])
        report_data: dict[str, Any] = {
            "target": target,
            "session_id": context.session_id,
            "executive_summary": "",
            "scope": {},
            "findings_by_severity": {},
            "technical_details": {},
            "remediation_plan": {},
            "cvss_scores": {},
            "appendix": {},
        }

        for step in plan:
            tool = step.get("tool", "")
            try:
                if tool == "analysis":
                    await self._organize_findings(report_data, all_findings)

                elif tool == "cvss":
                    self._calculate_cvss(report_data, all_findings)

                elif tool == "llm":
                    if step["step"] == "executive_summary":
                        report_data["executive_summary"] = await self._generate_executive_summary(
                            target, report_data
                        )
                    elif step["step"] == "technical_details":
                        report_data["technical_details"] = await self._generate_technical_details(
                            target, report_data, all_findings
                        )
                    elif step["step"] == "remediation_plan":
                        report_data["remediation_plan"] = await self._generate_remediation_plan(
                            target, report_data
                        )

                elif tool == "assembly":
                    report_data["scope"] = {
                        "target": target,
                        "session_id": context.session_id,
                        "agents_executed": context.metadata.get("agents_executed", []),
                        "duration": context.metadata.get("total_duration", 0),
                    }

            except Exception as e:
                logger.warning("Report step %s failed: %s", step.get("step"), e)

        return [{"report_data": report_data, "findings": all_findings}]

    # ── Organize Findings ───────────────────────────────────────────────

    async def _organize_findings(self, report_data: dict, findings: list[Finding]) -> None:
        """Organize findings by severity and source agent."""
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

        organized: dict[str, list[dict]] = {
            "critical": [],
            "high": [],
            "medium": [],
            "low": [],
            "info": [],
        }

        for finding in findings:
            if not finding.title or finding.title == "Findings Validation Summary":
                continue
            severity = finding.severity.lower() if finding.severity else "info"
            if severity not in organized:
                severity = "info"

            organized[severity].append({
                "title": finding.title,
                "description": finding.description,
                "severity": finding.severity,
                "cwe": getattr(finding, 'cwe', 'N/A'),
                "tool_name": getattr(finding, 'tool_name', ''),
                "target": getattr(finding, 'target', ''),
                "evidence": getattr(finding, 'evidence', ''),
                "reproduction": getattr(finding, 'reproduction', ''),
                "impact": getattr(finding, 'impact', ''),
                "patch": getattr(finding, 'patch', ''),
                "metadata": getattr(finding, 'metadata', {}),
            })

        report_data["findings_by_severity"] = organized
        report_data["summary_counts"] = {
            "total": sum(len(v) for v in organized.values()),
            "critical": len(organized["critical"]),
            "high": len(organized["high"]),
            "medium": len(organized["medium"]),
            "low": len(organized["low"]),
            "info": len(organized["info"]),
        }

    # ── CVSS Scoring ────────────────────────────────────────────────────

    def _calculate_cvss(self, report_data: dict, findings: list[Finding]) -> None:
        """Calculate CVSS 4.0 scores for all findings."""
        scores = {}
        for finding in findings:
            if not finding.title or finding.title == "Findings Validation Summary":
                continue
            score = CVSS4Calculator.calculate(
                finding.severity if finding.severity else "info"
            )
            scores[finding.title] = {
                **score,
                "cwe": getattr(finding, 'cwe', 'N/A'),
            }

        report_data["cvss_scores"] = scores

    # ── Executive Summary ───────────────────────────────────────────────

    async def _generate_executive_summary(
        self, target: str, report_data: dict
    ) -> dict[str, Any]:
        """Generate executive summary using LLM."""
        llm = await self._get_llm()
        counts = report_data.get("summary_counts", {})

        prompt = f"""Generate an executive summary for a penetration test report.

Target: {target}
Findings Summary:
- Total Findings: {counts.get('total', 0)}
- Critical: {counts.get('critical', 0)}
- High: {counts.get('high', 0)}
- Medium: {counts.get('medium', 0)}
- Low: {counts.get('low', 0)}
- Informational: {counts.get('info', 0)}

Return ONLY valid JSON:
{{
  "title": "Penetration Test Report — {target}",
  "overview": "2-3 paragraph executive summary of findings",
  "risk_level": "Critical|High|Medium|Low",
  "key_findings_bullets": ["bullet1", "bullet2", "bullet3"],
  "scope_summary": "description of what was tested",
  "methodology": "description of testing methodology used",
  "recommendations_overview": "high-level recommendations paragraph"
}}
"""

        try:
            response = await llm.chat([
                LLMMessage(role="system", content="You are a senior cybersecurity report author. Return only valid JSON."),
                LLMMessage(role="user", content=prompt),
            ])

            result = json.loads(response.content.strip())
            return result

        except Exception as e:
            logger.warning("LLM executive summary failed: %s", e)
            return {
                "title": f"Penetration Test Report — {target}",
                "overview": "Assessment completed. See technical details.",
                "risk_level": "Medium",
                "key_findings_bullets": ["Assessment completed"],
                "scope_summary": f"Target: {target}",
                "methodology": "Automated security assessment via FelconSec AI platform",
                "recommendations_overview": "Address findings by severity priority.",
            }

    # ── Technical Details ───────────────────────────────────────────────

    async def _generate_technical_details(
        self, target: str, report_data: dict, findings: list[Finding]
    ) -> dict[str, Any]:
        """Generate technical details section."""
        llm = await self._get_llm()
        organized = report_data.get("findings_by_severity", {})

        # Build a simplified findings list for the LLM
        findings_short = []
        for sev in ["critical", "high", "medium", "low", "info"]:
            for f in organized.get(sev, []):
                findings_short.append({
                    "title": f["title"],
                    "description": f["description"],
                    "severity": f["severity"],
                    "cwe": f.get("cwe", "N/A"),
                    "impact": f.get("impact", ""),
                    "patch": f.get("patch", ""),
                })

        prompt = f"""Create the technical findings section of a penetration test report.

Target: {target}
Findings: {json.dumps(findings_short, indent=2)}

Return ONLY valid JSON:
{{
  "findings_analysis": "Analysis of the vulnerability landscape observed",
  "attack_chain": "description of how findings could be chained for maximum impact",
  "detailed_findings": [
    {{
      "title": "finding title",
      "technical_description": "deep technical explanation",
      "cvss_vector": "CVSS:4.0/AV:N/AC:L/...",
      "cwe": "CWE-ID",
      "evidence": "specific evidence observed",
      "reproduction_steps": "step by step reproduction",
      "impact_analysis": "business and technical impact",
      "remediation": "specific fix instructions"
    }}
  ]
}}
"""

        try:
            response = await llm.chat([
                LLMMessage(role="system", content="You are a senior technical security writer. Return only valid JSON."),
                LLMMessage(role="user", content=prompt),
            ])

            result = json.loads(response.content.strip())
            return result

        except Exception as e:
            logger.warning("LLM technical details failed: %s", e)
            return {
                "findings_analysis": "See findings by severity section.",
                "attack_chain": "Not generated.",
                "detailed_findings": [],
            }

    # ── Remediation Plan ────────────────────────────────────────────────

    async def _generate_remediation_plan(
        self, target: str, report_data: dict
    ) -> dict[str, Any]:
        """Generate prioritized remediation plan."""
        llm = await self._get_llm()
        counts = report_data.get("summary_counts", {})

        prompt = f"""Create a prioritized remediation plan for a penetration test.

Target: {target}
Severity Breakdown:
- Critical: {counts.get('critical', 0)}
- High: {counts.get('high', 0)}
- Medium: {counts.get('medium', 0)}
- Low: {counts.get('low', 0)}

Return ONLY valid JSON:
{{
  "immediate_actions": ["action1", "action2"],
  "short_term": ["item1", "item2"],
  "long_term": ["item1", "item2"],
  "timeline": {{
    "critical": "48 hours",
    "high": "1 week",
    "medium": "2 weeks",
    "low": "1 month"
  }},
  "strategic_recommendations": ["recommendation1", "recommendation2"]
}}
"""

        try:
            response = await llm.chat([
                LLMMessage(role="system", content="You are a senior security remediation consultant. Return only valid JSON."),
                LLMMessage(role="user", content=prompt),
            ])

            result = json.loads(response.content.strip())
            return result

        except Exception as e:
            logger.warning("LLM remediation plan failed: %s", e)
            return {
                "immediate_actions": ["Patch critical vulnerabilities immediately"],
                "short_term": ["Address high-severity findings within 1 week"],
                "long_term": ["Implement security hardening program"],
                "timeline": {
                    "critical": "48 hours",
                    "high": "1 week",
                    "medium": "2 weeks",
                    "low": "1 month",
                },
                "strategic_recommendations": ["Implement SDLC security gates"],
            }

    # ── Assembly ────────────────────────────────────────────────────────

    async def assemble_report(
        self, report_data: dict
    ) -> dict[str, Any]:
        """Assemble the final report structure with all sections."""
        cvss = report_data.get("cvss_scores", {})
        cvss_list = [
            {"finding": title, **scores}
            for title, scores in cvss.items()
        ]
        cvss_list.sort(key=lambda x: x.get("base_score", 0), reverse=True)

        return {
            "metadata": {
                "report_type": "penetration_test",
                "platform": "FelconSec AI",
                "version": "1.0.0",
            },
            "executive_summary": report_data.get("executive_summary", {}),
            "scope": report_data.get("scope", {}),
            "findings_summary": report_data.get("summary_counts", {}),
            "findings_by_severity": report_data.get("findings_by_severity", {}),
            "technical_details": report_data.get("technical_details", {}),
            "cvss_scoring": cvss_list,
            "remediation_plan": report_data.get("remediation_plan", {}),
            "appendix": {
                "tools_used": list(set(
                    f.get("tool_name", "") for sev in
                    report_data.get("findings_by_severity", {}).values()
                    for f in sev
                )),
            },
        }

    async def validate(self, result: AgentResult) -> bool:
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        rdata = result.metadata.get("report_data", {})
        final = await self.assemble_report(rdata)
        return final
