"""ReporterAgent — Comprehensive pentest report generator.
Takes all findings from previous phases, generates CVSS 4.0 scores,
produces structured Markdown + HTML reports with executive summary,
methodology, findings, and recommendations."""
from __future__ import annotations

import json
import logging
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..providers.base import LLMProvider
from ..tools.runner import ToolRunner

logger = logging.getLogger(__name__)

REPORT_SYSTEM = """You are a Senior Penetration Testing Report Writer. Your job:
1. Synthesize findings from all testing phases into a professional report
2. Score each finding with CVSS 4.0 (not 3.x)
3. Generate executive summary, detailed methodology, findings, and remediation plan
4. Prioritize findings by business risk, not just technical severity
5. Write clear, actionable remediation guidance

CVSS 4.0 SCORING GUIDE:
- Critical (9.0-10.0): Full system compromise, data breach, RCE
- High (7.0-8.9): Significant impact, partial data exposure, privilege escalation
- Medium (4.0-6.9): Limited impact, requires specific conditions
- Low (0.1-3.9): Information disclosure, minor misconfiguration
- Info (0.0): No direct security impact, best practice recommendation

REPORT STRUCTURE:
1. Executive Summary (1 page max)
   - Scope, objectives, timeline
   - Risk posture assessment
   - Top 3 critical findings with business impact
2. Methodology
   - Testing phases performed
   - Tools used
   - Scope limitations
3. Findings Summary Table
   - Sorted by severity
   - Count by severity level
4. Detailed Findings
   - Each finding with: Title, Severity, CVSS Vector, CWE, Description,
     Steps to Reproduce, Impact, Remediation
5. Remediation Roadmap
   - Quick wins (immediate)
   - Short-term (30 days)
   - Long-term (90 days)
6. Appendices
   - Tool output summaries
   - Asset inventory
   - Testing timeline"""

HTML_TEMPLATE = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Pentest Report - {target}</title>
    <style>
        :root {{
            --bg-dark: #0d1117;
            --bg-card: #161b22;
            --text-primary: #c9d1d9;
            --text-secondary: #8b949e;
            --accent-blue: #58a6ff;
            --accent-green: #3fb950;
            --accent-orange: #d29922;
            --accent-red: #f85149;
            --border: #30363d;
        }}
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Helvetica, Arial, sans-serif;
            background: var(--bg-dark);
            color: var(--text-primary);
            line-height: 1.6;
            padding: 2rem;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        h1 {{ color: var(--accent-blue); font-size: 2rem; margin-bottom: 0.5rem; border-bottom: 2px solid var(--border); padding-bottom: 0.5rem; }}
        h2 {{ color: var(--accent-blue); font-size: 1.5rem; margin: 2rem 0 1rem; }}
        h3 {{ color: var(--text-primary); font-size: 1.2rem; margin: 1rem 0 0.5rem; }}
        .meta {{ color: var(--text-secondary); margin-bottom: 2rem; font-size: 0.9rem; }}
        .summary-card {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 1.5rem;
            margin: 1rem 0;
        }}
        .severity-badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 4px;
            font-size: 0.75rem;
            font-weight: 600;
            text-transform: uppercase;
        }}
        .severity-critical {{ background: #da3633; color: white; }}
        .severity-high {{ background: #d29922; color: black; }}
        .severity-medium {{ background: #1f6feb; color: white; }}
        .severity-low {{ background: #3fb950; color: black; }}
        .severity-info {{ background: #30363d; color: var(--text-secondary); }}
        table {{ width: 100%; border-collapse: collapse; margin: 1rem 0; }}
        th, td {{ padding: 0.75rem; text-align: left; border-bottom: 1px solid var(--border); }}
        th {{ background: var(--bg-card); color: var(--accent-blue); font-weight: 600; }}
        tr:hover {{ background: rgba(88, 166, 255, 0.05); }}
        pre {{
            background: var(--bg-card);
            border: 1px solid var(--border);
            border-radius: 6px;
            padding: 1rem;
            overflow-x: auto;
            font-size: 0.85rem;
            margin: 0.5rem 0;
        }}
        code {{ color: var(--accent-green); font-family: 'SFMono-Regular', Consolas, monospace; }}
        .finding {{ border: 1px solid var(--border); border-radius: 8px; margin: 1rem 0; padding: 1.5rem; background: var(--bg-card); }}
        .finding-header {{ display: flex; align-items: center; gap: 0.75rem; margin-bottom: 1rem; }}
        .finding-header h3 {{ margin: 0; }}
        .cvss {{ color: var(--accent-orange); font-weight: 600; }}
        .remediation {{ background: rgba(63, 185, 80, 0.1); border-left: 3px solid var(--accent-green); padding: 0.75rem 1rem; margin-top: 0.75rem; border-radius: 0 6px 6px 0; }}
        .toc {{ background: var(--bg-card); border: 1px solid var(--border); border-radius: 8px; padding: 1.5rem; margin: 1rem 0; }}
        .toc a {{ color: var(--accent-blue); text-decoration: none; }}
        .toc a:hover {{ text-decoration: underline; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin: 1rem 0; }}
        .stat {{ background: var(--bg-card); border: 1px solid var(--border); border-radius: 8px; padding: 1rem; text-align: center; }}
        .stat-value {{ font-size: 2rem; font-weight: 700; }}
        .stat-label {{ color: var(--text-secondary); font-size: 0.85rem; text-transform: uppercase; }}
        @media print {{
            body {{ background: white; color: black; padding: 0; }}
            .finding {{ border-color: #ccc; }}
            pre {{ background: #f5f5f5; border-color: #ccc; }}
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 Penetration Test Report</h1>
        <div class="meta">
            <strong>Target:</strong> {target} | 
            <strong>Date:</strong> {date} | 
            <strong>Session:</strong> {session_id} |
            <strong>Classification:</strong> CONFIDENTIAL
        </div>

        <div class="toc">
            <h3>Table of Contents</h3>
            <ol>
                <li><a href="#executive">Executive Summary</a></li>
                <li><a href="#methodology">Methodology</a></li>
                <li><a href="#summary">Findings Summary</a></li>
                <li><a href="#findings">Detailed Findings</a></li>
                <li><a href="#remediation">Remediation Roadmap</a></li>
            </ol>
        </div>

        <div class="stats">
            {stats_html}
        </div>

        <h2 id="executive">1. Executive Summary</h2>
        <div class="summary-card">{executive_summary}</div>

        <h2 id="methodology">2. Methodology</h2>
        <div class="summary-card">{methodology}</div>

        <h2 id="summary">3. Findings Summary</h2>
        <div class="summary-card">{summary_table}</div>

        <h2 id="findings">4. Detailed Findings</h2>
        {findings_html}

        <h2 id="remediation">5. Remediation Roadmap</h2>
        <div class="summary-card">{remediation_roadmap}</div>
    </div>
</body>
</html>"""


class ReporterAgent:
    """Generates comprehensive pentest reports from all phase findings."""

    def __init__(self, provider: LLMProvider, tool_runner: ToolRunner | None = None):
        self.provider = provider
        self.tools = tool_runner  # Optional for reporter

    async def _score_cvss(self, finding: dict, target: str) -> dict[str, Any]:
        """Use AI to compute CVSS 4.0 score for a finding."""
        result = await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Compute a CVSS 4.0 score for this finding. Return ONLY valid JSON with these fields:\n"
                f'{{"score": float, "vector": "CVSS:4.0/...", "severity": "critical|high|medium|low|info", '
                f'"cwe": "CWE-XXX", "rationale": "brief explanation"}}\n\n'
                f"Finding: {finding.get('title', 'N/A')}\n"
                f"Description: {finding.get('description', '')[:500]}\n"
                f"Evidence: {finding.get('evidence', '')[:300]}\n"
                f"Current severity: {finding.get('severity', 'medium')}\n"
                f"Tool: {finding.get('tool', 'unknown')}"
            )}],
            system_prompt="You are a CVSS 4.0 scoring expert. Return ONLY valid JSON, no other text.",
        )

        try:
            # Extract JSON from response
            text = result.strip()
            # Find JSON block
            start = text.find("{")
            end = text.rfind("}") + 1
            if start >= 0 and end > start:
                score_data = json.loads(text[start:end])
                return score_data
        except (json.JSONDecodeError, ValueError):
            pass

        # Fallback scoring based on severity
        fallback_scores = {
            "critical": {"score": 9.5, "severity": "critical", "cwe": "CWE-0"},
            "high": {"score": 7.5, "severity": "high", "cwe": "CWE-0"},
            "medium": {"score": 5.0, "severity": "medium", "cwe": "CWE-0"},
            "low": {"score": 2.5, "severity": "low", "cwe": "CWE-0"},
            "info": {"score": 0.0, "severity": "info", "cwe": "CWE-0"},
        }
        return fallback_scores.get(finding.get("severity", "medium"), fallback_scores["medium"])

    async def _generate_executive_summary(self, target: str,
                                           findings: list[dict],
                                           phase_results: dict) -> str:
        """Generate executive summary of the pentest."""
        severity_counts = {}
        for f in findings:
            sev = f.get("severity", "info")
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        findings_brief = "\n".join(
            f"[{f.get('severity', 'info').upper()}] {f.get('title', 'N/A')}"
            for f in findings[:30]
        )

        return await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Write an executive summary for a penetration test of {target}.\n\n"
                f"Findings breakdown:\n"
                f"- Critical: {severity_counts.get('critical', 0)}\n"
                f"- High: {severity_counts.get('high', 0)}\n"
                f"- Medium: {severity_counts.get('medium', 0)}\n"
                f"- Low: {severity_counts.get('low', 0)}\n"
                f"- Info: {severity_counts.get('info', 0)}\n"
                f"Total: {len(findings)} findings\n\n"
                f"Phases performed: {', '.join(phase_results.keys())}\n\n"
                f"Top findings:\n{findings_brief}\n\n"
                f"Write a concise 1-paragraph executive summary suitable for C-suite. "
                f"Focus on business risk, not technical details."
            )}],
            system_prompt=REPORT_SYSTEM,
        )

    async def _generate_methodology(self, phase_results: dict) -> str:
        """Generate methodology section."""
        return await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Write a methodology section for a penetration test report.\n"
                f"Phases performed: {', '.join(phase_results.keys())}\n"
                f"For each phase, describe:\n"
                f"1. What was tested\n"
                f"2. Tools used\n"
                f"3. Approach (black-box, grey-box, etc.)\n"
                f"4. Scope limitations\n"
                f"Be specific about the tools: Playwright, curl, semgrep, mitmproxy, nmap, nuclei, etc."
            )}],
            system_prompt=REPORT_SYSTEM,
        )

    async def _generate_remediation_roadmap(self, findings: list[dict]) -> str:
        """Generate remediation roadmap prioritized by timeline."""
        return await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Create a remediation roadmap for these pentest findings.\n"
                f"Categorize into:\n"
                f"1. **Immediate** (fix today): Critical/High findings\n"
                f"2. **Short-term** (30 days): Medium findings\n"
                f"3. **Long-term** (90 days): Low findings and improvements\n\n"
                f"Findings:\n" +
                "\n".join(
                    f"- [{f.get('severity', 'info').upper()}] {f.get('title', 'N/A')}: "
                    f"{f.get('remediation', 'Review and remediate')[:100]}"
                    for f in findings[:30]
                )
            )}],
            system_prompt=REPORT_SYSTEM,
        )

    # ── HTML Generation ─────────────────────────────────────────────

    def _generate_findings_html(self, findings: list[dict]) -> str:
        """Generate HTML for detailed findings."""
        html_parts = []
        for i, f in enumerate(findings, 1):
            severity = f.get("severity", "info")
            title = f.get("title", "Untitled Finding")
            cvss_score = f.get("cvss_score", "N/A")
            cvss_vector = f.get("cvss_vector", "")
            cwe = f.get("cwe", "")
            description = f.get("description", f.get("message", ""))
            evidence = f.get("evidence", "")
            code_snippet = f.get("code_snippet", "")
            file_path = f.get("file", "")
            line = f.get("line", "")
            url = f.get("url", f.get("endpoint", ""))
            remediation = f.get("remediation", "Review and remediate per security best practices.")

            location = ""
            if file_path:
                location = f"<code>{file_path}" + (f":{line}" if line else "") + "</code>"
            elif url:
                location = f"<code>{url}</code>"

            html_parts.append(f"""
            <div class="finding">
                <div class="finding-header">
                    <span class="severity-badge severity-{severity}">{severity}</span>
                    <h3>F-{i}: {title}</h3>
                </div>
                <table>
                    <tr><td><strong>CVSS 4.0 Score</strong></td><td class="cvss">{cvss_score} <span style="color: var(--text-secondary); font-size: 0.8rem;">{cvss_vector}</span></td></tr>
                    <tr><td><strong>CWE</strong></td><td>{cwe}</td></tr>
                    <tr><td><strong>Location</strong></td><td>{location}</td></tr>
                    <tr><td><strong>Tool</strong></td><td>{f.get('tool', 'N/A')}</td></tr>
                    <tr><td><strong>Phase</strong></td><td>{f.get('phase', 'N/A')}</td></tr>
                </table>
                <p><strong>Description:</strong> {description[:500]}</p>
                <p><strong>Evidence:</strong></p>
                <pre>{evidence[:1000]}</pre>
                {"<p><strong>Code:</strong></p><pre><code>" + code_snippet[:500] + "</code></pre>" if code_snippet else ""}
                <div class="remediation">
                    <strong>Remediation:</strong> {remediation}
                </div>
            </div>
            """)
        return "\n".join(html_parts)

    def _generate_stats_html(self, findings: list[dict]) -> str:
        """Generate stats cards for the report."""
        counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
        for f in findings:
            sev = f.get("severity", "info")
            counts[sev] = counts.get(sev, 0) + 1

        cards = []
        colors = {
            "critical": "#da3633",
            "high": "#d29922",
            "medium": "#1f6feb",
            "low": "#3fb950",
            "info": "#8b949e",
        }
        for sev, count in counts.items():
            cards.append(f"""
            <div class="stat">
                <div class="stat-value" style="color: {colors[sev]}">{count}</div>
                <div class="stat-label">{sev}</div>
            </div>
            """)
        cards.append(f"""
        <div class="stat">
            <div class="stat-value" style="color: var(--accent-blue)">{len(findings)}</div>
            <div class="stat-label">Total</div>
        </div>
        """)
        return "\n".join(cards)

    def _generate_summary_table(self, findings: list[dict]) -> str:
        """Generate Markdown findings summary table."""
        rows = []
        for i, f in enumerate(findings, 1):
            sev = f.get("severity", "info")
            title = f.get("title", "N/A")
            cvss = f.get("cvss_score", "N/A")
            cwe = f.get("cwe", "")
            rows.append(f"| F-{i} | {sev.upper()} | {title[:60]} | {cvss} | {cwe} |")

        header = "| ID | Severity | Title | CVSS | CWE |\n|---|---|---|---|---|"
        return header + "\n" + "\n".join(rows)

    # ── Main Runner ─────────────────────────────────────────────────

    async def run(self, target: str, session_id: str,
                  all_findings: list[dict[str, Any]] | None = None,
                  phase_results: dict[str, Any] | None = None,
                  output_dir: str | None = None,
                  **kwargs) -> dict[str, Any]:
        """Generate comprehensive pentest report.

        Args:
            target: Target domain/URL
            session_id: Unique session identifier
            all_findings: All findings from previous phases
            phase_results: Dict of phase_name -> result from each agent
            output_dir: Directory to save reports. Defaults to /tmp/penkimi/{session_id}
        """
        logger.info("reporter_agent start: %s session=%s", target, session_id)

        findings = all_findings or []
        phases = phase_results or {}
        out_dir = Path(output_dir or f"/tmp/penkimi/{session_id}")
        out_dir.mkdir(parents=True, exist_ok=True)

        reports = []

        # Score CVSS 4.0 for all findings
        scored_findings = []
        for finding in findings[:50]:  # Limit to prevent excessive LLM calls
            cvss_data = await self._score_cvss(finding, target)
            finding["cvss_score"] = cvss_data.get("score", 0)
            finding["cvss_vector"] = cvss_data.get("vector", "")
            finding["cwe"] = cvss_data.get("cwe", finding.get("cwe", ""))
            if "severity" not in cvss_data or not cvss_data.get("severity"):
                cvss_data["severity"] = finding.get("severity", "info")
            # Update severity based on CVSS score
            score = cvss_data.get("score", 0)
            if score >= 9.0:
                finding["severity"] = "critical"
            elif score >= 7.0:
                finding["severity"] = "high"
            elif score >= 4.0:
                finding["severity"] = "medium"
            elif score > 0:
                finding["severity"] = "low"
            scored_findings.append(finding)

        # Sort by CVSS score descending
        scored_findings.sort(key=lambda f: f.get("cvss_score", 0), reverse=True)

        # Generate report sections
        executive_summary = await self._generate_executive_summary(target, scored_findings, phases)
        methodology = await self._generate_methodology(phases)
        summary_table = self._generate_summary_table(scored_findings)
        findings_html = self._generate_findings_html(scored_findings)
        stats_html = self._generate_stats_html(scored_findings)
        remediation_roadmap = await self._generate_remediation_roadmap(scored_findings)

        # Generate individual finding reports (HackerOne format)
        for finding in scored_findings[:15]:
            if finding.get("severity") in ("critical", "high", "medium"):
                report = await self.provider.structured_chat(
                    messages=[{"role": "user", "content": (
                        f"Generate a HackerOne-format vulnerability report for:\n\n"
                        f"Target: {target}\n"
                        f"Title: {finding.get('title', 'N/A')}\n"
                        f"Severity: {finding.get('severity', 'N/A')}\n"
                        f"CVSS: {finding.get('cvss_score', 'N/A')} ({finding.get('cvss_vector', '')})\n"
                        f"CWE: {finding.get('cwe', 'N/A')}\n"
                        f"Evidence: {finding.get('evidence', '')[:500]}\n"
                        f"Details: {finding.get('description', finding.get('message', ''))[:500]}\n"
                        f"Tool: {finding.get('tool', 'N/A')}\n\n"
                        f"Follow HackerOne report format with: Summary, Severity, Steps to Reproduce, Impact, Remediation."
                    )}],
                    system_prompt=REPORT_SYSTEM,
                )
                reports.append({
                    "title": finding.get("title", "Untitled"),
                    "severity": finding.get("severity", "info"),
                    "cvss": finding.get("cvss_score", 0),
                    "body": report,
                })

        # ── Save Markdown Report ────────────────────────────────────
        md_path = out_dir / "pentest_report.md"
        md_content = f"""# Penetration Test Report — {target}

**Date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}
**Session:** {session_id}
**Classification:** CONFIDENTIAL

---

## Executive Summary

{executive_summary}

---

## Methodology

{methodology}

---

## Findings Summary

{summary_table}

---

## Detailed Findings

"""
        for i, f in enumerate(scored_findings, 1):
            md_content += f"""### F-{i}: {f.get('title', 'N/A')}

| Field | Value |
|---|---|
| Severity | {f.get('severity', 'info').upper()} |
| CVSS 4.0 | {f.get('cvss_score', 'N/A')} |
| Vector | {f.get('cvss_vector', '')} |
| CWE | {f.get('cwe', 'N/A')} |
| Tool | {f.get('tool', 'N/A')} |
| Phase | {f.get('phase', 'N/A')} |

**Description:** {f.get('description', f.get('message', 'N/A'))[:500]}

**Evidence:**
```
{f.get('evidence', 'N/A')[:1000]}
```

{"**Code:** `" + f.get('code_snippet', '')[:500] + "`" if f.get('code_snippet') else ""}

**Remediation:** {f.get('remediation', 'Review and remediate per security best practices.')}

---

"""

        md_content += f"""
## Remediation Roadmap

{remediation_roadmap}

---

## Appendix: Phase Results

| Phase | Findings | Status |
|---|---|---|
"""
        for phase_name, phase_data in phases.items():
            phase_findings = 0
            if isinstance(phase_data, dict):
                phase_findings = len(phase_data.get("findings", []))
            elif isinstance(phase_data, list):
                phase_findings = len(phase_data)
            md_content += f"| {phase_name} | {phase_findings} | Completed |\n"

        md_content += f"""
---

*Report generated by Shannon Pentest Engine*
*Session: {session_id} | Target: {target}*
"""
        md_path.write_text(md_content)
        logger.info("Markdown report saved: %s", md_path)

        # ── Save HTML Report ────────────────────────────────────────
        html_path = out_dir / "pentest_report.html"
        html_content = HTML_TEMPLATE.format(
            target=target,
            date=datetime.now(timezone.utc).strftime("%Y-%m-%d"),
            session_id=session_id,
            executive_summary=executive_summary,
            methodology=methodology,
            summary_table=summary_table,
            findings_html=findings_html,
            stats_html=stats_html,
            remediation_roadmap=remediation_roadmap,
        )
        html_path.write_text(html_content)
        logger.info("HTML report saved: %s", html_path)

        # ── Save raw findings JSON ──────────────────────────────────
        json_path = out_dir / "findings.json"
        json_path.write_text(json.dumps({
            "target": target,
            "session_id": session_id,
            "date": datetime.now(timezone.utc).isoformat(),
            "total_findings": len(scored_findings),
            "severity_breakdown": {
                sev: sum(1 for f in scored_findings if f.get("severity") == sev)
                for sev in ["critical", "high", "medium", "low", "info"]
            },
            "findings": scored_findings,
        }, indent=2, default=str))
        logger.info("JSON findings saved: %s", json_path)

        # ── Save individual reports ─────────────────────────────────
        reports_dir = out_dir / "reports"
        reports_dir.mkdir(exist_ok=True)
        for report in reports:
            safe_title = report["title"].replace("/", "_").replace(" ", "_")[:50]
            report_path = reports_dir / f"{safe_title}.md"
            report_path.write_text(report["body"])

        return {
            "agent": "reporter",
            "report_path": str(md_path),
            "html_path": str(html_path),
            "json_path": str(json_path),
            "reports_dir": str(reports_dir),
            "finding_count": len(scored_findings),
            "severity_breakdown": {
                sev: sum(1 for f in scored_findings if f.get("severity") == sev)
                for sev in ["critical", "high", "medium", "low", "info"]
            },
            "reports": reports,
            "executive_summary": executive_summary,
            "summary": f"Report generated for {target}: {len(scored_findings)} findings across {len(phases)} phases.",
        }
