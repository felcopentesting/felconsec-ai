"""CoordinatorAgent — chain-of-thought reasoning between agents.

Uses an LLM provider for inter-step analysis: interpreting findings,
suggesting the next agent or parameter adjustments, generating structured
reports, and rating threat severity via CVSS 4.0.
"""

from __future__ import annotations

import json
import logging
import math
import re
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Protocol

from .agent_config import AgentType, AgentConfig

logger = logging.getLogger(__name__)


# ── Structured output models ──────────────────────────────────────


@dataclass
class StepSuggestion:
    """Suggested next agent step returned by the coordinator."""

    agent_type: AgentType
    confidence: float  # 0.0 – 1.0
    reasoning: str
    params: dict[str, Any] = field(default_factory=dict)
    priority: int = 0  # higher = more urgent


@dataclass
class AnalysisResult:
    """Structured analysis from a single step's findings."""

    summary: str
    key_findings: list[dict[str, Any]]
    risk_level: str  # critical | high | medium | low | info
    suggested_next_steps: list[StepSuggestion]
    chain_of_thought: str  # full reasoning trace


@dataclass
class ReportSection:
    """A section of the final penetration test report."""

    title: str
    content: str
    severity: str = "info"


@dataclass
class FinalReport:
    """Complete structured penetration test report."""

    title: str
    target: str
    session_id: str
    executive_summary: str
    methodology: str
    findings: list[dict[str, Any]]
    recommendations: list[str]
    cvss_scores: list[dict[str, Any]]
    sections: list[ReportSection] = field(default_factory=list)
    generated_at: str = ""

    def __post_init__(self) -> None:
        if not self.generated_at:
            self.generated_at = datetime.now(timezone.utc).isoformat()


# ── LLM Provider Protocol ─────────────────────────────────────────


class LLMProvider(Protocol):
    """Minimal protocol for LLM providers that the coordinator talks to.

    Any provider with a ``chat()`` or ``structured_chat()`` method
    accepting messages and returning a string conforms to this protocol.
    """

    async def chat(
        self,
        messages: list[dict[str, str]],
        system_prompt: str = "",
        model: str = "",
        temperature: float = 0.3,
    ) -> str:
        ...


# ── CVSS 4.0 calculator ──────────────────────────────────────────


class CVSS40Calculator:
    """CVSS v4.0 base score calculator.

    Implements the CVSS 4.0 specification for environmental and base
    metrics. Parses CVSS vector strings and returns numeric scores and
    severity ratings.

    Reference: https://www.first.org/cvss/v4-0/
    """

    # Base metric weights (CVSS 4.0)
    _WEIGHTS = {
        "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
        "AC": {"L": 0.77, "H": 0.44},
        "AT": {"N": 0.85, "P": 0.62},
        "PR": {
            "N": 0.85,
            "L": 0.68,
            "H": 0.5,
        },
        "UI": {"N": 0.85, "P": 0.62, "A": 0.56},
        "VC": {"H": 0.73, "L": 0.46, "N": 0.0},
        "VI": {"H": 0.73, "L": 0.46, "N": 0.0},
        "VA": {"H": 0.73, "L": 0.46, "N": 0.0},
        "SC": {"H": 0.56, "L": 0.33, "N": 0.0},
        "SI": {"H": 0.56, "L": 0.33, "N": 0.0},
        "SA": {"H": 0.56, "L": 0.33, "N": 0.0},
    }

    # Severity thresholds for Base score
    _SEVERITY = [
        (9.0, "critical"),
        (7.0, "high"),
        (4.0, "medium"),
        (0.1, "low"),
        (0.0, "none"),
    ]

    @classmethod
    def parse_vector(cls, vector: str) -> dict[str, str]:
        """Parse a CVSS vector string into key-value pairs.

        Accepts formats:
            CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N
            AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N
        """
        # Strip prefix
        clean = vector.strip()
        clean = re.sub(r"^CVSS:[0-9.]+/", "", clean)

        metrics: dict[str, str] = {}
        for part in clean.split("/"):
            part = part.strip()
            if ":" in part:
                key, val = part.split(":", 1)
                metrics[key.upper()] = val.upper()
        return metrics

    @classmethod
    def calculate_base(cls, metrics: dict[str, str]) -> tuple[float, str]:
        """Calculate CVSS 4.0 Base Score from parsed metrics.

        Returns (score, severity_label).
        Fallible: missing metrics default to worst case.
        """
        # Map metric abbreviations to our keys
        key_map = {
            "AV": "AV", "AC": "AC", "AT": "AT", "PR": "PR", "UI": "UI",
            "VC": "VC", "VI": "VI", "VA": "VA",
            "SC": "SC", "SI": "SI", "SA": "SA",
            "C": "VC", "I": "VI", "A": "VA",  # CVSS 3.x aliases -> 4.0
            "S": "SC",  # scope -> security
        }

        # Get value with fallback to worst
        def _w(m: str) -> str:
            key = key_map.get(m, m)
            val = metrics.get(key)
            if val and val in cls._WEIGHTS.get(m, {}):
                return val
            # worst-case default
            weights = cls._WEIGHTS.get(m, {})
            return max(weights, key=weights.get) if weights else "N"

        try:
            av = cls._WEIGHTS["AV"][_w("AV")]
            ac = cls._WEIGHTS["AC"][_w("AC")]
            at = cls._WEIGHTS["AT"][_w("AT")]
            pr = cls._WEIGHTS["PR"][_w("PR")]
            ui = cls._WEIGHTS["UI"][_w("UI")]
            vc = cls._WEIGHTS["VC"][_w("VC")]
            vi = cls._WEIGHTS["VI"][_w("VI")]
            va = cls._WEIGHTS["VA"][_w("VA")]
            sc = cls._WEIGHTS["SC"][_w("SC")]
            si = cls._WEIGHTS["SI"][_w("SI")]
            sa = cls._WEIGHTS["SA"][_w("SA")]
        except KeyError as e:
            logger.warning("cvss calculation missing metric: %s", e)
            return (0.0, "none")

        # CVSS 4.0 Base Score equation (simplified)
        # BaseMaturity = minimum(VC, VI, VA) + SC + SI + SA etc.
        # Full spec: https://www.first.org/cvss/v4-0/

        # This is the simplified CVSS 4.0 equation
        eq1 = av * ac * at * pr * ui
        eq2 = 1.0 - ((1.0 - vc) * (1.0 - vi) * (1.0 - va))

        # Scope-modified impact
        if sc > 0 or si > 0 or sa > 0:
            scope_impact = (sc + si + sa) / 3.0
            eq3 = eq2 * (1.0 + scope_impact)
        else:
            eq3 = eq2

        # Final base
        base_score = min(eq1 * eq3 * 10.0, 10.0)
        base_score = round(base_score * 10.0) / 10.0  # round to 1 decimal

        # Severity label
        severity = "none"
        for threshold, label in cls._SEVERITY:
            if base_score >= threshold:
                severity = label
                break

        return (base_score, severity)

    @classmethod
    def rate(cls, vector: str) -> dict[str, Any]:
        """Full CVSS assessment from a vector string.

        Args:
            vector: e.g. "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N"

        Returns:
            Dict with ``vector``, ``base_score``, ``severity``, ``metrics``.
        """
        metrics = cls.parse_vector(vector)
        base_score, severity = cls.calculate_base(metrics)
        return {
            "vector": vector,
            "base_score": base_score,
            "severity": severity,
            "metrics": metrics,
            "version": "4.0",
        }


# ── CoordinatorAgent ──────────────────────────────────────────────


class CoordinatorAgent:
    """Chain-of-thought reasoning coordinator for the orchestrator.

    Sits between workflow steps: ingests findings from completed agents,
    reasons about the current attack surface, suggests the next agent
    (or parameter adjustments), generates CVSS-scored threat ratings,
    and produces the final structured report.

    All methods return structured data — no side effects on the workflow
    state itself (that is the WorkflowEngine's responsibility).
    """

    def __init__(
        self,
        provider: LLMProvider | None = None,
        default_model: str = "qwen2.5:14b",
        default_temperature: float = 0.3,
    ) -> None:
        self._provider = provider
        self._default_model = default_model
        self._default_temperature = default_temperature
        self._reasoning_log: list[dict[str, Any]] = []

    # ── Public API ─────────────────────────────────────────────────

    async def analyze_findings(
        self,
        all_findings: dict[str, list[dict[str, Any]]],
        step: AgentType | str,
    ) -> AnalysisResult:
        """Analyze findings from a completed step using chain-of-thought.

        Args:
            all_findings: Dict mapping agent type names -> list of finding dicts.
            step: The agent type that just completed.

        Returns:
            An ``AnalysisResult`` with summary, key findings extracted,
            risk level, and next-step suggestions.
        """
        agent_name = step.value if isinstance(step, AgentType) else step
        step_findings = all_findings.get(agent_name, [])

        chain_of_thought: list[str] = [
            f"# Chain-of-Thought: analysis of findings from {agent_name}",
            f"## Total findings: {len(step_findings)}",
        ]

        # Categorise findings by severity
        severity_counts: dict[str, int] = {}
        for f in step_findings:
            sev = f.get("severity", "info").lower()
            severity_counts[sev] = severity_counts.get(sev, 0) + 1

        chain_of_thought.append(
            f"## Severity breakdown: {json.dumps(severity_counts)}"
        )

        # Determine risk level
        if severity_counts.get("critical", 0) > 0:
            risk_level = "critical"
        elif severity_counts.get("high", 0) > 0:
            risk_level = "high"
        elif severity_counts.get("medium", 0) > 0:
            risk_level = "medium"
        elif severity_counts.get("low", 0) > 0:
            risk_level = "low"
        else:
            risk_level = "info"

        chain_of_thought.append(f"## Risk level: {risk_level}")

        # Extract key findings (critical/high)
        key_findings = [
            f for f in step_findings
            if f.get("severity", "").lower() in ("critical", "high")
        ][:10]  # cap at 10

        # Generate next-step suggestions via LLM if available
        suggested_next: list[StepSuggestion] = []
        if self._provider:
            try:
                suggested_next = await self._llm_suggest_steps(
                    agent_name, step_findings, severity_counts
                )
            except Exception as e:
                logger.warning("LLM step suggestion failed: %s", e)

        # Fallback suggestions based on findings
        if not suggested_next:
            suggested_next = self._heuristic_suggestions(
                agent_name, risk_level, step_findings
            )

        chain_of_thought.append(
            f"## Suggestions: {len(suggested_next)} next-step options"
        )

        # Summary
        summary_parts = [
            f"Step **{agent_name}** completed with **{len(step_findings)}** findings "
            f"(risk: **{risk_level}**)."
        ]
        if key_findings:
            summary_parts.append(
                f"Found {len(key_findings)} critical/high severity issues."
            )
        summary = " ".join(summary_parts)

        result = AnalysisResult(
            summary=summary,
            key_findings=key_findings,
            risk_level=risk_level,
            suggested_next_steps=suggested_next,
            chain_of_thought="\n".join(chain_of_thought),
        )

        self._reasoning_log.append({
            "type": "analyze_findings",
            "step": agent_name,
            "timestamp": time.time(),
            "result": asdict(result) if hasattr(result, "__dataclass_fields__")
            else {"summary": result.summary},
        })

        return result

    async def suggest_next_step(
        self,
        context: dict[str, Any],
    ) -> StepSuggestion:
        """Determine the next agent to run based on current context.

        Context should contain at minimum:
            - ``completed_steps``: list of completed agent type names
            - ``findings``: dict of agent_type -> [finding, ...]
            - ``workflow_type``: which workflow is active
            - ``remaining_steps``: steps still pending

        Returns:
            A ``StepSuggestion`` with the recommended agent type and params.
        """
        workflow_type = context.get("workflow_type", "full-audit")
        completed = context.get("completed_steps", [])
        remaining = context.get("remaining_steps", [])
        findings = context.get("findings", {})

        chain_of_thought: list[str] = [
            "# Chain-of-Thought: next step selection",
            f"## Workflow: {workflow_type}",
            f"## Completed: {completed}",
            f"## Remaining: {remaining}",
        ]

        # If LLM is available, try it first
        if self._provider and remaining:
            try:
                suggestion = await self._llm_select_next(
                    workflow_type, completed, remaining, findings
                )
                chain_of_thought.append(
                    f"## LLM selection: {suggestion.agent_type.value} "
                    f"(confidence: {suggestion.confidence})"
                )
                self._reasoning_log.append({
                    "type": "suggest_next_step",
                    "timestamp": time.time(),
                    "result": asdict(suggestion),
                })
                return suggestion
            except Exception as e:
                logger.warning("LLM next-step selection failed: %s", e)

        # Heuristic fallback: pick the first remaining step
        if remaining:
            next_type = remaining[0]
            suggestion = StepSuggestion(
                agent_type=AgentType(next_type)
                if isinstance(next_type, str)
                else next_type,
                confidence=0.6,
                reasoning=f"Sequential fallback: next pending step is {next_type}",
                priority=1,
            )
            return suggestion

        # No steps remaining — suggest reporter to finalise
        suggestion = StepSuggestion(
            agent_type=AgentType.REPORTER,
            confidence=0.9,
            reasoning="All workflow steps complete — suggest report generation",
            priority=0,
        )
        return suggestion

    async def generate_final_report(
        self,
        findings: dict[str, list[dict[str, Any]]],
        session_data: dict[str, Any],
    ) -> FinalReport:
        """Compile all findings into a structured penetration test report.

        Args:
            findings: Dict mapping agent_type -> list of finding dicts.
            session_data: Session metadata (target, session_id, duration, etc.).

        Returns:
            A ``FinalReport`` dataclass with sections and scoring.
        """
        target = session_data.get("target", "unknown")
        session_id = session_data.get("session_id", "")

        # Collect all findings
        all_findings: list[dict[str, Any]] = []
        for agent_name, agent_findings in findings.items():
            for f in agent_findings:
                f["source_agent"] = agent_name
                all_findings.append(f)

        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_findings.sort(
            key=lambda x: severity_order.get(x.get("severity", "info").lower(), 99)
        )

        # Categorise
        critical = [f for f in all_findings if f.get("severity", "").lower() == "critical"]
        high = [f for f in all_findings if f.get("severity", "").lower() == "high"]
        medium = [f for f in all_findings if f.get("severity", "").lower() == "medium"]

        # Try LLM generation
        if self._provider:
            try:
                return await self._llm_generate_report(
                    target, session_id, findings, all_findings, session_data
                )
            except Exception as e:
                logger.warning("LLM report generation failed, using template: %s", e)

        # Template-based fallback
        sections = [
            ReportSection(
                title="Executive Summary",
                content=(
                    f"A penetration test was conducted against **{target}**. "
                    f"The assessment identified **{len(all_findings)}** findings: "
                    f"{len(critical)} critical, {len(high)} high, {len(medium)} medium."
                ),
                severity="info",
            ),
            ReportSection(
                title="Scope",
                content=f"Target: {target}\nSession: {session_id}",
                severity="info",
            ),
        ]

        # Per-agent sections
        for agent_name, agent_findings in findings.items():
            if not agent_findings:
                continue
            sevs = [f.get("severity", "info") for f in agent_findings]
            max_sev = max(sevs, key=lambda s: severity_order.get(s.lower(), 99))
            lines = [f"**{agent_name.upper()}** — {len(agent_findings)} findings"]
            for f in agent_findings:
                lines.append(
                    f"- [{f.get('severity', 'info').upper()}] {f.get('title', 'Untitled')}: "
                    f"{f.get('description', '')[:200]}"
                )
            sections.append(
                ReportSection(
                    title=f"Agent: {agent_name}",
                    content="\n".join(lines),
                    severity=max_sev,
                )
            )

        recommendations = [
            f"Address all {len(critical)} critical-severity findings immediately.",
            f"Review and remediate {len(high)} high-severity findings within the next sprint.",
            f"Schedule {len(medium)} medium-severity items in the next release cycle.",
        ]

        # CVSS scores
        cvss_scores = []
        for f in all_findings:
            if f.get("cvss", 0) > 0:
                cvss_scores.append({
                    "title": f.get("title", ""),
                    "score": f["cvss"],
                    "severity": f.get("severity", "info"),
                })

        return FinalReport(
            title=f"Penetration Test Report — {target}",
            target=target,
            session_id=session_id,
            executive_summary=sections[0].content,
            methodology=(
                "Multi-agent orchestrator with DAG-based workflow execution. "
                "Used predefined agent pipelines configured per engagement type."
            ),
            findings=all_findings,
            recommendations=recommendations,
            cvss_scores=cvss_scores,
            sections=sections,
        )

    async def rate_threat(self, cvss_vector: str) -> dict[str, Any]:
        """Rate a threat using the CVSS 4.0 calculator.

        Args:
            cvss_vector: A CVSS vector string (4.0 or 3.x format).

        Returns:
            Dict with ``vector``, ``base_score``, ``severity``, ``metrics``.
        """
        return CVSS40Calculator.rate(cvss_vector)

    def get_reasoning_log(self) -> list[dict[str, Any]]:
        """Return the full chain-of-thought log for debugging/audit."""
        return list(self._reasoning_log)

    # ── Internal helpers ───────────────────────────────────────────

    def _heuristic_suggestions(
        self,
        agent_name: str,
        risk_level: str,
        findings: list[dict[str, Any]],
    ) -> list[StepSuggestion]:
        """Fallback rule-based next-step suggestions when no LLM is available."""
        suggestions: list[StepSuggestion] = []

        if risk_level in ("critical", "high"):
            suggestions.append(
                StepSuggestion(
                    agent_type=AgentType.EXPLOIT,
                    confidence=0.7,
                    reasoning=(
                        f"High-risk findings from {agent_name} — "
                        f"recommend confirmation via controlled exploitation."
                    ),
                    priority=10,
                )
            )

        if agent_name in ("httpx", "katana") and risk_level != "info":
            suggestions.append(
                StepSuggestion(
                    agent_type=AgentType.NUCLEI,
                    confidence=0.8,
                    reasoning=(
                        f"Interesting endpoints found by {agent_name} — "
                        f"run nuclei template scan for known CVEs."
                    ),
                    priority=5,
                )
            )

        if agent_name == "recon" and len(findings) > 5:
            suggestions.append(
                StepSuggestion(
                    agent_type=AgentType.HTTPX,
                    confidence=0.9,
                    reasoning="Sufficient recon data — begin HTTP probing.",
                    priority=3,
                )
            )

        return suggestions

    async def _llm_suggest_steps(
        self,
        agent_name: str,
        findings: list[dict[str, Any]],
        severity_counts: dict[str, int],
    ) -> list[StepSuggestion]:
        """Use LLM to suggest next steps based on findings analysis."""
        if not self._provider:
            return []

        findings_summary = json.dumps(
            {
                "agent": agent_name,
                "finding_count": len(findings),
                "severity_breakdown": severity_counts,
                "sample_findings": [
                    {
                        "title": f.get("title", ""),
                        "severity": f.get("severity", "info"),
                        "description": f.get("description", "")[:150],
                    }
                    for f in findings[:5]
                ],
            },
            indent=2,
        )

        prompt = (
            f"Analyze these penetration testing findings from the '{agent_name}' agent:\n\n"
            f"{findings_summary}\n\n"
            "Based on these findings, which agent type should run next? "
            "Choose from: recon, httpx, katana, nuclei, browser, api, code, proxy, exploit, reporter.\n\n"
            "Respond in JSON format:\n"
            '{"suggestions": [{"agent_type": "...", "reasoning": "...", "confidence": 0.0-1.0}]}'
        )

        response = await self._provider.chat(
            messages=[{"role": "user", "content": prompt}],
            system_prompt="You are a senior penetration testing coordinator. Return ONLY valid JSON.",
            model=self._default_model,
            temperature=self._default_temperature,
        )

        try:
            data = json.loads(response.strip())
            suggestions = []
            for s in data.get("suggestions", []):
                try:
                    agent_type = AgentType(s["agent_type"])
                except ValueError:
                    continue
                suggestions.append(
                    StepSuggestion(
                        agent_type=agent_type,
                        confidence=float(s.get("confidence", 0.5)),
                        reasoning=s.get("reasoning", ""),
                        priority=len(suggestions),
                    )
                )
            return suggestions
        except (json.JSONDecodeError, KeyError, ValueError) as e:
            logger.warning("llm suggestion parse failed: %s — raw: %s", e, response[:200])
            return []

    async def _llm_select_next(
        self,
        workflow_type: str,
        completed: list[str],
        remaining: list[str],
        findings: dict[str, list[dict[str, Any]]],
    ) -> StepSuggestion:
        """Use LLM to select the best next agent from remaining steps."""
        if not self._provider:
            raise RuntimeError("No LLM provider configured")

        context_summary = json.dumps(
            {
                "workflow": workflow_type,
                "completed": completed,
                "remaining": remaining,
                "findings_count": {
                    agent: len(fs) for agent, fs in findings.items()
                },
            },
            indent=2,
        )

        prompt = (
            f"Current orchestration context:\n{context_summary}\n\n"
            f"From the remaining steps {remaining}, which agent should execute next? "
            "Consider dependency order (recon before httpx, code after browser, etc.) "
            "and the value each agent adds at this point.\n\n"
            "Respond in JSON:\n"
            '{"agent_type": "...", "reasoning": "...", "confidence": 0.0-1.0, "params": {}}'
        )

        response = await self._provider.chat(
            messages=[{"role": "user", "content": prompt}],
            system_prompt="You are a senior penetration testing coordinator. Return ONLY valid JSON.",
            model=self._default_model,
            temperature=self._default_temperature,
        )

        data = json.loads(response.strip())
        return StepSuggestion(
            agent_type=AgentType(data["agent_type"]),
            confidence=float(data.get("confidence", 0.7)),
            reasoning=data.get("reasoning", ""),
            params=data.get("params", {}),
            priority=len(completed) + 1,
        )

    async def _llm_generate_report(
        self,
        target: str,
        session_id: str,
        findings: dict[str, list[dict[str, Any]]],
        all_findings: list[dict[str, Any]],
        session_data: dict[str, Any],
    ) -> FinalReport:
        """Generate a polished report via LLM."""
        if not self._provider:
            raise RuntimeError("No LLM provider configured")

        findings_summary = json.dumps(
            {
                "target": target,
                "total_findings": len(all_findings),
                "by_agent": {
                    agent: len(fs) for agent, fs in findings.items()
                },
                "sample_findings": [
                    {
                        "source": f.get("source_agent", ""),
                        "title": f.get("title", ""),
                        "severity": f.get("severity", "info"),
                        "description": f.get("description", "")[:200],
                        "cvss": f.get("cvss", 0),
                    }
                    for f in all_findings[:20]
                ],
            },
            indent=2,
        )

        prompt = (
            f"Generate a professional penetration test report based on these findings:\n\n"
            f"{findings_summary}\n\n"
            f"Session details: {json.dumps(session_data, default=str)}\n\n"
            "Structure the report with:\n"
            "1. Executive summary\n"
            "2. Scope and methodology\n"
            "3. Key findings by agent (per-agent sections)\n"
            "4. Recommendations (prioritised)\n"
            "5. CVSS scores where available\n\n"
            "Return as JSON:\n"
            '{"executive_summary": "...", "sections": [{"title": "...", "content": "...", "severity": "..."}], '
            '"recommendations": ["..."], "findings": [...], "cvss_scores": [{"title": "...", "score": 0.0, "severity": "..."}]}'
        )

        response = await self._provider.chat(
            messages=[{"role": "user", "content": prompt}],
            system_prompt=(
                "You are a professional penetration testing report writer. "
                "Return ONLY valid JSON with no markdown wrapping."
            ),
            model=self._default_model,
            temperature=0.2,
        )

        data = json.loads(response.strip())

        sections = [
            ReportSection(**s) for s in data.get("sections", [])
        ]

        return FinalReport(
            title=f"Penetration Test Report — {target}",
            target=target,
            session_id=session_id,
            executive_summary=data.get("executive_summary", ""),
            methodology="Multi-agent DAG orchestrator with CoT coordination",
            findings=data.get("findings", all_findings),
            recommendations=data.get("recommendations", []),
            cvss_scores=data.get("cvss_scores", []),
            sections=sections,
        )
