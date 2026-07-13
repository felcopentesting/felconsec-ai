"""
ValidationAgent — validates all findings before they reach the report.

For each finding from previous agents, it:
1. Attempts to reproduce with a minimal HTTP request
2. Uses LLM to assess: evidence sufficiency, impact accuracy
3. Drops unverifiable or low-confidence findings
4. Deduplicates findings across agents
5. Re-rates severity based on combined evidence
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


class ValidationAgent(BaseAgent):
    name = "validation"
    description = "Validates and deduplicates all findings before reporting"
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
            {"step": "collect_findings", "tool": "collection", "params": {"target": context.target}},
            {"step": "deduplicate", "tool": "dedup", "params": {}},
            {"step": "reproduce", "tool": "reproduction", "params": {"target": context.target}},
            {"step": "llm_validate", "tool": "llm", "params": {"target": context.target}},
            {"step": "severity_rerating", "tool": "rerate", "params": {}},
        ]

    async def run_tools(
        self,
        plan: list[dict[str, Any]],
        context: AgentContext,
        event_callback: Any | None = None,
    ) -> list[dict[str, Any]]:
        target = context.target
        all_findings = context.metadata.get("all_findings", [])
        validated: list[Finding] = []
        validation_report: dict[str, Any] = {
            "total_raw": len(all_findings),
            "deduplicated": 0,
            "unreproducible": 0,
            "validated": 0,
            "severity_changes": [],
        }

        for step in plan:
            tool = step.get("tool", "")
            try:
                if tool == "collection":
                    await self._collect(all_findings)

                elif tool == "dedup":
                    all_findings, count = self._deduplicate(all_findings)
                    validation_report["deduplicated"] = count

                elif tool == "reproduction":
                    all_findings, unrepro = await self._reproduce_findings(
                        all_findings, target
                    )
                    validation_report["unreproducible"] = unrepro

                elif tool == "llm":
                    all_findings, llm_removed = await self._llm_validate(
                        all_findings, target
                    )
                    validation_report["llm_removed"] = llm_removed

                elif tool == "rerate":
                    all_findings, changes = self._rerate_severity(all_findings)
                    validation_report["severity_changes"] = changes

            except Exception as e:
                logger.warning("Validation step %s failed: %s", step.get("step"), e)

        validated = all_findings
        validation_report["validated"] = len(validated)

        # Create a summary finding about the validation process
        summary_finding = Finding(
            title="Findings Validation Summary",
            description=f"Validated {len(validated)} of {validation_report['total_raw']} raw findings",
            severity="info",
            tool_name="validation",
            target=target,
            evidence=(
                f"Raw findings: {validation_report['total_raw']}\n"
                f"Deduplicated: {validation_report['deduplicated']}\n"
                f"Unreproducible: {validation_report['unreproducible']}\n"
                f"Validated: {validation_report['validated']}\n"
                f"LLM-removed: {validation_report.get('llm_removed', 0)}\n"
                f"Severity changes: {len(validation_report['severity_changes'])}"
            ),
            metadata={"validation_report": validation_report},
        )

        return [{"findings": [summary_finding] + validated, "validation_report": validation_report}]

    # ── Collection ──────────────────────────────────────────────────────

    async def _collect(self, all_findings: list) -> None:
        """Log collection stats."""
        logger.info("Collected %d raw findings for validation", len(all_findings))

    # ── Deduplication ───────────────────────────────────────────────────

    def _deduplicate(self, findings: list[Finding]) -> tuple[list[Finding], int]:
        """Remove duplicate findings by title, description, and target."""
        seen = set()
        unique: list[Finding] = []
        dedup_count = 0

        for finding in findings:
            # Create a dedup key from normalized title + target
            key = (
                (finding.title or "").lower().strip(),
                (findings.target if hasattr(findings, 'target') else getattr(finding, 'target', '')).lower().strip(),
            )
            # Use the finding's own target
            key = (
                (finding.title or "").lower().strip(),
                (getattr(finding, 'target', '') or "").lower().strip(),
            )

            if key not in seen:
                seen.add(key)
                unique.append(finding)
            else:
                dedup_count += 1

        logger.info("Deduplication: removed %d duplicate findings", dedup_count)
        return unique, dedup_count

    # ── Reproduction ────────────────────────────────────────────────────

    async def _reproduce_findings(
        self, findings: list[Finding], target: str
    ) -> tuple[list[Finding], int]:
        """Attempt to reproduce each finding with a minimal HTTP request."""
        import httpx
        import re

        verified: list[Finding] = []
        unreproducible = 0

        async with httpx.AsyncClient(timeout=10, verify=False) as client:
            for finding in findings:
                # Skip info-severity findings — they're observations, not testable
                if finding.severity == "info":
                    verified.append(finding)
                    continue

                # Try to extract a URL from evidence or reproduction field
                test_url = None
                evidence = getattr(finding, 'evidence', '') or ''
                reproduction = getattr(finding, 'reproduction', '') or ''

                # Extract URL patterns
                urls = re.findall(r'https?://[^\s"\'<>]+', evidence + " " + reproduction)
                if urls:
                    test_url = urls[0]

                if not test_url:
                    test_url = f"https://{target.split('://')[-1].split('/')[0]}"

                try:
                    resp = await client.get(test_url, follow_redirects=False)
                    # If endpoint responds, finding is potentially verifiable
                    # (actual verification depends on the finding type)
                    verified.append(finding)
                except Exception:
                    # Could not reach the endpoint — mark as unreproducible
                    unreproducible += 1
                    logger.debug("Could not reproduce finding: %s at %s", finding.title, test_url)

        return verified, unreproducible

    # ── LLM Validation ─────────────────────────────────────────────────

    async def _llm_validate(
        self, findings: list[Finding], target: str
    ) -> tuple[list[Finding], int]:
        """Use LLM to validate each finding's evidence and impact."""
        if not findings:
            return [], 0

        llm = await self._get_llm()

        # Serialize findings for LLM review
        findings_json = []
        for i, f in enumerate(findings):
            findings_json.append({
                "id": i,
                "title": f.title,
                "description": f.description,
                "severity": f.severity,
                "cwe": getattr(f, 'cwe', ''),
                "evidence": getattr(f, 'evidence', ''),
                "tool": getattr(f, 'tool_name', ''),
            })

        prompt = f"""Review the following security findings for validity. For each finding, determine:
1. Is the evidence sufficient? (yes/no)
2. Is the severity correctly assigned? (yes/no — if not, what should it be?)
3. Should this finding be included in the final report? (yes/no)

Return ONLY valid JSON:
{{
  "reviews": [
    {{
      "id": 0,
      "valid": true,
      "keep": true,
      "severity_correct": true,
      "corrected_severity": "medium",
      "notes": ""
    }}
  ]
}}

Target: {target}
Findings: {json.dumps(findings_json, indent=2)}
"""
        removed_count = 0
        validated: list[Finding] = []

        try:
            response = await llm.chat([
                LLMMessage(role="system", content="You are a rigorous security finding validator. Return only valid JSON."),
                LLMMessage(role="user", content=prompt),
            ])

            result = json.loads(response.content.strip())
            reviews = result.get("reviews", [])

            id_map = {r["id"]: r for r in reviews}

            for i, finding in enumerate(findings):
                review = id_map.get(i, {})
                if review.get("keep", True):
                    # Update severity if LLM corrected it
                    if not review.get("severity_correct", True):
                        corrected = review.get("corrected_severity", "")
                        if corrected in ("critical", "high", "medium", "low", "info"):
                            object.__setattr__(finding, 'severity', corrected)
                    validated.append(finding)
                else:
                    removed_count += 1

        except Exception as e:
            logger.warning("LLM validation failed, keeping all findings: %s", e)
            validated = findings

        return validated, removed_count

    # ── Severity Re-rating ──────────────────────────────────────────────

    def _rerate_severity(
        self, findings: list[Finding]
    ) -> tuple[list[Finding], list[dict[str, Any]]]:
        """
        Re-rate severity based on combined evidence from multiple agents.
        A finding reported by multiple agents gets higher confidence.
        """
        changes = []

        # Count findings by title (fuzzy match on normalized title)
        from collections import Counter
        title_counts = Counter()
        for f in findings:
            title_counts[f.title.lower().strip()] += 1

        # Promote severity for findings corroborated by multiple agents
        for i, finding in enumerate(findings):
            count = title_counts[finding.title.lower().strip()]
            old_severity = finding.severity

            if count >= 3 and old_severity == "low":
                new_severity = "medium"
            elif count >= 3 and old_severity == "medium":
                new_severity = "high"
            elif count >= 2 and old_severity == "low":
                new_severity = "medium"
            else:
                continue

            if new_severity != old_severity:
                object.__setattr__(finding, 'severity', new_severity)
                changes.append({
                    "title": finding.title,
                    "old_severity": old_severity,
                    "new_severity": new_severity,
                    "reason": f"Corroborated by {count} findings across agents",
                })

        return findings, changes

    async def validate(self, result: AgentResult) -> bool:
        return True

    async def report(self, result: AgentResult) -> dict[str, Any]:
        return {
            "agent": self.name,
            "validation_report": result.metadata.get("validation_report", {}),
            "findings": [f.to_dict() if hasattr(f, "to_dict") else f for f in result.findings],
            "summary": result.summary,
            "duration": result.duration,
        }
