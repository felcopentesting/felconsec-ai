"""Nuclei wrapper — template-based vulnerability scanning."""
from __future__ import annotations

import json
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("nuclei") is not None
TOOL_BIN: str = shutil.which("nuclei") or "nuclei"

SEVERITY_MAP = {
    "critical": "critical",
    "high": "high",
    "medium": "medium",
    "low": "low",
    "info": "info",
    "unknown": "info",
}


class NucleiTool(BaseTool):
    name: str = "nuclei"
    description: str = "Nuclei vulnerability scanner — template-driven detection for web, network, DNS, misconfigurations"
    version: str = "3.3"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "templates": {
                "type": "string",
                "description": "Template filter (e.g., 'cves,exposures,technologies')",
                "default": "",
            },
            "severity": {
                "type": "string",
                "description": "Filter by severity (critical,high,medium,low,info)",
                "default": "",
            },
            "tags": {
                "type": "string",
                "description": "Comma-separated tags to filter templates",
                "default": "",
            },
            "rate_limit": {
                "type": "integer",
                "description": "Max requests per second",
                "default": 150,
            },
            "concurrency": {
                "type": "integer",
                "description": "Template concurrency",
                "default": 10,
            },
            "timeout": {
                "type": "integer",
                "description": "Per-request timeout in seconds",
                "default": 10,
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 600

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError("nuclei is not installed on this host")

        cmd = (
            f"{TOOL_BIN} -u {target} "
            f"-jsonl "  # JSON lines output
            f"-rl {params.get('rate_limit', 150)} "
            f"-c {params.get('concurrency', 10)} "
            f"-timeout {params.get('timeout', 10)} "
            f"-silent "
        )

        templates = params.get("templates", "")
        if templates:
            cmd += f"-templates {templates} "

        severity = params.get("severity", "")
        if severity:
            cmd += f"-severity {severity} "

        tags = params.get("tags", "")
        if tags:
            cmd += f"-tags {tags} "

        cmd += "2>/dev/null"
        return cmd

    async def parse_output(
        self,
        raw_stdout: str,
        raw_stderr: str,
        exit_code: int,
        target: str,
        params: dict[str, Any] | None = None,
    ) -> ToolResult:
        result = ToolResult(
            success=exit_code == 0,
            exit_code=exit_code,
        )

        if not raw_stdout.strip():
            result.error = "No output from nuclei (no templates matched)"
            result.success = True  # no findings is still a valid run
            return result

        if exit_code != 0 and exit_code != 1:
            # Nuclei exits 1 when matches are found (non-standard)
            if not raw_stdout.strip():
                result.error = raw_stderr.strip() or "nuclei exited with code %d" % exit_code
                return result

        findings: list[Finding] = []
        result.metadata["matches"] = []

        for line in raw_stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            template_id = entry.get("template-id", "")
            name = entry.get("name", "")
            matcher_name = entry.get("matcher-name", "")
            matched_at = entry.get("matched-at", "")
            extracted_results = entry.get("extracted-results", []) or []
            severity_raw = entry.get("info", {}).get("severity", "info")
            description = entry.get("info", {}).get("description", "")
            tags = entry.get("info", {}).get("tags", []) or []
            reference = entry.get("info", {}).get("reference", "") or ""
            cwe_ids = entry.get("info", {}).get("classification", {}).get("cwe-id", []) or []
            cvss_score = entry.get("info", {}).get("classification", {}).get("cvss-score", 0.0)
            cvss_metrics = entry.get("info", {}).get("classification", {}).get("cvss-metrics", "")

            severity = SEVERITY_MAP.get(severity_raw, "info")

            title = name or template_id
            if matcher_name and matcher_name != name:
                title += f" ({matcher_name})"

            title = f"{title} — {matched_at}"

            evidence_parts = []
            if extracted_results:
                evidence_parts.append("Extracted: " + ", ".join(extracted_results))
            if matcher_name:
                evidence_parts.append(f"Matcher: {matcher_name}")
            evidence = "\n".join(evidence_parts) if evidence_parts else json.dumps(entry)

            result.metadata["matches"].append({
                "template_id": template_id,
                "name": name,
                "matched_at": matched_at,
                "severity": severity,
                "extracted_results": extracted_results,
            })

            references: list[str] = []
            if reference:
                references = [ref.strip() for ref in reference.split(",") if ref.strip()]

            findings.append(Finding(
                title=title,
                description=f"Nuclei template {template_id} matched: {description}" if description else f"Nuclei template {template_id} matched at {matched_at}",
                severity=severity,
                cvss=float(cvss_score) if cvss_score else 0.0,
                cwe=", ".join(cwe_ids) if cwe_ids else "",
                evidence=evidence,
                reproduction=f"nuclei -u {matched_at} -t {template_id}",
                tool_name=self.name,
                target=target,
                metadata={
                    "template_id": template_id,
                    "matcher_name": matcher_name,
                    "matched_at": matched_at,
                    "extracted_results": extracted_results,
                    "tags": tags,
                    "cvss_metrics": cvss_metrics,
                },
                references=references,
            ))

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = len(findings) > 0 or exit_code == 0
        return result
