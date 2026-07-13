"""Semgrep wrapper — static analysis with hundreds of rules (tool may not be installed)."""
from __future__ import annotations

import json
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("semgrep") is not None
TOOL_BIN: str = shutil.which("semgrep") or "semgrep"

SEVERITY_MAP = {
    "ERROR": "critical",
    "WARNING": "high",
    "INFO": "medium",
}


class SemgrepTool(BaseTool):
    name: str = "semgrep"
    description: str = "Semgrep — static analysis with community and custom rules for 30+ languages"
    version: str = "1.71"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "rules": {
                "type": "string",
                "description": "Rule IDs or rule file paths (e.g., 'p/python' or 'path/to/rules.yaml')",
                "default": "p/default",
            },
            "language": {
                "type": "string",
                "description": "Language filter (e.g., 'python', 'javascript', 'go')",
                "default": "",
            },
            "severity": {
                "type": "string",
                "description": "Minimum severity (ERROR, WARNING, INFO)",
                "default": "INFO",
            },
            "config": {
                "type": "string",
                "description": "Semgrep registry config (e.g., 'auto', 'p/default')",
                "default": "auto",
            },
            "max_memory": {
                "type": "integer",
                "description": "Max memory in MB",
                "default": 0,
            },
            "timeout": {
                "type": "integer",
                "description": "Per-rule timeout in seconds",
                "default": 30,
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 600

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError(
                "semgrep is not installed on this host. "
                "Install with: pip install semgrep"
            )

        config = params.get("config", "auto")
        language = params.get("language", "")
        severity = params.get("severity", "INFO")
        max_memory = params.get("max_memory", 0)
        rule_timeout = params.get("timeout", 30)

        cmd = (
            f"{TOOL_BIN} scan --json"
            f" --config={config}"
            f" --severity={severity}"
            f" --timeout={rule_timeout}"
        )

        if language:
            cmd += f" --lang={language}"
        if max_memory > 0:
            cmd += f" --max-memory={max_memory}"

        cmd += f" {target} 2>/dev/null"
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
            result.error = "No output from semgrep"
            return result

        try:
            data = json.loads(raw_stdout)
        except json.JSONDecodeError:
            result.error = "Failed to parse semgrep JSON output"
            result.evidence = raw_stdout[:5000]
            return result

        findings: list[Finding] = []
        results_raw = data.get("results", []) or []
        errors_raw = data.get("errors", []) or []

        for finding in results_raw:
            check_id = finding.get("check_id", "")
            path = finding.get("path", "")
            start = finding.get("start", {}) or {}
            end = finding.get("end", {}) or {}
            start_line = start.get("line", 0)
            start_col = start.get("col", 0)
            end_line = end.get("line", 0)
            extra = finding.get("extra", {}) or {}

            message = extra.get("message", "")
            severity_raw = extra.get("severity", "INFO")
            metadata = extra.get("metadata", {}) or {}
            cwe_list = metadata.get("cwe", []) or []
            references_data = metadata.get("references", []) or []
            fix = extra.get("fix", "")
            lines = extra.get("lines", "")
            fingerprint = extra.get("fingerprint", "")

            severity = SEVERITY_MAP.get(severity_raw, "medium")

            title = f"{check_id} — {path}:{start_line}" if check_id else f"Semgrep finding at {path}:{start_line}"

            findings.append(Finding(
                title=title,
                description=message or f"Semgrep rule {check_id} matched",
                severity=severity,
                cwe=", ".join(cwe_list) if cwe_list else "",
                tool_name=self.name,
                target=target,
                evidence=f"File: {path}:{start_line}-{end_line}:{start_col}\n{lines}\n\nFix: {fix}" if fix else f"File: {path}:{start_line}-{end_line}:{start_col}\n{lines}",
                reproduction=f"semgrep --config={params.get('config', 'auto')} {target}" if params else f"semgrep {target}",
                patch=fix if fix else "",
                references=references_data if isinstance(references_data, list) else [str(references_data)],
                metadata={
                    "check_id": check_id,
                    "file_path": path,
                    "start_line": start_line,
                    "end_line": end_line,
                    "start_col": start_col,
                    "fingerprint": fingerprint,
                },
            ))

        result.findings = findings
        result.metadata["num_errors"] = len(errors_raw)
        result.metadata["num_findings"] = len(results_raw)
        result.evidence = raw_stdout[:10000]
        result.success = exit_code == 0 or len(findings) > 0
        return result
