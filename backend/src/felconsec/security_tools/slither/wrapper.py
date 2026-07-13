"""Slither wrapper — Solidity static analysis for smart contract vulnerabilities."""
from __future__ import annotations

import json
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("slither") is not None
TOOL_BIN: str = shutil.which("slither") or "slither"

SEVERITY_MAP = {
    "high": "critical",
    "medium": "high",
    "low": "medium",
    "informational": "info",
    "optimization": "info",
}


class SlitherTool(BaseTool):
    name: str = "slither"
    description: str = "Slither — Solidity static analysis framework for EVM smart contract vulnerabilities"
    version: str = "0.10"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "detectors": {
                "type": "string",
                "description": "Comma-separated detector list to run (default: all)",
                "default": "",
            },
            "exclude_detectors": {
                "type": "string",
                "description": "Comma-separated detectors to exclude",
                "default": "",
            },
            "exclude_informational": {
                "type": "boolean",
                "description": "Exclude informational findings",
                "default": True,
            },
            "exclude_optimization": {
                "type": "boolean",
                "description": "Exclude optimization findings",
                "default": False,
            },
            "filter_paths": {
                "type": "string",
                "description": "Glob pattern to include (e.g., 'contracts/*.sol')",
                "default": "",
            },
            "exclude_paths": {
                "type": "string",
                "description": "Glob pattern to exclude (e.g., 'test/*.sol')",
                "default": "",
            },
            "solc_args": {
                "type": "string",
                "description": "Additional solc compiler arguments",
                "default": "",
            },
            "solc_remaps": {
                "type": "string",
                "description": "Solc remappings (for Foundry/Hardhat projects)",
                "default": "",
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 600

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError(
                "slither is not installed on this host. "
                "Install with: pip install slither-analyzer"
            )

        cmd = f"{TOOL_BIN} {target} --json -"

        if params.get("exclude_informational", True):
            cmd += " --exclude-informational"

        if params.get("exclude_optimization", False):
            cmd += " --exclude-optimization"

        detectors = params.get("detectors", "")
        if detectors:
            cmd += f" --detect {detectors}"

        exclude_detectors = params.get("exclude_detectors", "")
        if exclude_detectors:
            cmd += f" --exclude {exclude_detectors}"

        filter_paths = params.get("filter_paths", "")
        if filter_paths:
            cmd += f" --filter-paths {filter_paths}"

        exclude_paths = params.get("exclude_paths", "")
        if exclude_paths:
            cmd += f" --exclude-paths {exclude_paths}"

        solc_args = params.get("solc_args", "")
        if solc_args:
            cmd += f" --solc-args '{solc_args}'"

        solc_remaps = params.get("solc_remaps", "")
        if solc_remaps:
            cmd += f" --solc-remaps '{solc_remaps}'"

        cmd += " 2>/dev/null"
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
            result.error = "No output from slither"
            return result

        try:
            data = json.loads(raw_stdout)
        except json.JSONDecodeError:
            result.error = "Failed to parse slither JSON output"
            result.evidence = raw_stdout[:5000]
            return result

        findings: list[Finding] = []
        analyses = data.get("results", {}).get("detectors", []) or []
        compiler_info = data.get("compiler", {}) or {}

        # Capture compilation metadata
        result.metadata["compiler"] = compiler_info.get("version", "")
        result.metadata["solc_errors"] = data.get("errors", []) or []

        for detector in analyses:
            check = detector.get("check", "")
            impact = detector.get("impact", "informational")
            confidence = detector.get("confidence", "Medium")
            description = detector.get("description", "")
            elements = detector.get("elements", []) or []

            severity = SEVERITY_MAP.get(impact.lower(), "info")

            title = f"{check} [{impact}/{confidence}]"

            for elem in elements:
                elem_type = elem.get("type", "")
                name = elem.get("name", "")
                source_mapping = elem.get("source_mapping", {}) or {}
                filename = source_mapping.get("filename_absolute", "") or source_mapping.get("filename_relative", "") or target
                lines = source_mapping.get("lines", []) or []
                start_line = lines[0] if lines else 0
                end_line = lines[-1] if lines else 0
                source_hash = source_mapping.get("source_hash", "")

                line_info = f"{start_line}-{end_line}" if end_line else f"{start_line}"

                evidence_parts = []
                evidence_parts.append(f"Element: {elem_type} {name}")
                evidence_parts.append(f"Location: {filename}:{line_info}")

                # Include source code context if available
                if elem_type == "variable":
                    evidence_parts.append(f"Variable: {name}")
                elif elem_type == "function":
                    evidence_parts.append(f"Function: {name}")

                evidence = "\n".join(evidence_parts)

                findings.append(Finding(
                    title=f"{title} — {filename}:{start_line}",
                    description=f"Slither detector '{check}' found a {impact.lower()}-severity issue: {description}",
                    severity=severity,
                    tool_name=self.name,
                    target=target,
                    evidence=evidence,
                    reproduction=f"slither {filename} --detect {check}" if filename else f"slither {target}",
                    metadata={
                        "check": check,
                        "impact": impact,
                        "confidence": confidence,
                        "element_type": elem_type,
                        "element_name": name,
                        "filename": filename,
                        "start_line": start_line,
                        "end_line": end_line,
                    },
                ))

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = exit_code == 0 or len(findings) > 0
        return result
