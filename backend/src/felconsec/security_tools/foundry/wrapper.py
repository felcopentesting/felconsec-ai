"""Foundry wrapper — forge/built-in testing and fuzzing for Solidity (tool may not be installed)."""
from __future__ import annotations

import re
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("forge") is not None
TOOL_BIN: str = shutil.which("forge") or "forge"


class FoundryTool(BaseTool):
    name: str = "foundry"
    description: str = "Foundry — forge test runner for Solidity smart contract testing and fuzzing"
    version: str = "1.0"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "match_path": {
                "type": "string",
                "description": "Only run tests in matching paths (glob pattern)",
                "default": "",
            },
            "match_test": {
                "type": "string",
                "description": "Only run tests matching a regex pattern",
                "default": "",
            },
            "fuzz_runs": {
                "type": "integer",
                "description": "Number of fuzz runs per test",
                "default": 256,
            },
            "verbosity": {
                "type": "integer",
                "description": "Test verbosity (1-5)",
                "default": 2,
            },
            "gas_report": {
                "type": "boolean",
                "description": "Generate gas report",
                "default": False,
            },
            "build_only": {
                "type": "boolean",
                "description": "Only compile, don't run tests",
                "default": False,
            },
            "root": {
                "type": "string",
                "description": "Project root directory (defaults to target)",
                "default": "",
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 600

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError(
                "forge (Foundry) is not installed on this host. "
                "Install with: curl -L https://foundry.paradigm.xyz | bash && foundryup"
            )

        root = params.get("root", target)
        build_only = params.get("build_only", False)
        verbosity = params.get("verbosity", 2)
        fuzz_runs = params.get("fuzz_runs", 256)
        match_path = params.get("match_path", "")
        match_test = params.get("match_test", "")
        gas_report = params.get("gas_report", False)

        if build_only:
            cmd = f"{TOOL_BIN} build --root {root} --json"
        else:
            cmd = f"{TOOL_BIN} test --root {root} --json"

            if match_path:
                cmd += f" --match-path {match_path}"
            if match_test:
                cmd += f" --match-test {match_test}"
            if fuzz_runs > 0:
                cmd += f" --fuzz-runs {fuzz_runs}"
            if verbosity > 2:
                # forge verbosity flags: -v, -vv, etc.
                cmd += " " + "".join(["-v"] * (verbosity - 1))
            if gas_report:
                cmd += " --gas-report"

        cmd += " 2>&1"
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
            result.error = "No output from forge"
            return result

        build_only = (params or {}).get("build_only", False)

        if build_only:
            # Parse build JSON for compilation errors/warnings
            result.evidence = raw_stdout[:10000]
            result.success = exit_code == 0
            findings: list[Finding] = []
            for line in raw_stdout.splitlines():
                if '"severity":"error"' in line or "Error" in line:
                    findings.append(Finding(
                        title="Compilation error",
                        description=line.strip(),
                        severity="high",
                        tool_name=self.name,
                        target=target,
                    ))
            result.findings = findings
            return result

        # Parse test JSON output
        lines = raw_stdout.strip().splitlines()
        findings = []
        result.metadata["tests"] = []

        # Try parsing as a JSON stream first
        import json

        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                # Forge --json outputs per-test JSON lines
                entry = json.loads(line)
                test_name = entry.get("test_name", entry.get("name", ""))
                status = entry.get("status", entry.get("result", "unknown"))
                duration = entry.get("duration", entry.get("gas_used", 0))
                gas_used = entry.get("gas_used", 0)
                counterexample = entry.get("counterexample", {})

                test_info = {
                    "test_name": test_name,
                    "status": status,
                    "duration": duration,
                    "gas_used": gas_used,
                }
                result.metadata["tests"].append(test_info)

                if status in ("fail", "FAIL", "fail"):
                    severity = "high"
                    title_prefix = "FAIL"
                    evidence_parts = [f"Test failed: {test_name}"]
                    if counterexample:
                        evidence_parts.append(f"Counterexample: {json.dumps(counterexample)}")
                        test_info["counterexample"] = counterexample
                elif status in ("pass", "PASS", "ok"):
                    severity = "info"
                    title_prefix = "PASS"
                    evidence_parts = [f"Test passed: {test_name}"]
                else:
                    severity = "info"
                    title_prefix = status.upper() if status else "UNKNOWN"
                    evidence_parts = [f"Test {test_name}: {status}"]

                findings.append(Finding(
                    title=f"{title_prefix}: {test_name}",
                    description=f"Test {test_name} {status} (gas: {gas_used}, duration: {duration}ms)",
                    severity=severity,
                    tool_name=self.name,
                    target=target,
                    evidence="\n".join(evidence_parts),
                    metadata=test_info,
                ))

            except (json.JSONDecodeError, Exception):
                # Plain text line — may contain test result info
                if "FAIL" in line or "fail" in line.lower():
                    findings.append(Finding(
                        title=f"Test failure: {line[:120]}",
                        description=line.strip(),
                        severity="high",
                        tool_name=self.name,
                        target=target,
                    ))

        # Fallback: if no JSON parsed, check the raw output for pass/fail patterns
        if not result.metadata["tests"]:
            passed = len(re.findall(r"(?i)\bPASS\b", raw_stdout))
            failed = len(re.findall(r"(?i)\bFAIL\b", raw_stdout))
            result.metadata["passed_count"] = passed
            result.metadata["failed_count"] = failed

            if failed > 0:
                for fail_match in re.finditer(r"FAIL.*?(?:\n|$)", raw_stdout):
                    findings.append(Finding(
                        title="Test failure",
                        description=fail_match.group().strip(),
                        severity="high",
                        tool_name=self.name,
                        target=target,
                    ))

            result.metadata["tests"] = [
                {"status": "pass", "count": passed},
                {"status": "fail", "count": failed},
            ]

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = exit_code == 0
        return result
