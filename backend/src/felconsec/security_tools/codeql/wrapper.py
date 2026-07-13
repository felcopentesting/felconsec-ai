"""CodeQL wrapper — GitHub's semantic code analysis (tool may not be installed)."""
from __future__ import annotations

import json
import re
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("codeql") is not None
TOOL_BIN: str = shutil.which("codeql") or "codeql"

SEVERITY_MAP = {
    "error": "critical",
    "warning": "high",
    "recommendation": "medium",
    "note": "info",
}


class CodeqlTool(BaseTool):
    name: str = "codeql"
    description: str = "CodeQL — semantic code analysis with QL queries for vulnerability discovery"
    version: str = "2.17"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "language": {
                "type": "string",
                "enum": ["javascript", "python", "java", "go", "cpp", "ruby", "csharp", "swift"],
                "description": "Language of the codebase to analyze",
                "default": "python",
            },
            "query_suite": {
                "type": "string",
                "description": "QL query suite to run (e.g., 'security-extended', 'security-and-quality', 'code-scanning')",
                "default": "security-extended",
            },
            "db_path": {
                "type": "string",
                "description": "Path to existing CodeQL database (skips database creation)",
                "default": "",
            },
            "source_root": {
                "type": "string",
                "description": "Source root for database creation (defaults to target)",
                "default": "",
            },
            "threads": {
                "type": "integer",
                "description": "Number of threads to use",
                "default": 4,
            },
            "ram": {
                "type": "integer",
                "description": "Max RAM in MB",
                "default": 4096,
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 1800

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError(
                "codeql is not installed on this host. "
                "Install from: https://github.com/github/codeql-cli-binaries/releases"
            )

        language = params.get("language", "python")
        query_suite = params.get("query_suite", "security-extended")
        db_path = params.get("db_path", "")
        threads = params.get("threads", 4)
        ram = params.get("ram", 4096)

        if db_path:
            # Use existing database
            cmd = (
                f"{TOOL_BIN} database analyze"
                f" {db_path}"
                f" --format=sarif-latest"
                f" --output=codeql_results.sarif"
                f" --sarif-add-snippets"
                f" --threads={threads}"
                f" --ram={ram}"
                f" {query_suite} 2>/dev/null && "
                f"cat codeql_results.sarif 2>/dev/null; rm -f codeql_results.sarif"
            )
        else:
            # Create DB then analyze
            source_root = params.get("source_root", target)
            cmd = (
                f"{TOOL_BIN} database create"
                f" /tmp/codeql-db-$$"
                f" --language={language}"
                f" --source-root={source_root}"
                f" --threads={threads}"
                f" --ram={ram}"
                f" 2>/dev/null && "
                f"{TOOL_BIN} database analyze"
                f" /tmp/codeql-db-$$"
                f" --format=sarif-latest"
                f" --output=/tmp/codeql-results-$$.sarif"
                f" --sarif-add-snippets"
                f" --threads={threads}"
                f" --ram={ram}"
                f" {query_suite} 2>/dev/null && "
                f"cat /tmp/codeql-results-$$.sarif 2>/dev/null; "
                f"rm -rf /tmp/codeql-db-$$ /tmp/codeql-results-$$.sarif"
            )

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
            result.error = "No output from codeql"
            return result

        try:
            sarif_data = json.loads(raw_stdout)
        except json.JSONDecodeError:
            result.error = "Failed to parse CodeQL SARIF output"
            result.evidence = raw_stdout[:5000]
            return result

        findings: list[Finding] = []
        result.metadata["runs"] = []

        runs = sarif_data.get("runs", []) or []
        for run in runs:
            tool_info = run.get("tool", {}).get("driver", {})
            tool_name_actual = tool_info.get("name", "CodeQL")
            rules_map = {}
            for rule in run.get("rules", []) or []:
                rule_id = rule.get("id", "")
                rules_map[rule_id] = rule

            artifacts = run.get("artifacts", []) or []
            artifact_map = {}
            for art in artifacts:
                art_id = art.get("artifactIndex", -1)
                artifact_map[art_id] = art.get("location", {}).get("uri", "")

            results_raw = run.get("results", []) or []
            for sarif_result in results_raw:
                rule_id = sarif_result.get("ruleId", "")
                rule_index = sarif_result.get("ruleIndex", -1)
                message_text = sarif_result.get("message", {}).get("text", "")
                level = sarif_result.get("level", "warning")

                rule_data = rules_map.get(rule_id, {})
                rule_help = rule_data.get("help", {})
                rule_description = rule_data.get("shortDescription", {}).get("text", "") or rule_data.get("fullDescription", {}).get("text", "")
                properties = rule_data.get("properties", {}) or {}
                severity_raw = properties.get("problem.severity", level)
                security_severity = properties.get("security-severity", "")
                tags = properties.get("tags", []) or []
                cwe_list = [t for t in tags if t.startswith("CWE-")]

                severity = SEVERITY_MAP.get(severity_raw, SEVERITY_MAP.get(level, "medium"))

                locations = sarif_result.get("locations", []) or []
                for loc in locations:
                    physical = loc.get("physicalLocation", {}) or {}
                    art_location = physical.get("artifactLocation", {}) or {}
                    region = physical.get("region", {}) or {}

                    file_path = art_location.get("uri", "")
                    start_line = region.get("startLine", 0)
                    end_line = region.get("endLine", start_line)
                    snippet = region.get("snippet", {}).get("text", "")

                    title_parts = []
                    if rule_id:
                        title_parts.append(rule_id)
                    if file_path:
                        title_parts.append(f"in {file_path}")
                        if start_line:
                            title_parts.append(f":{start_line}")
                    title = "".join(title_parts)

                    desc = message_text or rule_description or f"CodeQL {rule_id} match"
                    if file_path:
                        desc += f"\nFile: {file_path}:{start_line}"

                    evidence_parts = []
                    if snippet:
                        evidence_parts.append(snippet)
                    evidence_parts.append(f"Location: {file_path}:{start_line}-{end_line}")
                    evidence = "\n".join(evidence_parts)

                    cvss_score = 0.0
                    try:
                        cvss_score = float(security_severity) / 10.0 if security_severity else 0.0
                    except (ValueError, TypeError):
                        pass

                    findings.append(Finding(
                        title=title,
                        description=desc,
                        severity=severity,
                        cvss=cvss_score,
                        cwe=", ".join(cwe_list) if cwe_list else "",
                        evidence=evidence,
                        reproduction=f"codeql database analyze --format=sarif-latest -- {params.get('query_suite', 'security-extended')}" if params else "codeql database analyze",
                        tool_name=self.name,
                        target=target,
                        metadata={
                            "rule_id": rule_id,
                            "file_path": file_path,
                            "start_line": start_line,
                            "end_line": end_line,
                            "level": level,
                            "tags": tags,
                            "security_severity": security_severity,
                        },
                    ))

            run_info = {
                "tool": tool_name_actual,
                "num_results": len(results_raw),
                "num_rules": len(rules_map),
            }
            result.metadata["runs"].append(run_info)

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = exit_code == 0 or len(findings) > 0
        return result
