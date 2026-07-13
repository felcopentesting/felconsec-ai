"""semgrep_runner.py — Wraps semgrep CLI for SAST analysis with web vuln rules."""
from __future__ import annotations

import asyncio
import json
import logging
import time
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger(__name__)


@dataclass
class SemgrepResult:
    output: str = ""
    exit_code: int = 0
    duration: float = 0.0
    parsed_findings: list[dict[str, Any]] = field(default_factory=list)
    parsed_assets: list[dict[str, Any]] = field(default_factory=list)


# Custom semgrep rules for web vulnerability patterns
WEB_VULN_RULES = """rules:
  - id: hardcoded-secret
    pattern: |
      $VAR = "...password..."
      $VAR = "...secret..."
      $VAR = "...api_key..."
      $VAR = "...token..."
    message: Hardcoded secret detected
    severity: ERROR
    languages: [python, javascript, typescript, go, java]
    metadata:
      cwe: "CWE-798"
      category: security

  - id: sql-injection-string-concat
    patterns:
      - pattern: |
          $QUERY = "..." + $VAR + "..."
          ...
          cursor.execute($QUERY)
    message: SQL injection via string concatenation
    severity: ERROR
    languages: [python]
    metadata:
      cwe: "CWE-89"
      category: security

  - id: xss-dangerous-innerhtml
    patterns:
      - pattern: |
          $EL.innerHTML = $EXPR
    message: Potential DOM XSS via innerHTML
    severity: WARNING
    languages: [javascript, typescript]
    metadata:
      cwe: "CWE-79"
      category: security

  - id: ssrf-requests-get
    patterns:
      - pattern: |
          requests.get($URL, ...)
    message: Potential SSRF via requests.get — verify URL is user-controlled
    severity: WARNING
    languages: [python]
    metadata:
      cwe: "CWE-918"
      category: security

  - id: command-injection-os-system
    patterns:
      - pattern: |
          os.system($CMD)
    message: Potential command injection via os.system
    severity: ERROR
    languages: [python]
    metadata:
      cwe: "CWE-78"
      category: security

  - id: insecure-deserialization
    patterns:
      - pattern: |
          pickle.loads($DATA)
    message: Insecure deserialization via pickle
    severity: ERROR
    languages: [python]
    metadata:
      cwe: "CWE-502"
      category: security

  - id: debug-enabled
    patterns:
      - pattern: |
          DEBUG = True
    message: Debug mode enabled in production
    severity: WARNING
    languages: [python]
    metadata:
      cwe: "CWE-489"
      category: security

  - id: weak-crypto-md5
    patterns:
      - pattern: |
          hashlib.md5(...)
    message: Weak cryptographic hash (MD5)
    severity: WARNING
    languages: [python]
    metadata:
      cwe: "CWE-327"
      category: security
"""


class SemgrepRunner:
    """Wraps semgrep CLI for SAST analysis with custom web vulnerability rules."""

    def __init__(self, semgrep_path: str = "semgrep", timeout: float = 600.0):
        self.semgrep_path = semgrep_path
        self.timeout = timeout
        self._rules_file = None

    async def _ensure_rules(self):
        """Write custom rules to a temp file if needed."""
        if self._rules_file:
            return self._rules_file

        import tempfile
        tmp = tempfile.NamedTemporaryFile(
            suffix=".yaml", prefix="semgrep_rules_", delete=False, mode="w"
        )
        tmp.write(WEB_VULN_RULES)
        tmp.close()
        self._rules_file = tmp.name
        return self._rules_file

    async def _run_semgrep(self, args: list[str]) -> tuple[str, int, float]:
        """Run semgrep CLI and return (output, exit_code, duration)."""
        start = time.time()
        cmd = [self.semgrep_path] + args

        try:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
            stdout, stderr = await asyncio.wait_for(
                proc.communicate(), timeout=self.timeout
            )
            output = stdout.decode("utf-8", errors="replace")
            exit_code = proc.returncode or 0
            return output, exit_code, time.time() - start

        except asyncio.TimeoutError:
            try:
                proc.kill()
            except Exception:
                pass
            return "", -1, time.time() - start
        except FileNotFoundError:
            return f"semgrep not found at {self.semgrep_path}", -1, time.time() - start
        except Exception as e:
            return f"semgrep error: {e}", -1, time.time() - start

    async def scan(self, target_path: str, rules: str = "auto") -> SemgrepResult:
        """Scan target path with semgrep. Rules: 'auto' for default, or path to rules file."""
        args = ["--json", "--quiet"]
        if rules == "auto":
            args += ["--config", "auto"]
        else:
            args += ["--config", rules]
        args.append(target_path)

        output, exit_code, duration = await self._run_semgrep(args)
        return self._parse_output(output, exit_code, duration)

    async def scan_custom(self, target_path: str, rule_file: str | None = None) -> SemgrepResult:
        """Scan with custom web vulnerability rules."""
        if not rule_file:
            rule_file = await self._ensure_rules()

        args = [
            "--json", "--quiet",
            "--config", rule_file,
            "--severity", "WARNING,ERROR",
            target_path,
        ]

        output, exit_code, duration = await self._run_semgrep(args)
        return self._parse_output(output, exit_code, duration)

    async def scan_secrets(self, target_path: str) -> SemgrepResult:
        """Scan specifically for hardcoded secrets."""
        args = [
            "--json", "--quiet",
            "--config", "p/secrets",
            target_path,
        ]

        output, exit_code, duration = await self._run_semgrep(args)
        return self._parse_output(output, exit_code, duration)

    def _parse_output(self, output: str, exit_code: int, duration: float) -> SemgrepResult:
        """Parse semgrep JSON output into structured findings."""
        findings = []
        parsed_output = output

        if exit_code == 0 and output:
            try:
                data = json.loads(output)
                results = data.get("results", [])

                for r in results:
                    severity_map = {"ERROR": "high", "WARNING": "medium", "INFO": "info"}
                    severity = severity_map.get(r.get("extra", {}).get("severity", ""), "info")

                    findings.append({
                        "severity": severity,
                        "title": f"Semgrep: {r.get('check_id', 'unknown')}",
                        "description": r.get("extra", {}).get("message", ""),
                        "evidence": (
                            f"File: {r.get('path', 'unknown')}:{r.get('start', {}).get('line', 0)}\n"
                            f"Code: {r.get('extra', {}).get('lines', '')}"
                        ),
                        "tool": "semgrep",
                        "phase": "vuln-analysis",
                        "cwe": r.get("extra", {}).get("metadata", {}).get("cwe", []),
                        "file": r.get("path", ""),
                        "line": r.get("start", {}).get("line", 0),
                    })

            except json.JSONDecodeError:
                # If not JSON, treat as plain output
                for line in output.split("\n"):
                    if "warning" in line.lower() or "error" in line.lower():
                        findings.append({
                            "severity": "info",
                            "title": "Semgrep Output",
                            "description": line,
                            "tool": "semgrep",
                            "phase": "vuln-analysis",
                        })

        return SemgrepResult(
            output=parsed_output,
            exit_code=exit_code,
            duration=duration,
            parsed_findings=findings,
        )

    async def close(self):
        """Cleanup temp files."""
        if self._rules_file:
            import os
            try:
                os.unlink(self._rules_file)
            except Exception:
                pass
            self._rules_file = None
