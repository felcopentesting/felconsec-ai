"""CodeAgent — Static analysis and source code security agent.
Runs semgrep, AST analysis, and secrets detection on source code
to find injection, XSS, SSRF, hardcoded secrets, and misconfigurations."""
from __future__ import annotations

import json
import logging
import os
import re
from pathlib import Path
from typing import Any

from ..providers.base import LLMProvider
from ..tools.runner import ToolRunner

logger = logging.getLogger(__name__)

CODE_SYSTEM = """You are a Static Application Security Testing (SAST) Analyst. Your job:
1. Analyze semgrep scan results for security vulnerabilities
2. Identify SQL injection, XSS, SSRF, command injection, path traversal patterns
3. Detect hardcoded secrets: API keys, tokens, passwords, private keys
4. Evaluate code patterns for security anti-patterns
5. Provide file:line evidence for every finding

VULNERABILITY PATTERNS:
- SQL Injection: string concatenation in SQL queries, unsanitized user input in queries
- XSS: innerHTML, document.write, eval(), dangerouslySetInnerHTML, unescaped output
- SSRF: user-controlled URLs passed to HTTP clients, file_get_contents, requests.get with user input
- Command Injection: os.system(), subprocess.call with shell=True, exec(), eval()
- Path Traversal: file operations with user-controlled paths, ../ traversal
- Hardcoded Secrets: API keys, tokens, passwords, AWS keys, private keys in source
- Insecure Deserialization: pickle.loads, yaml.load (unsafe), eval() on user data
- Weak Crypto: MD5/SHA1 for passwords, hardcoded IVs, ECB mode

OUTPUT FORMAT:
For each finding:
- File path and line number (file:line)
- Vulnerability class
- Severity (critical/high/medium/low/info)
- Code snippet showing the issue
- CWE ID
- Remediation with secure alternative code"""

# Semgrep custom rules for web vulnerability detection
SEMGREP_RULES = """rules:
  - id: python-sql-injection
    pattern: |
      $QUERY = "..." + $INPUT
      ...
      $CURSOR.execute($QUERY)
    message: "SQL injection via string concatenation"
    languages: [python]
    severity: ERROR
    metadata:
      cwe: CWE-89

  - id: python-sql-injection-format
    pattern: |
      $QUERY = f"...{$INPUT}..."
      ...
      $CURSOR.execute($QUERY)
    message: "SQL injection via f-string formatting"
    languages: [python]
    severity: ERROR
    metadata:
      cwe: CWE-89

  - id: python-command-injection
    pattern: os.system($INPUT)
    message: "Command injection via os.system()"
    languages: [python]
    severity: ERROR
    metadata:
      cwe: CWE-78

  - id: python-command-injection-subprocess
    patterns:
      - pattern: subprocess.call(..., shell=True, ...)
    message: "Command injection via subprocess with shell=True"
    languages: [python]
    severity: ERROR
    metadata:
      cwe: CWE-78

  - id: python-eval-exec
    pattern: eval($INPUT)
    message: "Code injection via eval()"
    languages: [python]
    severity: ERROR
    metadata:
      cwe: CWE-95

  - id: python-deserialization
    pattern: pickle.loads($INPUT)
    message: "Insecure deserialization via pickle.loads()"
    languages: [python]
    severity: ERROR
    metadata:
      cwe: CWE-502

  - id: python-ssrf-requests
    pattern: requests.get($INPUT, ...)
    message: "Potential SSRF — user input in HTTP request"
    languages: [python]
    severity: WARNING
    metadata:
      cwe: CWE-918

  - id: python-path-traversal
    pattern: open($INPUT, ...)
    message: "Potential path traversal via user-controlled file path"
    languages: [python]
    severity: WARNING
    metadata:
      cwe: CWE-22

  - id: javascript-xss-innerhtml
    pattern: $EL.innerHTML = $INPUT
    message: "XSS via innerHTML assignment"
    languages: [javascript, typescript]
    severity: WARNING
    metadata:
      cwe: CWE-79

  - id: javascript-eval
    pattern: eval($INPUT)
    message: "Code injection via eval()"
    languages: [javascript, typescript]
    severity: ERROR
    metadata:
      cwe: CWE-95

  - id: javascript-document-write
    pattern: document.write($INPUT)
    message: "XSS via document.write()"
    languages: [javascript, typescript]
    severity: WARNING
    metadata:
      cwe: CWE-79

  - id: nodejs-command-injection
    pattern: child_process.exec($INPUT)
    message: "Command injection via child_process.exec()"
    languages: [javascript, typescript]
    severity: ERROR
    metadata:
      cwe: CWE-78

  - id: java-sql-injection
    pattern: |
      String $Q = "..." + $INPUT;
      ...
      $STMT.execute($Q);
    message: "SQL injection via string concatenation"
    languages: [java]
    severity: ERROR
    metadata:
      cwe: CWE-89

  - id: go-sql-injection
    pattern: |
      $Q = fmt.Sprintf("..." + $INPUT)
      ...
      $DB.Query($Q)
    message: "SQL injection via fmt.Sprintf"
    languages: [go]
    severity: ERROR
    metadata:
      cwe: CWE-89

  - id: hardcoded-aws-key
    pattern-regex: (?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}
    message: "Hardcoded AWS access key"
    languages: [python, javascript, go, java]
    severity: ERROR
    metadata:
      cwe: CWE-798

  - id: hardcoded-api-key
    pattern-regex: (?:api[_-]?key|apikey|api[_-]?secret)['"\\s]*[:=]\\s*['\"]([^'\"]+)['\"]
    message: "Hardcoded API key"
    languages: [python, javascript, go, java]
    severity: WARNING
    metadata:
      cwe: CWE-798

  - id: hardcoded-password
    pattern-regex: (?:password|passwd|pwd)['"\\s]*[:=]\\s*['\"]([^'\"]+)['\"]
    message: "Hardcoded password"
    languages: [python, javascript, go, java]
    severity: WARNING
    metadata:
      cwe: CWE-798

  - id: hardcoded-private-key
    pattern-regex: -----BEGIN (?:RSA |EC )?PRIVATE KEY-----
    message: "Hardcoded private key"
    languages: [python, javascript, go, java]
    severity: ERROR
    metadata:
      cwe: CWE-798

  - id: insecure-random
    pattern: random.random()
    message: "Insecure random number generation for security context"
    languages: [python]
    severity: WARNING
    metadata:
      cwe: CWE-330

  - id: insecure-jwt-none
    pattern-regex: 'algorithm['"\\s]*[:=]\\s*['\"]none['\"]
    message: "JWT none algorithm"
    languages: [python, javascript]
    severity: ERROR
    metadata:
      cwe: CWE-327
"""


class CodeAgent:
    """Static analysis agent using semgrep, AST patterns, and secrets detection."""

    def __init__(self, provider: LLMProvider, tool_runner: ToolRunner):
        self.provider = provider
        self.tools = tool_runner
        self._rules_dir = None

    async def _ensure_semgrep_rules(self) -> str:
        """Write custom semgrep rules to a temp file and return the path."""
        if self._rules_dir:
            return self._rules_dir
        rules_dir = Path("/tmp/penkimi/semgrep-rules")
        rules_dir.mkdir(parents=True, exist_ok=True)
        rules_file = rules_dir / "web-vulns.yaml"
        rules_file.write_text(SEMGREP_RULES)
        self._rules_dir = str(rules_dir)
        return self._rules_dir

    # ── Semgrep Scanning ───────────────────────────────────────────

    async def run_semgrep(self, target_path: str, session_id: str) -> dict[str, Any]:
        """Run semgrep with custom web vulnerability rules on the codebase."""
        rules_dir = await self._ensure_semgrep_rules()
        findings = []

        # Run semgrep with custom rules
        result = await self.tools.run(
            "semgrep", [
                "--config", rules_dir,
                "--json",
                "--max-target-bytes", "1048576",  # 1MB max file size
                "--timeout", "30",
                "--jobs", "2",
                target_path,
            ], target_path, session_id,
            timeout=120,
        )

        if result.exit_code != 0 and not result.output:
            # semgrep may not be installed — fall back to pattern-based analysis
            logger.warning("semgrep not available or failed: %s", result.output)
            return {"findings": [], "raw_output": result.output}

        try:
            data = json.loads(result.output) if result.output.strip().startswith("{") else {}
            results_list = data.get("results", [])

            for r in results_list:
                finding = {
                    "severity": self._map_semgrep_severity(r.get("extra", {}).get("severity", "WARNING")),
                    "title": r.get("check_id", "Unknown Rule"),
                    "file": r.get("path", ""),
                    "line": r.get("start", {}).get("line", 0),
                    "end_line": r.get("end", {}).get("line", 0),
                    "code_snippet": r.get("extra", {}).get("lines", ""),
                    "message": r.get("extra", {}).get("message", ""),
                    "cwe": self._extract_cwe(r),
                    "phase": "code-analysis",
                    "tool": "semgrep",
                }
                findings.append(finding)

        except json.JSONDecodeError as e:
            logger.warning("Failed to parse semgrep output: %s", e)
            # Try to extract findings from raw output
            findings.extend(self._parse_semgrep_text(result.output))

        return {"findings": findings, "raw_output": result.output[:2000]}

    def _map_semgrep_severity(self, semgrep_sev: str) -> str:
        """Map semgrep severity to our severity scale."""
        mapping = {
            "ERROR": "high",
            "WARNING": "medium",
            "INFO": "low",
        }
        return mapping.get(semgrep_sev.upper(), "medium")

    def _extract_cwe(self, result: dict) -> str:
        """Extract CWE ID from semgrep result metadata."""
        metadata = result.get("extra", {}).get("metadata", {})
        cwe = metadata.get("cwe", "")
        if isinstance(cwe, list):
            return cwe[0] if cwe else ""
        return str(cwe)

    def _parse_semgrep_text(self, output: str) -> list[dict]:
        """Parse semgrep text output as fallback when JSON parsing fails."""
        findings = []
        current_finding = None

        for line in output.split("\n"):
            line = line.strip()
            if not line:
                continue

            # Look for rule ID lines
            if line.startswith("semgrep/") or ("rule:" in line.lower()):
                if current_finding:
                    findings.append(current_finding)
                current_finding = {
                    "severity": "medium",
                    "title": line,
                    "file": "",
                    "line": 0,
                    "code_snippet": "",
                    "message": "",
                    "phase": "code-analysis",
                    "tool": "semgrep",
                }
            elif current_finding and (".py:" in line or ".js:" in line or ".java:" in line):
                # File:line reference
                parts = line.split(":")
                if len(parts) >= 2:
                    current_finding["file"] = parts[0]
                    try:
                        current_finding["line"] = int(parts[1])
                    except ValueError:
                        pass

        if current_finding:
            findings.append(current_finding)

        return findings

    # ── Secrets Detection ───────────────────────────────────────────

    async def detect_secrets(self, target_path: str, session_id: str) -> list[dict]:
        """Detect hardcoded secrets in source code using regex patterns."""
        findings = []

        # Secret patterns to search for
        secret_patterns = [
            {
                "name": "AWS Access Key",
                "regex": r"(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}",
                "severity": "critical",
                "cwe": "CWE-798",
            },
            {
                "name": "AWS Secret Key",
                "regex": r"(?:aws[_-]?secret[_-]?access[_-]?key)['\"\\s]*[:=]\\s*['\"]([A-Za-z0-9/+=]{40})['\"]",
                "severity": "critical",
                "cwe": "CWE-798",
            },
            {
                "name": "GitHub Token",
                "regex": r"gh[pousr]_[A-Za-z0-9_]{36,255}",
                "severity": "critical",
                "cwe": "CWE-798",
            },
            {
                "name": "GitHub Fine-Grained Token",
                "regex": r"github_pat_[A-Za-z0-9_]{22,255}",
                "severity": "critical",
                "cwe": "CWE-798",
            },
            {
                "name": "Private Key",
                "regex": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----",
                "severity": "critical",
                "cwe": "CWE-798",
            },
            {
                "name": "Generic API Key",
                "regex": r"(?:api[_-]?key|apikey|api[_-]?secret|secret[_-]?key)['\"\\s]*[:=]\\s*['\"]([A-Za-z0-9_\\-]{20,})['\"]",
                "severity": "high",
                "cwe": "CWE-798",
            },
            {
                "name": "Password Assignment",
                "regex": r"(?:password|passwd|pwd|pass)['\"\\s]*[:=]\\s*['\"]([^'\"\\s]{6,})['\"]",
                "severity": "high",
                "cwe": "CWE-798",
            },
            {
                "name": "JWT Token",
                "regex": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+",
                "severity": "medium",
                "cwe": "CWE-798",
            },
            {
                "name": "Slack Token",
                "regex": r"xox[baprs]-[0-9a-zA-Z\\-]{10,}",
                "severity": "critical",
                "cwe": "CWE-798",
            },
            {
                "name": "Stripe Key",
                "regex": r"[sr]k_(?:live|test)_[0-9a-zA-Z]{24,}",
                "severity": "critical",
                "cwe": "CWE-798",
            },
            {
                "name": "Google API Key",
                "regex": r"AIza[0-9A-Za-z_-]{35}",
                "severity": "high",
                "cwe": "CWE-798",
            },
            {
                "name": "Heroku API Key",
                "regex": r"(?:heroku[_-]?api[_-]?key)['\"\\s]*[:=]\\s*['\"]([0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})['\"]",
                "severity": "critical",
                "cwe": "CWE-798",
            },
            {
                "name": "Twilio API Key",
                "regex": r"SK[0-9a-fA-F]{32}",
                "severity": "high",
                "cwe": "CWE-798",
            },
            {
                "name": "SendGrid Key",
                "regex": r"SG\\.[A-Za-z0-9_-]{22,}\\.[A-Za-z0-9_-]{43,}",
                "severity": "high",
                "cwe": "CWE-798",
            },
            {
                "name": "Generic Secret",
                "regex": r"(?:secret|token|credential|auth)['\"\\s]*[:=]\\s*['\"]([A-Za-z0-9_\\-]{16,})['\"]",
                "severity": "medium",
                "cwe": "CWE-798",
            },
        ]

        # Use grep via tool_runner for file scanning
        file_extensions = ["*.py", "*.js", "*.ts", "*.jsx", "*.tsx", "*.go", "*.java", "*.rb", "*.php"]
        exclude_dirs = ["node_modules", ".git", "__pycache__", "venv", ".venv", "vendor", "dist", "build"]

        for ext in file_extensions:
            result = await self.tools.run(
                "grep", [
                    "-rn",
                    "--include", ext,
                    *[f"--exclude-dir={d}" for d in exclude_dirs],
                    "-E", "|".join(p["regex"] for p in secret_patterns[:5]),  # Top patterns
                    target_path,
                ], target_path, session_id,
                timeout=30,
            )

            if result.exit_code == 0 and result.output:
                for line in result.output.split("\n"):
                    if not line.strip():
                        continue
                    # Parse file:line:content
                    parts = line.split(":", 2)
                    if len(parts) < 3:
                        continue
                    filepath, lineno, content = parts[0], parts[1], parts[2]

                    # Match against each pattern
                    for pattern in secret_patterns:
                        if re.search(pattern["regex"], content, re.IGNORECASE):
                            findings.append({
                                "severity": pattern["severity"],
                                "title": f"Hardcoded {pattern['name']}",
                                "file": filepath.strip(),
                                "line": int(lineno.strip()) if lineno.strip().isdigit() else 0,
                                "code_snippet": content.strip()[:200],
                                "cwe": pattern["cwe"],
                                "phase": "code-analysis",
                                "tool": "secrets-detection",
                                "remediation": "Move secrets to environment variables or a secrets manager (Vault, AWS Secrets Manager, etc.).",
                            })
                            break  # Only match first pattern per line

        return findings

    # ── AST-Based Analysis ──────────────────────────────────────────

    async def ast_analysis(self, target_path: str, session_id: str) -> list[dict]:
        """Run additional pattern-based analysis using grep/ripgrep for common vuln patterns."""
        findings = []

        # Dangerous function patterns
        dangerous_patterns = [
            {
                "name": "eval() usage",
                "regex": r"\\beval\\s*\\(",
                "severity": "high",
                "cwe": "CWE-95",
                "file_glob": "*.py",
            },
            {
                "name": "exec() usage",
                "regex": r"\\bexec\\s*\\(",
                "severity": "high",
                "cwe": "CWE-95",
                "file_glob": "*.py",
            },
            {
                "name": "shell=True in subprocess",
                "regex": r"shell\\s*=\\s*True",
                "severity": "high",
                "cwe": "CWE-78",
                "file_glob": "*.py",
            },
            {
                "name": "os.system() usage",
                "regex": r"\\bos\\.system\\s*\\(",
                "severity": "high",
                "cwe": "CWE-78",
                "file_glob": "*.py",
            },
            {
                "name": "pickle.loads() usage",
                "regex": r"pickle\\.loads?\\s*\\(",
                "severity": "high",
                "cwe": "CWE-502",
                "file_glob": "*.py",
            },
            {
                "name": "yaml.load() without SafeLoader",
                "regex": r"yaml\\.load\\s*\\([^)]*\\)",
                "severity": "medium",
                "cwe": "CWE-502",
                "file_glob": "*.py",
            },
            {
                "name": "innerHTML assignment (JS)",
                "regex": r"\\.innerHTML\\s*=",
                "severity": "medium",
                "cwe": "CWE-79",
                "file_glob": "*.{js,ts,jsx,tsx}",
            },
            {
                "name": "dangerouslySetInnerHTML (React)",
                "regex": r"dangerouslySetInnerHTML\\s*=\\s*\\{",
                "severity": "medium",
                "cwe": "CWE-79",
                "file_glob": "*.{jsx,tsx}",
            },
            {
                "name": "document.write() usage",
                "regex": r"document\\.write\\s*\\(",
                "severity": "medium",
                "cwe": "CWE-79",
                "file_glob": "*.{js,ts,html}",
            },
            {
                "name": "child_process.exec() (Node.js)",
                "regex": r"child_process\\.exec\\s*\\(",
                "severity": "high",
                "cwe": "CWE-78",
                "file_glob": "*.{js,ts}",
            },
            {
                "name": "md5() usage for security",
                "regex": r"(?:md5|hashlib\\.md5)\\s*\\(",
                "severity": "medium",
                "cwe": "CWE-328",
                "file_glob": "*.py",
            },
            {
                "name": "Debug mode in production config",
                "regex": r"DEBUG\\s*=\\s*True",
                "severity": "medium",
                "cwe": "CWE-489",
                "file_glob": "*.py",
            },
            {
                "name": "Wildcard CORS",
                "regex": r"Access-Control-Allow-Origin.*\\*",
                "severity": "medium",
                "cwe": "CWE-942",
                "file_glob": "*.{py,js,ts,go,java}",
            },
            {
                "name": "SQL string concatenation",
                "regex": r"(?:execute|query)\\s*\\(\\s*[\"'].*%s.*[\"']\\s*\\+|execute\\s*\\(\\s*f['\"]",
                "severity": "critical",
                "cwe": "CWE-89",
                "file_glob": "*.py",
            },
            {
                "name": "Hardcoded IV in crypto",
                "regex": r"(?:iv|nonce|salt)\\s*=\\s*b?['\"][^'\"]{8,}['\"]",
                "severity": "medium",
                "cwe": "CWE-329",
                "file_glob": "*.{py,js,java}",
            },
        ]

        exclude_dirs = ["node_modules", ".git", "__pycache__", "venv", ".venv", "vendor", "dist", "build"]

        for pattern in dangerous_patterns:
            result = await self.tools.run(
                "grep", [
                    "-rn",
                    "--include", pattern.get("file_glob", "*"),
                    *[f"--exclude-dir={d}" for d in exclude_dirs],
                    "-E", pattern["regex"],
                    target_path,
                ], target_path, session_id,
                timeout=15,
            )

            if result.exit_code == 0 and result.output:
                for line in result.output.split("\n"):
                    if not line.strip():
                        continue
                    parts = line.split(":", 2)
                    if len(parts) < 3:
                        continue
                    filepath, lineno, content = parts[0], parts[1], parts[2]

                    # Skip false positives (e.g., eval in comments)
                    content_stripped = content.strip()
                    if content_stripped.startswith("#") or content_stripped.startswith("//"):
                        continue

                    findings.append({
                        "severity": pattern["severity"],
                        "title": f"Vulnerable Pattern: {pattern['name']}",
                        "file": filepath.strip(),
                        "line": int(lineno.strip()) if lineno.strip().isdigit() else 0,
                        "code_snippet": content_stripped[:200],
                        "cwe": pattern["cwe"],
                        "phase": "code-analysis",
                        "tool": "ast-analysis",
                        "remediation": self._get_remediation(pattern["cwe"]),
                    })

        return findings

    def _get_remediation(self, cwe: str) -> str:
        """Return remediation advice based on CWE ID."""
        remediations = {
            "CWE-95": "Avoid eval()/exec(). Use ast.literal_eval() for Python, JSON.parse() for JS.",
            "CWE-78": "Use subprocess.run() with list args (shell=False). Never pass user input to shell commands.",
            "CWE-502": "Use json.loads() instead of pickle. If pickle is required, restrict allowed classes.",
            "CWE-79": "Use textContent/innerText instead of innerHTML. Sanitize with DOMPurify if HTML is needed.",
            "CWE-89": "Use parameterized queries/prepared statements. Never concatenate user input into SQL.",
            "CWE-328": "Use bcrypt/scrypt/argon2 for passwords. Use SHA-256+ for integrity checks.",
            "CWE-489": "Disable DEBUG mode in production. Use environment variables for configuration.",
            "CWE-942": "Whitelist specific origins. Never use wildcard (*) with credentials.",
            "CWE-798": "Store secrets in environment variables or a secrets manager. Never hardcode credentials.",
            "CWE-329": "Generate random IVs/nonces using os.urandom() or secrets module. Never reuse IVs.",
        }
        return remediations.get(cwe, "Review the code pattern and apply security best practices.")

    # ── Main Runner ─────────────────────────────────────────────────

    async def run(self, target: str, session_id: str,
                  source_path: str | None = None,
                  tests: list[str] | None = None,
                  **kwargs) -> dict[str, Any]:
        """Run static analysis on target source code.

        Args:
            target: Target URL/domain for context (used in summary)
            session_id: Unique session identifier
            source_path: Path to source code directory. If None, uses target as path.
            tests: List of tests. Options: semgrep, secrets, ast
        """
        logger.info("code_agent start: %s session=%s source=%s", target, session_id, source_path)
        all_findings = []
        results = {}

        code_path = source_path or target
        active_tests = tests or ["semgrep", "secrets", "ast"]

        try:
            if "semgrep" in active_tests:
                semgrep_result = await self.run_semgrep(code_path, session_id)
                all_findings.extend(semgrep_result.get("findings", []))
                results["semgrep"] = {
                    "findings_count": len(semgrep_result.get("findings", [])),
                }

            if "secrets" in active_tests:
                secrets_findings = await self.detect_secrets(code_path, session_id)
                all_findings.extend(secrets_findings)
                results["secrets"] = {
                    "findings_count": len(secrets_findings),
                }

            if "ast" in active_tests:
                ast_findings = await self.ast_analysis(code_path, session_id)
                all_findings.extend(ast_findings)
                results["ast"] = {
                    "findings_count": len(ast_findings),
                }

        except Exception as e:
            logger.error("code_agent error: %s", e)
            results["error"] = str(e)

        # Deduplicate findings by file:line
        seen = set()
        deduplicated = []
        for f in all_findings:
            key = (f.get("file", ""), f.get("line", 0), f.get("title", ""))
            if key not in seen:
                seen.add(key)
                deduplicated.append(f)
        all_findings = deduplicated

        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        all_findings.sort(key=lambda f: severity_order.get(f.get("severity", "info"), 5))

        # File-level summary
        files_with_findings = set(f.get("file", "") for f in all_findings if f.get("file"))
        results["files_scanned"] = len(files_with_findings)

        summary = await self.provider.structured_chat(
            messages=[{"role": "user", "content": (
                f"Synthesize static analysis findings for codebase at {code_path}.\n"
                f"Total findings: {len(all_findings)}\n"
                f"Files with issues: {len(files_with_findings)}\n"
                f"Tests run: {', '.join(active_tests)}\n\n"
                + "\n".join(
                    f"[{f.get('severity', 'info').upper()}] {f.get('title', 'N/A')} "
                    f"({f.get('file', '')}:{f.get('line', '')})"
                    for f in all_findings[:25]
                )
            )}],
            system_prompt=CODE_SYSTEM,
        )

        return {
            "agent": "code",
            "findings": all_findings,
            "assets": [],
            "summary": summary,
            "test_results": results,
            "next_phase": "proxy-analysis",
        }
