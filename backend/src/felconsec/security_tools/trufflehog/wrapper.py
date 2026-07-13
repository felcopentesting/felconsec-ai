"""TruffleHog wrapper — secret/credential scanning."""
from __future__ import annotations

import json
import shutil
from typing import Any

from felconsec.core.errors import ToolExecutionError
from felconsec.security_tools.base import BaseTool
from felconsec.core.interfaces.tool import Finding, ToolResult

TOOL_AVAILABLE: bool = shutil.which("trufflehog") is not None
TOOL_BIN: str = shutil.which("trufflehog") or "trufflehog"


class TrufflehogTool(BaseTool):
    name: str = "trufflehog"
    description: str = "TruffleHog — secrets detection across git repos, filesystems, and S3"
    version: str = "3.82"
    input_schema: dict[str, Any] = {
        "type": "object",
        "properties": {
            "scan_type": {
                "type": "string",
                "enum": ["git", "filesystem", "s3"],
                "description": "Scan target type: git repo, local filesystem, or S3 bucket",
                "default": "filesystem",
            },
            "entropy_only": {
                "type": "boolean",
                "description": "Only use entropy detection (no regex patterns)",
                "default": False,
            },
            "no_entropy": {
                "type": "boolean",
                "description": "Disable entropy detection (regex patterns only)",
                "default": False,
            },
            "include_detectors": {
                "type": "string",
                "description": "Only use specified detectors (comma-separated)",
                "default": "",
            },
            "exclude_detectors": {
                "type": "string",
                "description": "Exclude specified detectors (comma-separated)",
                "default": "",
            },
            "concurrency": {
                "type": "integer",
                "description": "Worker concurrency",
                "default": 4,
            },
            "max_depth": {
                "type": "integer",
                "description": "Max git history depth for git scans (0 = full)",
                "default": 0,
            },
            "branch": {
                "type": "string",
                "description": "Branch to scan (git scans)",
                "default": "",
            },
            "since_commit": {
                "type": "string",
                "description": "Scan from this commit hash (git scans)",
                "default": "",
            },
        },
    }
    requires_target: bool = True
    default_timeout: int = 600

    def build_command(self, target: str, params: dict[str, Any]) -> str:
        if not TOOL_AVAILABLE:
            raise ToolExecutionError("trufflehog is not installed on this host")

        scan_type = params.get("scan_type", "filesystem")
        concurrency = params.get("concurrency", 4)

        cmd = f"{TOOL_BIN} {scan_type} --json --concurrency={concurrency}"

        if params.get("entropy_only", False):
            cmd += " --entropy-only"
        if params.get("no_entropy", False):
            cmd += " --no-entropy"

        include = params.get("include_detectors", "")
        if include:
            cmd += f" --include-detectors={include}"

        exclude = params.get("exclude_detectors", "")
        if exclude:
            cmd += f" --exclude-detectors={exclude}"

        if scan_type == "git":
            branch = params.get("branch", "")
            if branch:
                cmd += f" --branch={branch}"
            since_commit = params.get("since_commit", "")
            if since_commit:
                cmd += f" --since-commit={since_commit}"
            max_depth = params.get("max_depth", 0)
            if max_depth > 0:
                cmd += f" --max-depth={max_depth}"

        cmd += f" file://{target}" if scan_type == "filesystem" else f" {target}"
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
            result.error = "No output from trufflehog (no secrets found)"
            result.success = True
            return result

        if exit_code != 0:
            result.error = raw_stderr.strip() or "trufflehog exited with code %d" % exit_code
            result.evidence = raw_stderr[:5000]
            return result

        findings: list[Finding] = []
        result.metadata["secrets"] = []

        for line in raw_stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue

            source_metadata = entry.get("SourceMetadata", {}) or {}
            data = source_metadata.get("Data", {}) or {}

            # Common fields across scan types
            detector = entry.get("DetectorName", "")
            detector_type = entry.get("DetectorType", 0)
            verified = entry.get("Verified", False)
            raw_v2 = entry.get("RawV2", "") or entry.get("Raw", "") or ""
            redacted = entry.get("Redacted", "") or ""
            decoder_name = entry.get("DecoderName", "")

            # Git-specific fields
            commit = data.get("commit", "") or ""
            file_path = data.get("file", data.get("path", ""))
            email = data.get("email", "") or ""
            timestamp = data.get("timestamp", "") or ""
            repo = data.get("repo", data.get("repository", "")) or ""
            line_number = data.get("line", 0) or 0

            severity = "critical" if verified else "high" if raw_v2 else "medium"

            title_parts = [f"{'[VERIFIED] ' if verified else ''}{detector}"]
            if decoder_name:
                title_parts.append(f"({decoder_name})")
            if file_path:
                title_parts.append(f"in {file_path}")
            title = " ".join(title_parts)

            desc_parts = [f"TruffleHog detected {detector}"]
            if file_path:
                desc_parts.append(f"in {file_path}")
                if line_number:
                    desc_parts.append(f"at line {line_number}")
            if commit:
                desc_parts.append(f"commit {commit[:12]}")
            if email:
                desc_parts.append(f"author {email}")

            evidence_parts = []
            if redacted:
                evidence_parts.append(f"Secret: {redacted}")
            else:
                evidence_parts.append(f"Detected at line {line_number}" if line_number else "Detected")

            result.metadata["secrets"].append({
                "detector": detector,
                "verified": verified,
                "file_path": file_path,
                "line_number": line_number,
                "commit": commit[:12] if commit else "",
                "decoder_name": decoder_name,
            })

            findings.append(Finding(
                title=title,
                description=" — ".join(desc_parts),
                severity=severity,
                tool_name=self.name,
                target=target,
                evidence="\n".join(evidence_parts),
                reproduction=f"trufflehog {params.get('scan_type', 'filesystem')} --json {target}",
                impact="Exposed credentials can lead to unauthorized access, data breach, or privilege escalation.",
                likelihood="high" if verified else "medium",
                patch=f"Rotate the exposed secret immediately. Remove it from {file_path if file_path else 'the scanned location'} and revoke access. Review git history with BFG or git-filter-repo.",
                metadata={
                    "detector": detector,
                    "detector_type": detector_type,
                    "verified": verified,
                    "raw_length": len(raw_v2),
                    "decoder_name": decoder_name,
                    "file_path": file_path,
                    "line_number": line_number,
                    "commit": commit[:12] if commit else "",
                    "author_email": email,
                    "timestamp": timestamp,
                    "repo": repo,
                },
            ))

        result.findings = findings
        result.evidence = raw_stdout[:10000]
        result.success = True
        return result
