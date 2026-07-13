"""Tool output parsers — convert raw tool stdout into structured findings and assets.
Each parser function accepts (stdout, target) and returns {"findings": [...], "assets": [...]}.

Register new parsers with @register_parser('tool_name')."""
from __future__ import annotations

import json
import logging
import re
from typing import Any, Callable

logger = logging.getLogger(__name__)

_parsers: dict[str, Callable[[str, str], dict[str, list]]] = {}

ParserFn = Callable[[str, str], dict[str, list]]


def register_parser(tool_name: str):
    """Decorator to register a parser for a specific tool."""
    def decorator(fn: ParserFn) -> ParserFn:
        _parsers[tool_name] = fn
        return fn
    return decorator


def get_parser(tool_name: str) -> ParserFn | None:
    return _parsers.get(tool_name)


# ── Parsers ────────────────────────────────────────────────

@register_parser("whois")
def parse_whois(out: str, target: str) -> dict[str, list]:
    """Extract registrar, org, netblock from whois output."""
    assets = []
    findings = []
    for key in ("OrgName", "Registrant Organization", "netname", "organisation"):
        m = re.search(rf"^{key}:\s*(.+)$", out, re.MULTILINE)
        if m:
            assets.append({"type": "whois_org", "value": m.group(1).strip()})
    # Look for inetnum / CIDR
    for cidr in re.findall(r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}/\d+", out):
        assets.append({"type": "cidr", "value": cidr})
    return {"findings": findings, "assets": assets}


@register_parser("nmap")
def parse_nmap(out: str, target: str) -> dict[str, list]:
    """Extract open ports, services, and CVE hits from nmap output."""
    assets = []
    findings = []
    port_pattern = re.compile(r"^(\d+)/(tcp|udp)\s+open\s+(\S+)", re.MULTILINE)
    for m in port_pattern.finditer(out):
        port = m.group(1)
        proto = m.group(2)
        service = m.group(3)
        assets.append({"type": "port", "value": f"{port}/{proto}", "metadata": {"service": service, "target": target}})
    # CVE / vuln script output
    for cve in re.findall(r"CVE-\d{4}-\d{4,}", out):
        findings.append({
            "severity": "high", "title": f"Potential {cve}",
            "description": f"Nmap identified {cve} via vuln script",
            "evidence": cve, "tool": "nmap", "cwe": "", "cvss": 0.0,
        })
    return {"findings": findings, "assets": assets}


@register_parser("gobuster")
def parse_gobuster(out: str, target: str) -> dict[str, list]:
    """Extract discovered directories and files."""
    assets = []
    for line in out.splitlines():
        parts = line.split()
        if line.startswith("/") and len(parts) >= 3:
            path = parts[0]
            status = parts[1]
            assets.append({"type": "url", "value": f"{target.rstrip('/')}{path}",
                          "metadata": {"status": status}})
    return {"findings": [], "assets": assets}


@register_parser("whatweb")
def parse_whatweb(out: str, target: str) -> dict[str, list]:
    """Extract technology fingerprints from whatweb output."""
    assets = []
    # whatweb: http://target.com [Title, Apache/2.4.41, PHP/7.4, ...]
    techs = re.findall(r"\[([^\]]+)\]", out)
    if techs:
        entries = [t.strip() for t in techs[0].split(",")]
        for e in entries:
            e = e.strip()
            if " " in e:
                name = e.rsplit("/", 1)[0].strip()
            else:
                name = e
            assets.append({"type": "technology", "value": e, "metadata": {"target": target}})
    return {"findings": [], "assets": assets}


@register_parser("dig")
def parse_dig(out: str, target: str) -> dict[str, list]:
    """Extract DNS records from dig output."""
    assets = []
    for m in re.finditer(r"^([^\s]+)\s+\d+\s+IN\s+(A|AAAA|MX|TXT|CNAME|NS)\s+(.+)$", out, re.MULTILINE):
        assets.append({"type": f"dns_{m.group(2).lower()}", "value": m.group(3).strip()})
    return {"findings": [], "assets": assets}


@register_parser("wafw00f")
def parse_wafw00f(out: str, target: str) -> dict[str, list]:
    """Extract WAF detection results."""
    findings = []
    if "is behind" in out:
        m = re.search(r"is behind (.+?) WAF", out)
        waf_name = m.group(1).strip() if m else "Unknown"
        findings.append({
            "severity": "info", "title": f"WAF Detected: {waf_name}",
            "description": f"WAF detected at {target}: {waf_name}",
            "evidence": out[:500], "tool": "wafw00f", "phase": "recon",
        })
    return {"findings": findings, "assets": [{"type": "waf", "value": waf_name if 'waf_name' in locals() else "none"}]}


@register_parser("sslscan")
def parse_sslscan(out: str, target: str) -> dict[str, list]:
    """Extract SSL/TLS weaknesses."""
    findings = []
    for line in out.splitlines():
        if "WEAK" in line or "vulnerable" in line.lower():
            findings.append({
                "severity": "medium", "title": f"SSL weakness: {line.strip()}",
                "description": f"SSL/TLS weakness detected on {target}",
                "evidence": line.strip(), "tool": "sslscan", "phase": "recon",
            })
    return {"findings": findings, "assets": []}


@register_parser("nikto")
def parse_nikto(out: str, target: str) -> dict[str, list]:
    """Extract nikto findings."""
    findings = []
    for line in out.splitlines():
        if "+" in line[:5] and "INFO" not in line and "ERROR" not in line:
            # Clean nikto output lines like: + /config/: Directory indexing found.
            content = re.sub(r"^\+ ", "", line).strip()
            if content:
                findings.append({
                    "severity": "medium" if "vulnerable" in content.lower() or "indexing" in content.lower() else "info",
                    "title": content[:80],
                    "description": content,
                    "evidence": line, "tool": "nikto", "phase": "recon",
                })
    return {"findings": findings, "assets": []}


@register_parser("nuclei")
def parse_nuclei(out: str, target: str) -> dict[str, list]:
    """Extract nuclei findings. Nuclei outputs JSON lines with -json flag."""
    findings = []
    for line in out.splitlines():
        try:
            data = json.loads(line)
            if not data.get("matched-at"):
                continue
            sev = data.get("info", {}).get("severity", "info")
            name = data.get("info", {}).get("name", "Unknown")
            findings.append({
                "severity": sev if sev in ("critical", "high", "medium", "low", "info") else "info",
                "title": name[:100],
                "description": data.get("matched-at", target),
                "evidence": json.dumps(data, indent=2)[:500],
                "tool": "nuclei",
                "cwe": data.get("info", {}).get("classification", {}).get("cwe-id", ""),
                "cvss": 0.0,
                "phase": "vuln-analysis",
            })
        except json.JSONDecodeError:
            pass
    return {"findings": findings, "assets": []}


@register_parser("gospider")
def parse_gospider(out: str, target: str) -> dict[str, list]:
    """Extract URLs from gospider output."""
    assets = []
    for line in out.splitlines():
        if line.startswith("[url]") or line.startswith("[link]") or line.startswith("[form]") or line.startswith("[javascript]"):
            url = line.split(" - ")[-1].strip() if " - " in line else line.split("] ")[-1]
            if url.startswith("http"):
                assets.append({"type": "url", "value": url, "metadata": {"source": "gospider"}})
    return {"findings": [], "assets": assets}
