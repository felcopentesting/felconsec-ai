import { ParsedFinding, ParsedAsset, ToolOutput } from './index';

export function parseGenericOutput(tool: string, raw: string): ToolOutput {
  const findings: ParsedFinding[] = [];
  const assets: ParsedAsset[] = [];

  // Generic credential detection
  const credPatterns = [
    { regex: /password[:\s=]+"?([^\s"]+)"?/gi, field: 'password' },
    { regex: /api[_-]?key[:\s=]+"?([^\s"]+)"?/gi, field: 'api_key' },
    { regex: /token[:\s=]+"?([^\s"]+)"?/gi, field: 'token' },
    { regex: /secret[:\s=]+"?([^\s"]+)"?/gi, field: 'secret' },
  ];

  credPatterns.forEach(({ regex, field }) => {
    let match;
    while ((match = regex.exec(raw)) !== null) {
      findings.push({
        type: 'credential-exposure',
        title: `Potential ${field} exposure`,
        description: `Tool output may contain exposed ${field}`,
        severity: 'high',
        evidence: match[0],
        metadata: { field, value: match[1] }
      });
    }
  });

  // Generic URL/endpoint extraction
  const urlRegex = /https?:\/\/[^\s"<>]+/g;
  const urls = [...raw.matchAll(urlRegex)].map(m => m[0]);
  urls.forEach(url => {
    assets.push({ type: 'endpoint', value: url, source: tool, metadata: { extracted: true } });
  });

  // IP address extraction
  const ipRegex = /(?:\d{1,3}\.){3}\d{1,3}/g;
  const ips = [...raw.matchAll(ipRegex)].map(m => m[0]).filter(ip => !ip.startsWith('127.') && !ip.startsWith('0.'));
  ips.forEach(ip => {
    assets.push({ type: 'ip', value: ip, source: tool, metadata: { extracted: true } });
  });

  return {
    tool,
    raw,
    findings,
    assets,
    summary: `Generic parsing: ${findings.length} potential findings, ${assets.length} assets extracted`
  };
}
