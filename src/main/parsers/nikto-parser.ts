import { ParsedFinding, ParsedAsset, ToolOutput } from './index';

export function parseNiktoOutput(raw: string): ToolOutput {
  const findings: ParsedFinding[] = [];
  const assets: ParsedAsset[] = [];

  // Parse findings
  const findingRegex = /\+\s*(OSVDB-\d+|CVE-\d{4}-\d+|\w+):\s*(.+)/gm;
  let match;
  while ((match = findingRegex.exec(raw)) !== null) {
    const id = match[1];
    const desc = match[2];

    let severity: 'critical' | 'high' | 'medium' | 'low' | 'info' = 'low';
    if (desc.toLowerCase().includes('sql') || desc.toLowerCase().includes('rce') || desc.toLowerCase().includes('exec')) severity = 'critical';
    else if (desc.toLowerCase().includes('xss') || desc.toLowerCase().includes('csrf') || desc.toLowerCase().includes('inject')) severity = 'high';
    else if (desc.toLowerCase().includes('info') || desc.toLowerCase().includes('version')) severity = 'info';
    else if (desc.toLowerCase().includes('config') || desc.toLowerCase().includes('expose')) severity = 'medium';

    findings.push({
      type: 'vulnerability',
      title: `Nikto: ${id}`,
      description: desc,
      severity,
      evidence: match[0],
      metadata: { id }
    });
  }

  // Parse server info
  const serverMatch = raw.match(/Server:\s*(.+)/);
  if (serverMatch) {
    assets.push({ type: 'tech', value: serverMatch[1].trim(), source: 'nikto', metadata: { category: 'web-server' } });
  }

  // Parse CGI paths
  const cgiRegex = /CGI\s*:\s*(\S+)/gm;
  while ((match = cgiRegex.exec(raw)) !== null) {
    assets.push({ type: 'endpoint', value: match[1], source: 'nikto', metadata: { type: 'cgi' } });
  }

  return {
    tool: 'nikto',
    raw,
    findings,
    assets,
    summary: `Nikto found ${findings.length} issues, server: ${serverMatch?.[1] || 'unknown'}`
  };
}
