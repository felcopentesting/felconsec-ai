import { ParsedFinding, ParsedAsset, ToolOutput } from './index';

export function parseNmapOutput(raw: string): ToolOutput {
  const findings: ParsedFinding[] = [];
  const assets: ParsedAsset[] = [];

  // Parse open ports
  const portRegex = /(\d+)\/(tcp|udp)\s+(open|closed|filtered)\s+(\S+)(?:\s+(.+))?/gm;
  let match;
  while ((match = portRegex.exec(raw)) !== null) {
    const [_, port, proto, state, service, version] = match;
    if (state === 'open') {
      assets.push({
        type: 'port',
        value: `${port}/${proto}`,
        source: 'nmap',
        metadata: { service, version: version?.trim() || '', state }
      });

      if (service) {
        assets.push({
          type: 'service',
          value: service,
          source: 'nmap',
          metadata: { port, version: version?.trim() || '' }
        });
      }
    }
  }

  // Parse OS detection
  const osMatch = raw.match(/OS details: (.+)/);
  if (osMatch) {
    assets.push({
      type: 'tech',
      value: osMatch[1].trim(),
      source: 'nmap',
      metadata: { category: 'operating-system' }
    });
  }

  // Parse script output (vulners, vuln, etc.)
  const vulnRegex = /\|\s*(CVE-\d{4}-\d+)\s*.*?(\d+\.\d+)/gm;
  while ((match = vulnRegex.exec(raw)) !== null) {
    findings.push({
      type: 'vulnerability',
      title: `Nmap detected ${match[1]}`,
      description: `Nmap scripting engine detected ${match[1]} with CVSS ${match[2]}`,
      severity: parseFloat(match[2]) >= 7.0 ? 'high' : parseFloat(match[2]) >= 4.0 ? 'medium' : 'low',
      evidence: match[0],
      metadata: { cve: match[1], cvss: parseFloat(match[2]) }
    });
  }

  // SSL/TLS weak ciphers
  if (raw.includes('TLSv1.0') || raw.includes('SSLv3')) {
    findings.push({
      type: 'misconfiguration',
      title: 'Weak SSL/TLS Protocol Detected',
      description: 'Target supports deprecated SSL/TLS protocols',
      severity: 'medium',
      evidence: 'TLSv1.0 or SSLv3 found in scan output',
    });
  }

  return {
    tool: 'nmap',
    raw,
    findings,
    assets,
    summary: `Discovered ${assets.filter(a => a.type === 'port').length} open ports, ${assets.filter(a => a.type === 'service').length} services, ${findings.length} script findings`
  };
}
