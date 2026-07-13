import { ParsedAsset, ToolOutput } from './index';

export function parseDigOutput(raw: string): ToolOutput {
  const assets: ParsedAsset[] = [];

  // Parse A/AAAA records
  const aRecordRegex = /(\S+)\s+\d+\s+IN\s+A\s+(\d+\.\d+\.\d+\.\d+)/gm;
  let match;
  while ((match = aRecordRegex.exec(raw)) !== null) {
    assets.push({ type: 'ip', value: match[2], source: 'dig', metadata: { hostname: match[1] } });
  }

  // Parse MX records
  const mxRegex = /(\S+)\s+\d+\s+IN\s+MX\s+\d+\s+(\S+)/gm;
  while ((match = mxRegex.exec(raw)) !== null) {
    assets.push({ type: 'domain', value: match[2], source: 'dig', metadata: { type: 'mx', priority: match[0].match(/IN\s+MX\s+(\d+)/)?.[1] } });
  }

  // Parse TXT/SPF/DMARC
  const txtRegex = /(\S+)\s+\d+\s+IN\s+TXT\s+"(.+)"/gm;
  while ((match = txtRegex.exec(raw)) !== null) {
    assets.push({ type: 'tech', value: match[2], source: 'dig', metadata: { type: 'txt', hostname: match[1] } });
  }

  // Parse subdomains from ANY query
  const subdomainRegex = /(\S+\.\S+)\s+\d+\s+IN\s+(?:A|CNAME)\s+(\S+)/gm;
  while ((match = subdomainRegex.exec(raw)) !== null) {
    if (match[1].includes('.')) {
      assets.push({ type: 'subdomain', value: match[1], source: 'dig', metadata: { resolvesTo: match[2] } });
    }
  }

  return {
    tool: 'dig',
    raw,
    findings: [],
    assets,
    summary: `Resolved ${assets.filter(a => a.type === 'ip').length} IPs, ${assets.filter(a => a.type === 'subdomain').length} subdomains, ${assets.filter(a => a.type === 'domain' && a.metadata?.type === 'mx').length} MX records`
  };
}
